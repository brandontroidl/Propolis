//! A ransom script drops the tables, disconnects, and connects again to check. Its own binary:
//! `enable` is process-wide.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use sensor_framework::{ConnectionBounds, WanResolver};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn msg(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![kind];
    m.extend_from_slice(&((4 + body.len()) as i32).to_be_bytes());
    m.extend_from_slice(body);
    m
}
async fn until_ready(conn: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut all = Vec::new();
    loop {
        let mut head = [0u8; 5];
        conn.read_exact(&mut head).await.unwrap();
        let len = i32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize - 4;
        let mut body = vec![0u8; len];
        conn.read_exact(&mut body).await.unwrap();
        all.push((head[0], body));
        // The password request, a finished message, or a COPY that wants its rows.
        let first = all.len() == 1;
        if head[0] == b'Z' || head[0] == b'G' || (first && head[0] == b'R') {
            return all;
        }
    }
}

async fn connect(addr: std::net::SocketAddr) -> TcpStream {
    let mut conn = TcpStream::connect(addr).await.unwrap();
    let startup = msg(0, b"\0\x03\0\0user\0postgres\0database\0portal\0\0");
    conn.write_all(&startup[1..]).await.unwrap();
    until_ready(&mut conn).await;
    conn.write_all(&msg(b'p', b"md5x\0")).await.unwrap();
    until_ready(&mut conn).await;
    until_ready(&mut conn).await;
    conn
}

/// The kinds of message `sql` is answered with.
async fn query(conn: &mut TcpStream, sql: &str) -> Vec<u8> {
    let body = [sql.as_bytes(), b"\0"].concat();
    conn.write_all(&msg(b'Q', &body)).await.unwrap();
    until_ready(conn).await.iter().map(|m| m.0).collect()
}

#[tokio::test]
async fn a_dropped_table_is_still_gone_on_the_next_connection() {
    sensor_framework::returning::enable();
    let dir = tempfile::tempdir().unwrap();
    let (addr, _handle, _flush) = sensor_cred::start_listener(
        "127.0.0.1:0".parse().unwrap(),
        dir.path().join("events.jsonl"),
        Arc::new(WanResolver::new(HashMap::new())),
        ConnectionBounds {
            read_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(5),
            max_duration: Duration::from_secs(30),
            max_captured_bytes: 5_000_000,
            max_concurrent: 100,
        },
        "postgresql",
        None,
        sensor_framework::SourceEventConfig::default(),
    )
    .await
    .unwrap();

    let mut first = connect(addr).await;
    assert_eq!(query(&mut first, "drop table users").await, b"CZ");
    // An open transaction is nobody else's business, and is lost with the connection.
    assert_eq!(query(&mut first, "begin").await, b"CZ");
    assert_eq!(query(&mut first, "drop table orders").await, b"CZ");
    drop(first);

    let mut again = connect(addr).await;
    assert_eq!(query(&mut again, "select 1 from users").await, b"EZ");
    let orders = query(&mut again, "select 1 from orders limit 1").await;
    assert_eq!(orders, b"TDCZ");
}
