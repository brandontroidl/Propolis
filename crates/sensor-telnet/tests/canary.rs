//! A telnet login with a planted password, and the shell it opens. Its own binary: the key is
//! process-wide.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use sensor_framework::canary::{self, Canaries, Place};
use sensor_framework::{ConnectionBounds, WanResolver};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn read_until(conn: &mut TcpStream, end: &str) -> String {
    let mut seen = Vec::new();
    let mut chunk = [0u8; 4096];
    while !String::from_utf8_lossy(&seen).contains(end) {
        let n = tokio::time::timeout(Duration::from_secs(10), conn.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "closed: {}", String::from_utf8_lossy(&seen));
        seen.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&seen).into_owned()
}

#[tokio::test]
async fn a_planted_password_is_recognised_and_the_shell_plants_the_next_one() {
    let key = "0123456789abcdef0123456789abcdef";
    let canaries = Canaries::new(key).unwrap();
    let planted = canaries.password(Place::WebEnv, "203.0.113.5".parse().unwrap());
    canary::install(Canaries::new(key).unwrap());

    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("events.jsonl");
    let (addr, _server) = sensor_telnet::start_test_server(
        "127.0.0.1:0".parse().unwrap(),
        log.clone(),
        dir.path().join("spool"),
        Arc::new(WanResolver::new(HashMap::new())),
        ConnectionBounds {
            read_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(10),
            max_duration: Duration::from_secs(30),
            max_captured_bytes: 1_000_000,
            max_concurrent: 10,
        },
        "test".to_string(),
        dir.path().join("outbox"),
    )
    .await
    .unwrap();
    let mut conn = TcpStream::connect(addr).await.unwrap();
    read_until(&mut conn, "login: ").await;
    conn.write_all(b"deploy\r\n").await.unwrap();
    read_until(&mut conn, "assword: ").await;
    conn.write_all(format!("{planted}\r\n").as_bytes())
        .await
        .unwrap();
    read_until(&mut conn, "# ").await;
    conn.write_all(b"cat /root/.my.cnf\r\n").await.unwrap();
    let shown = read_until(&mut conn, "host=127.0.0.1").await;
    let hit = canaries.find(&shown).unwrap();
    assert_eq!(
        (hit.place, hit.read_by.as_str()),
        (Place::MysqlConfig, "127.0.0.1")
    );

    // The same file's password, given to the client that asks for it: recognised, never shown.
    let from_file = canaries.password(Place::MysqlConfig, "127.0.0.1".parse().unwrap());
    conn.write_all(b"mysql -u deploy -p\r\n").await.unwrap();
    read_until(&mut conn, "Enter password: ").await;
    conn.write_all(format!("{from_file}\r\n").as_bytes())
        .await
        .unwrap();
    let greeted = read_until(&mut conn, "mysql> ").await;
    assert!(!greeted.contains(&from_file), "{greeted}");

    let text = std::fs::read_to_string(&log).unwrap();
    assert!(
        text.contains(r#""canary":{"planted":"mysql-config","read_by":"127.0.0.1"}"#),
        "{text}"
    );
    assert!(
        text.contains(r#""canary":{"planted":"web-env","read_by":"203.0.113.5"}"#),
        "{text}"
    );
    assert!(!text.contains(&planted));
}
