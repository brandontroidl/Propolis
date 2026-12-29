//! `/.env` served as a canary, and that canary coming back. Its own binary: the key is
//! process-wide, and without one `/.env` is a 404 (`integration.rs`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use sensor_framework::canary::{self, Canaries};
use sensor_framework::{ConnectionBounds, WanResolver};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn send(addr: SocketAddr, request: &str) -> String {
    let mut conn = TcpStream::connect(addr).await.unwrap();
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn the_env_file_is_a_canary_and_using_it_is_recorded_without_the_password() {
    canary::install(Canaries::new("0123456789abcdef0123456789abcdef").unwrap());
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("events.jsonl");
    let (addr, _server) = sensor_http::start_test_server(
        "127.0.0.1:0".parse().unwrap(),
        log.clone(),
        Arc::new(WanResolver::new(HashMap::new())),
        ConnectionBounds {
            read_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(5),
            max_duration: Duration::from_secs(30),
            max_captured_bytes: 5_000_000,
            max_concurrent: 100,
        },
    )
    .await
    .unwrap();

    let get = "GET /.env HTTP/1.1\r\nHost: x\r\n\r\n";
    let page = send(addr, get).await;
    assert!(page.starts_with("HTTP/1.1 200 OK\r\n"), "{page}");
    assert!(page.contains("Content-Type: application/octet-stream\r\n"));
    let password = page
        .lines()
        .find_map(|l| l.strip_prefix("DB_PASSWORD="))
        .unwrap()
        .to_string();
    // The same reader sees the same file.
    assert!(send(addr, get).await.contains(&password));

    let form = format!("log=deploy&pwd={password}");
    send(
        addr,
        &format!(
            "POST /wp-login.php HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
            form.len()
        ),
    )
    .await;
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("deploy:{password}"));
    send(
        addr,
        &format!("GET /admin HTTP/1.1\r\nHost: x\r\nAuthorization: Basic {basic}\r\n\r\n"),
    )
    .await;

    let mut found = 0;
    for _ in 0..50 {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(!text.contains(&password) && !text.contains(&basic));
        found = text
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter(|e| {
                e["metadata"]["canary"]
                    == serde_json::json!({ "planted": "web-env", "read_by": "127.0.0.1" })
            })
            .count();
        if found == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(found, 2);
}
