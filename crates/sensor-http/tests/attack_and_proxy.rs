//! Attack tagging (`metadata.http_attack` + `authenticated`) and client attribution behind a
//! trusted proxy (`PROPOLIS_HTTP_TRUSTED_PROXIES`), end to end over a real socket.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sensor_framework::{ConnectionBounds, WanResolver};
use sensor_http::proxy::TrustedProxies;
use sensor_wire::SensorEvent;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

fn bounds() -> ConnectionBounds {
    ConnectionBounds {
        read_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(5),
        max_duration: Duration::from_secs(30),
        max_captured_bytes: 5_000_000,
        max_concurrent: 100,
    }
}

struct Server {
    addr: std::net::SocketAddr,
    log_path: PathBuf,
    handle: JoinHandle<()>,
    _dir: tempfile::TempDir,
}

impl Server {
    /// `trusted` is the proxy list; the test client connects from 127.0.0.1.
    async fn start(trusted: &str) -> Server {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("events.jsonl");
        let (addr, handle) = sensor_http::start_server(
            "127.0.0.1:0".parse().unwrap(),
            log_path.clone(),
            Arc::new(WanResolver::new(HashMap::new())),
            bounds(),
            TrustedProxies::parse_list(trusted).unwrap(),
            None,
        )
        .await
        .unwrap();
        Server {
            addr,
            log_path,
            handle,
            _dir: dir,
        }
    }

    async fn send(&self, request: &str) -> Vec<SensorEvent> {
        let mut conn = TcpStream::connect(self.addr).await.unwrap();
        conn.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), conn.read_to_end(&mut response)).await;
        let content = tokio::fs::read_to_string(&self.log_path)
            .await
            .unwrap_or_default();
        content
            .lines()
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("bad line: {e}: {l}")))
            .collect()
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn request_event(events: &[SensorEvent]) -> &SensorEvent {
    events
        .iter()
        .find(|e| e.signal_type == "honeypot_command_exec")
        .expect("a request event")
}

#[tokio::test]
async fn an_attack_request_is_authenticated_and_tagged_but_the_connection_event_is_not() {
    let srv = Server::start("").await;
    let events = srv
        .send("GET /download?f=../../etc/passwd HTTP/1.1\r\nHost: t\r\nUser-Agent: sqlmap/1.7\r\n\r\n")
        .await;
    assert_eq!(events.len(), 2, "{events:?}");
    let conn = events
        .iter()
        .find(|e| e.signal_type == "honeypot_connection")
        .unwrap();
    assert!(!conn.authenticated);
    let req = request_event(&events);
    assert!(req.authenticated);
    assert_eq!(
        req.metadata["http_attack"],
        serde_json::json!(["path_traversal", "scanner_ua"])
    );
    srv.handle.abort();
}

#[tokio::test]
async fn an_ordinary_request_stays_unauthenticated_and_untagged() {
    let srv = Server::start("").await;
    let events = srv
        .send(
            "GET /robots.txt HTTP/1.1\r\nHost: t\r\nUser-Agent: Mozilla/5.0 Firefox/126.0\r\n\r\n",
        )
        .await;
    let req = request_event(&events);
    assert!(!req.authenticated);
    assert!(req.metadata.get("http_attack").is_none());
    srv.handle.abort();
}

#[tokio::test]
async fn a_trusted_proxy_names_the_client_in_x_forwarded_for() {
    let srv = Server::start("127.0.0.1").await;
    let events = srv
        .send("GET /.env HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n")
        .await;
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(events.iter().all(|e| e.source_ip == ip("203.0.113.9")));
    assert!(request_event(&events).authenticated);
    srv.handle.abort();
}

#[tokio::test]
async fn a_client_chain_behind_a_trusted_proxy_cannot_choose_its_address() {
    // The client prepends its own entry; the proxy appended the real one on the right.
    let srv = Server::start("127.0.0.1").await;
    let events = srv
        .send("GET / HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 198.51.100.1, 203.0.113.9\r\n\r\n")
        .await;
    assert!(events.iter().all(|e| e.source_ip == ip("203.0.113.9")));
    srv.handle.abort();
}

#[tokio::test]
async fn x_forwarded_for_from_an_unlisted_peer_is_ignored() {
    // 127.0.0.1 connects but only 192.0.2.1 is trusted: the header is the sender's claim.
    let srv = Server::start("192.0.2.1").await;
    let events = srv
        .send("GET / HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n")
        .await;
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(events.iter().all(|e| e.source_ip == ip("127.0.0.1")));
    srv.handle.abort();
}

#[tokio::test]
async fn a_trusted_proxy_request_without_a_readable_client_records_nothing() {
    for header in [
        "",
        "X-Forwarded-For: not-an-ip\r\n",
        "X-Forwarded-For: 127.0.0.1\r\n",
        "X-Forwarded-For: \r\n",
        // Two lines: the second may be the client's, so neither is believed.
        "X-Forwarded-For: 198.51.100.1\r\nX-Forwarded-For: 203.0.113.9\r\n",
    ] {
        let srv = Server::start("127.0.0.1").await;
        let events = srv
            .send(&format!("GET /.env HTTP/1.1\r\nHost: t\r\n{header}\r\n"))
            .await;
        assert!(events.is_empty(), "{header:?}: {events:?}");
        srv.handle.abort();
    }
}
