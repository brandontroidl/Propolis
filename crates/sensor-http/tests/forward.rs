//! In-path proxy mode (`PROPOLIS_HTTP_UPSTREAM`), end to end over real sockets: a fake origin, the
//! sensor in front of it, and a raw client.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sensor_framework::{ConnectionBounds, WanResolver};
use sensor_http::forward::{DEFAULT_SERVER_TOKEN, ForwardConfig, Identity};
use sensor_http::proxy::TrustedProxies;
use sensor_wire::SensorEvent;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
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

/// A one-shot-per-connection origin: reads a request head (and body by Content-Length), stores the
/// raw bytes, answers with `reply`.
async fn origin(reply: &'static str) -> (SocketAddr, Arc<Mutex<Vec<String>>>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let log = log.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).into_owned();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let want = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if buf.len() >= end + 4 + want {
                            break;
                        }
                    }
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).into_owned());
                let _ = s.write_all(reply.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, seen, handle)
}

const ORIGIN_REPLY: &str = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\nX-Powered-By: PHP/7.4\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";

struct Proxy {
    addr: SocketAddr,
    log_path: PathBuf,
    handle: JoinHandle<()>,
    _dir: tempfile::TempDir,
}

impl Proxy {
    async fn start(upstream: SocketAddr, identity: Identity, trusted: &str) -> Proxy {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("events.jsonl");
        let (addr, handle) = sensor_http::start_server(
            "127.0.0.1:0".parse().unwrap(),
            log_path.clone(),
            Arc::new(WanResolver::new(HashMap::new())),
            bounds(),
            TrustedProxies::parse_list(trusted).unwrap(),
            Some(ForwardConfig {
                upstream,
                identity,
                server_token: DEFAULT_SERVER_TOKEN.to_owned(),
                connect_timeout: Duration::from_secs(2),
                response_timeout: Duration::from_secs(5),
            }),
        )
        .await
        .unwrap();
        Proxy {
            addr,
            log_path,
            handle,
            _dir: dir,
        }
    }

    async fn raw(&self, request: &str) -> String {
        let mut conn = TcpStream::connect(self.addr).await.unwrap();
        conn.write_all(request.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    fn events(&self) -> Vec<SensorEvent> {
        std::fs::read_to_string(&self.log_path)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn get(path: &str, extra: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n{extra}\r\n")
}

fn header<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    response
        .split("\r\n\r\n")
        .next()?
        .lines()
        .skip(1)
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then_some(v.trim())
        })
}

#[tokio::test]
async fn forwards_and_presents_the_nginx_identity_only() {
    let (up, seen, _o) = origin(ORIGIN_REPLY).await;
    let proxy = Proxy::start(up, Identity::Nginx, "").await;

    let response = proxy
        .raw(&get(
            "/index.php?id=1",
            "X-Forwarded-For: 6.6.6.6\r\nX-Real-IP: 6.6.6.6\r\n",
        ))
        .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("hello"));
    // One product shows: the origin's own banner is replaced, nothing of haproxy appears.
    assert_eq!(header(&response, "server"), Some(DEFAULT_SERVER_TOKEN));
    assert!(!response.to_ascii_lowercase().contains("haproxy"));
    assert!(!response.contains("Apache"));

    let origin_saw = seen.lock().unwrap().join("\n");
    assert!(
        origin_saw.starts_with("GET /index.php?id=1 HTTP/1.1\r\n"),
        "{origin_saw}"
    );
    assert!(origin_saw.contains("Host: shop.example"));
    // The client's spoofed forwarding headers are gone; the origin gets the real peer.
    assert!(!origin_saw.contains("6.6.6.6"), "{origin_saw}");
    assert!(origin_saw.contains("127.0.0.1"));
    assert!(
        origin_saw
            .to_ascii_lowercase()
            .contains("x-forwarded-proto: http")
    );
}

#[tokio::test]
async fn the_haproxy_identity_hides_the_origins_server_header() {
    let (up, _seen, _o) = origin(ORIGIN_REPLY).await;
    let proxy = Proxy::start(up, Identity::Haproxy, "").await;
    let response = proxy.raw(&get("/", "")).await;
    assert!(response.starts_with("HTTP/1.1 200"));
    assert_eq!(header(&response, "server"), None, "{response}");
    assert!(!response.to_ascii_lowercase().contains("nginx"));
}

#[tokio::test]
async fn an_attack_request_is_forwarded_and_tagged_never_blocked() {
    let (up, seen, _o) = origin(ORIGIN_REPLY).await;
    let proxy = Proxy::start(up, Identity::Nginx, "").await;
    let response = proxy
        .raw(&get(
            "/p?id=1%20union%20select%20password%20from%20users",
            "",
        ))
        .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "the request reached the origin"
    );

    let events = proxy.events();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].signal_type, "honeypot_connection");
    let request = &events[1];
    assert_eq!(request.signal_type, "honeypot_command_exec");
    assert!(request.authenticated);
    assert_eq!(
        request.source_ip,
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
    assert!(
        request.metadata["http_attack"]
            .to_string()
            .contains("sql_injection")
    );

    // A clean request is recorded unauthenticated.
    proxy.raw(&get("/about", "")).await;
    let last = proxy.events().pop().unwrap();
    assert!(!last.authenticated);
    assert!(last.metadata.get("http_attack").is_none());
}

#[tokio::test]
async fn a_post_body_streams_through_and_is_captured() {
    let (up, seen, _o) = origin(ORIGIN_REPLY).await;
    let proxy = Proxy::start(up, Identity::Nginx, "").await;
    let body = "name=a&note=hello-body";
    let response = proxy
        .raw(&format!(
            "POST /submit HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
        .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(seen.lock().unwrap()[0].ends_with(body));
    let request = proxy.events().pop().unwrap();
    assert!(
        request.metadata["body_preview"]
            .as_str()
            .unwrap()
            .contains("hello-body")
    );
    assert_eq!(request.metadata["body_complete"], true);
}

#[tokio::test]
async fn an_unreachable_origin_gets_each_products_own_502_page() {
    // A port nothing listens on.
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let nginx = Proxy::start(dead, Identity::Nginx, "").await;
    let r = nginx.raw(&get("/", "")).await;
    assert!(r.starts_with("HTTP/1.1 502"), "{r}");
    assert!(r.contains("<center><h1>502 Bad Gateway</h1></center>"));
    assert!(r.contains(&format!("<hr><center>{DEFAULT_SERVER_TOKEN}</center>")));
    assert_eq!(header(&r, "server"), Some(DEFAULT_SERVER_TOKEN));
    assert!(!r.to_ascii_lowercase().contains("haproxy"));
    // The request is still recorded.
    assert_eq!(nginx.events().len(), 2);

    let ha = Proxy::start(dead, Identity::Haproxy, "").await;
    let r = ha.raw(&get("/", "")).await;
    assert!(r.starts_with("HTTP/1.1 502"), "{r}");
    assert!(r.ends_with(
        "<html><body><h1>502 Bad Gateway</h1>\nThe server returned an invalid or incomplete response.\n</body></html>\n"
    ));
    assert_eq!(header(&r, "cache-control"), Some("no-cache"));
    assert_eq!(header(&r, "server"), None);
    assert!(!r.to_ascii_lowercase().contains("nginx"));
}

#[tokio::test]
async fn connect_is_refused_with_the_products_400_and_recorded() {
    let (up, seen, _o) = origin(ORIGIN_REPLY).await;
    let proxy = Proxy::start(up, Identity::Haproxy, "").await;
    let r = proxy
        .raw("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        .await;
    assert!(r.starts_with("HTTP/1.1 400"), "{r}");
    assert!(r.contains("Your browser sent an invalid request."));
    assert!(seen.lock().unwrap().is_empty(), "never reaches the origin");
    assert_eq!(proxy.events().len(), 2);
}

#[tokio::test]
async fn a_trusted_proxy_names_the_client_and_the_chain_reaches_the_origin() {
    let (up, seen, _o) = origin(ORIGIN_REPLY).await;
    let proxy = Proxy::start(up, Identity::Nginx, "127.0.0.1").await;
    let r = proxy
        .raw(&get("/", "X-Forwarded-For: 198.51.100.7\r\n"))
        .await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    let events = proxy.events();
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|e| e.source_ip == "198.51.100.7".parse::<std::net::IpAddr>().unwrap())
    );
    assert!(seen.lock().unwrap()[0].contains("198.51.100.7, 127.0.0.1"));

    // No readable client: still forwarded (the site keeps working), recorded for nobody.
    let before = seen.lock().unwrap().len();
    let r = proxy.raw(&get("/", "")).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert_eq!(seen.lock().unwrap().len(), before + 1);
    assert_eq!(
        proxy.events().len(),
        2,
        "nothing recorded for the proxy's own address"
    );
}

#[tokio::test]
async fn an_upgrade_is_bridged_both_ways() {
    // An origin that answers 101 and then echoes.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let n = s.read(&mut buf).await.unwrap();
        let seen = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
        // The upgrade request must arrive as an upgrade request.
        assert!(
            seen.contains("upgrade: websocket") && seen.contains("connection: upgrade"),
            "{seen}"
        );
        s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            .await
            .unwrap();
        let mut b = [0u8; 64];
        while let Ok(n) = s.read(&mut b).await {
            if n == 0 {
                break;
            }
            s.write_all(&b[..n]).await.unwrap();
        }
    });
    let proxy = Proxy::start(up, Identity::Nginx, "").await;
    let mut c = TcpStream::connect(proxy.addr).await.unwrap();
    c.write_all(b"GET /ws HTTP/1.1\r\nHost: shop.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        .await
        .unwrap();
    let mut head = vec![0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut head))
        .await
        .unwrap()
        .unwrap();
    let head = String::from_utf8_lossy(&head[..n]).into_owned();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert_eq!(header(&head, "server"), Some(DEFAULT_SERVER_TOKEN));
    c.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut echo))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echo, b"ping");
}
