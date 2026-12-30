//! Keys an address set are there when it comes back. Its own binary: `enable` is process-wide.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use sensor_framework::{CaptureMemoryBudget, ConnectionBounds, WanResolver};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn test_bounds() -> ConnectionBounds {
    ConnectionBounds {
        read_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(5),
        max_duration: Duration::from_secs(30),
        max_captured_bytes: 1_000_000,
        max_concurrent: 100,
    }
}

async fn start_server() -> (
    std::net::SocketAddr,
    std::path::PathBuf,
    tokio::task::JoinHandle<()>,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("events.jsonl");
    let wan_resolver = Arc::new(WanResolver::new(HashMap::new()));
    let (addr, handle) = sensor_redis::start_test_server(
        "127.0.0.1:0".parse().unwrap(),
        log_path.clone(),
        wan_resolver,
        test_bounds(),
        Arc::new(CaptureMemoryBudget::new(sensor_redis::memory::POOL_BYTES)),
    )
    .await
    .unwrap();
    (addr, log_path, handle, dir)
}

/// Send one command as an inline request - what a plain `nc`/telnet-style probe sends.
async fn send_inline(conn: &mut TcpStream, line: &str) {
    conn.write_all(line.as_bytes()).await.unwrap();
    conn.write_all(b"\r\n").await.unwrap();
}

/// Read from `stream` until the accumulated bytes contain `needle`, or panic after 3s. A RESP
/// reply can arrive split across multiple TCP segments, so this cannot assume one `read` call is
/// enough.
async fn read_until_contains(stream: &mut TcpStream, needle: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let result = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let n = stream.read(&mut chunk).await.expect("read failed");
            assert!(n > 0, "connection closed before {needle:?} was seen");
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(needle.len()).any(|w| w == needle) {
                return;
            }
        }
    })
    .await;
    result.unwrap_or_else(|_| panic!("timed out waiting for {needle:?}, got {buf:?}"));
    buf
}

#[tokio::test]
async fn a_key_is_there_on_the_next_connection_and_a_flush_lasts() {
    sensor_framework::returning::enable();
    let (addr, _log, _handle, _dir) = start_server().await;
    let mut first = TcpStream::connect(addr).await.unwrap();
    send_inline(&mut first, "FLUSHALL").await;
    read_until_contains(&mut first, b"+OK\r\n").await;
    send_inline(&mut first, "SET mine 1").await;
    read_until_contains(&mut first, b"+OK\r\n").await;
    // The server has closed its side, so the session is over.
    first.shutdown().await.unwrap();
    let mut rest = Vec::new();
    first.read_to_end(&mut rest).await.unwrap();

    let mut again = TcpStream::connect(addr).await.unwrap();
    send_inline(&mut again, "KEYS *").await;
    read_until_contains(&mut again, b"*1\r\n$4\r\nmine\r\n").await;
}
