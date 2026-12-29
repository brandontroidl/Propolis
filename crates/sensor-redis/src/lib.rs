//! sensor-redis library surface: the per-connection session handler (`handler` module) and the
//! RESP protocol parsing/encoding it drives (`resp` module), the memory pool its sessions share
//! (`memory` module), plus `start_test_server`, the composition that wires them to
//! `sensor_framework`'s shared TCP listener. `main.rs` (the production entry point) and
//! `tests/integration.rs` both build on this same `start_test_server`, so the test suite exercises
//! exactly the capture logic the binary runs in production.

pub mod handler;
pub mod memory;
pub mod resp;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use sensor_framework::listener::clamp_socket_buffers;
use sensor_framework::{
    CaptureMemoryBudget, ConnectionBounds, EventEmitter, TlsServer, WanResolver, run_tcp_listener,
    run_tls_listener,
};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

/// Asked of the kernel for each direction of a session's socket; it stores twice this. A session
/// blocked writing to a peer that never reads has stopped reading too, so what that peer keeps
/// sending waits in the kernel, charged to the unit's cgroup and outside the pool. At 32 KiB a
/// direction 512 sessions cost at most 32 MiB plus a segment each. A SET as large as a session may
/// store still arrives, at the window this leaves. The same figure, for the same reason, as
/// sensor-mqtt and the FTP control channel.
const SOCKET_BUFFER_BYTES: u32 = 16 * 1024;

/// Fix the accepted socket's kernel buffers before the first read. False when that failed: the
/// connection is dropped, since serving it would reopen the queue no budget sees.
fn clamped(stream: &TcpStream, peer: SocketAddr) -> bool {
    match clamp_socket_buffers(stream, SOCKET_BUFFER_BYTES) {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(%peer, %error, "sensor-redis: cannot cap the socket's buffers; closing");
            false
        }
    }
}

/// Start the Redis honeypot server on `addr` (use `:0` for an ephemeral port - every test in
/// `tests/integration.rs` relies on this), appending events to `log_path`. `wan_resolver` maps the
/// listener's local address to the operator's WAN IP (see `sensor_framework::WanResolver`);
/// `bounds` governs the per-connection resource limits `handler::RespReader`'s own read loop
/// enforces plus the concurrency/duration caps `run_tcp_listener` enforces directly. `pool` is the
/// memory every session's read buffer and store draw on past their floors (`memory.rs`); pass the
/// same one to [`start_test_server_tls`] so both listeners' sessions share one ceiling. `main.rs`
/// calls this with operator-configured values; tests build their own fixed `ConnectionBounds`.
pub async fn start_test_server(
    addr: SocketAddr,
    log_path: PathBuf,
    wan_resolver: Arc<WanResolver>,
    bounds: ConnectionBounds,
    pool: Arc<CaptureMemoryBudget>,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let emitter = Arc::new(EventEmitter::new(log_path));

    let per_source_cap = Some(sensor_framework::default_per_source_cap(
        bounds.max_concurrent,
    ));
    run_tcp_listener(
        addr,
        bounds.clone(),
        per_source_cap,
        move |stream, peer, session_id| {
            let local_addr = stream.local_addr().ok();
            let emitter = emitter.clone();
            let wan_resolver = wan_resolver.clone();
            let bounds = bounds.clone();
            let pool = pool.clone();
            async move {
                if !clamped(&stream, peer) {
                    return;
                }
                handler::handle_connection(
                    stream,
                    peer,
                    local_addr,
                    false,
                    session_id,
                    emitter,
                    wan_resolver,
                    bounds,
                    pool,
                )
                .await;
            }
        },
    )
    .await
}

/// The TLS twin of [`start_test_server`]: same handler, bounds, per-source cap and memory pool,
/// with a TLS handshake (no client auth) in front of every accepted connection. A failed or
/// stalled handshake is dropped without an event; events from an established session carry
/// `"tls": true`.
pub async fn start_test_server_tls(
    addr: SocketAddr,
    log_path: PathBuf,
    wan_resolver: Arc<WanResolver>,
    bounds: ConnectionBounds,
    tls: TlsServer,
    pool: Arc<CaptureMemoryBudget>,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let emitter = Arc::new(EventEmitter::new(log_path));

    let per_source_cap = Some(sensor_framework::default_per_source_cap(
        bounds.max_concurrent,
    ));
    run_tls_listener(
        addr,
        bounds.clone(),
        per_source_cap,
        tls,
        move |stream, peer, local_addr, session_id| {
            let emitter = emitter.clone();
            let wan_resolver = wan_resolver.clone();
            let bounds = bounds.clone();
            let pool = pool.clone();
            async move {
                if !clamped(stream.get_ref().0, peer) {
                    return;
                }
                handler::handle_connection(
                    stream,
                    peer,
                    local_addr,
                    true,
                    session_id,
                    emitter,
                    wan_resolver,
                    bounds,
                    pool,
                )
                .await;
            }
        },
    )
    .await
}
