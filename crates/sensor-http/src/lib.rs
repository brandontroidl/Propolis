pub mod attack;
pub mod crawler;
pub mod handler;
pub mod proxy;
pub mod redact;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use sensor_framework::{
    ConnectionBounds, EventEmitter, TlsServer, WanResolver, run_tcp_listener, run_tls_listener,
};
use tokio::task::JoinHandle;

use proxy::TrustedProxies;

/// The pool every HTTP session's heap is charged to (`sensor_framework::session_memory`). The
/// shell sensors give 30% of their unit's `MemoryMax` to sessions and 40% to a capture budget;
/// HTTP spools nothing and has no capture budget, so that share is the sessions' too, and the
/// runtime keeps the same 30% (`deploy/sensor-http.service` sets `MemoryMax=256M`).
pub const SESSION_MEMORY_POOL_BYTES: u64 = 256 * 1024 * 1024 / 10 * 7;

/// The per-source concurrent-connection cap. With a trusted proxy listed, every mirrored request
/// arrives from the proxy's one address, so a per-source cap would throttle all monitored traffic
/// to a few connections; the cap is then the global one (the proxy is trusted, and the listener
/// is expected to be reachable only from it: `docs/operations/http-monitor-proxy.md`).
fn per_source_cap(bounds: &ConnectionBounds, proxies: &TrustedProxies) -> Option<u32> {
    Some(if proxies.is_empty() {
        sensor_framework::default_per_source_cap(bounds.max_concurrent)
    } else {
        bounds.max_concurrent.max(1)
    })
}

pub async fn start_test_server(
    addr: SocketAddr,
    log_path: PathBuf,
    wan_resolver: Arc<WanResolver>,
    bounds: ConnectionBounds,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    start_server(addr, log_path, wan_resolver, bounds, TrustedProxies::none()).await
}

/// [`start_test_server`] with the proxies whose `X-Forwarded-For` names the client.
pub async fn start_server(
    addr: SocketAddr,
    log_path: PathBuf,
    wan_resolver: Arc<WanResolver>,
    bounds: ConnectionBounds,
    proxies: TrustedProxies,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let emitter = Arc::new(EventEmitter::new(log_path));

    let cap = per_source_cap(&bounds, &proxies);
    let proxies = Arc::new(proxies);
    run_tcp_listener(
        addr,
        bounds.clone(),
        cap,
        move |stream, peer, session_id| {
            let local_addr = stream.local_addr().ok();
            let emitter = emitter.clone();
            let wan_resolver = wan_resolver.clone();
            let bounds = bounds.clone();
            let proxies = proxies.clone();
            // What the session allocates is its own (`session_memory`).
            sensor_framework::session_memory::scope(async move {
                handler::handle_connection(
                    stream,
                    peer,
                    local_addr,
                    false,
                    session_id,
                    emitter,
                    wan_resolver,
                    bounds,
                    proxies,
                )
                .await;
            })
        },
    )
    .await
}

/// The HTTPS twin of [`start_test_server`]: the same handler, bounds and per-source cap behind an
/// implicit-TLS handshake (no client auth). A failed handshake never reaches the handler, so it
/// emits no event. Events from this listener carry `"tls": true`.
pub async fn start_test_server_tls(
    addr: SocketAddr,
    log_path: PathBuf,
    wan_resolver: Arc<WanResolver>,
    bounds: ConnectionBounds,
    tls: TlsServer,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    start_server_tls(
        addr,
        log_path,
        wan_resolver,
        bounds,
        tls,
        TrustedProxies::none(),
    )
    .await
}

/// [`start_test_server_tls`] with the proxies whose `X-Forwarded-For` names the client.
pub async fn start_server_tls(
    addr: SocketAddr,
    log_path: PathBuf,
    wan_resolver: Arc<WanResolver>,
    bounds: ConnectionBounds,
    tls: TlsServer,
    proxies: TrustedProxies,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let emitter = Arc::new(EventEmitter::new(log_path));

    let cap = per_source_cap(&bounds, &proxies);
    let proxies = Arc::new(proxies);
    run_tls_listener(
        addr,
        bounds.clone(),
        cap,
        tls,
        move |stream, peer, local_addr, session_id| {
            let emitter = emitter.clone();
            let wan_resolver = wan_resolver.clone();
            let bounds = bounds.clone();
            let proxies = proxies.clone();
            sensor_framework::session_memory::scope(async move {
                handler::handle_connection(
                    stream,
                    peer,
                    local_addr,
                    true,
                    session_id,
                    emitter,
                    wan_resolver,
                    bounds,
                    proxies,
                )
                .await;
            })
        },
    )
    .await
}
