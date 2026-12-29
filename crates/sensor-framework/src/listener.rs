//! TCP and UDP listener lifecycle: bind the configured address, run the accept/recv loop, and
//! hand each connection or datagram to the sensor's own handler. See "Listener lifecycle" and
//! "Bounded per-connection resources" in `internal/design/02-sensor-framework.md`.
//!
//! WAN resolution happens inside each sensor's handler, not here: the handler receives the raw
//! `TcpStream`/peer (TCP) or the datagram bytes/peer (UDP) and calls `WanResolver` itself against
//! `local_addr()` (see `wan.rs`), so it can also apply `ConnectionBounds`' `read_timeout` and
//! `max_captured_bytes` to its own reads (see `bounds.rs`'s module doc for why the split sits
//! there). This module owns only what is identical for every sensor regardless of protocol: the
//! loop, panic isolation at the connection/datagram boundary, the concurrency and duration
//! bounds, never sending a UDP response, and running each handler inside an
//! [`crate::arrival::scope`] naming the port it arrived on, which `EventEmitter::append` stamps
//! onto every event the handler emits.
//!
//! A per-port bind failure is non-fatal at the sensor level, but that property is realized by the
//! *caller*: `run_tcp_listener`/`run_udp_listener` each bind exactly one address and return `Err`
//! on failure rather than panicking, so a sensor binding several configured ports in a loop and
//! logging (not propagating) an individual failure is what makes one bad port non-fatal to the
//! rest - see the design doc's "Listener lifecycle" bullet.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::admission::PerSourceLimiter;
use crate::arrival::{self, Arrival};
use crate::bounds::ConnectionBounds;
use crate::connection_tracker::ConnectionTracker;

/// Maximum size of a single UDP datagram (the IPv4/IPv6 payload ceiling), so `recv_from` never
/// silently truncates a legitimate maximum-size datagram for lack of buffer space.
const UDP_MAX_DATAGRAM: usize = 65536;

/// Backoff between retries after a transient accept/recv error, so a persistent failure (e.g. the
/// process is out of file descriptors) degrades to a slow retry loop instead of spinning a CPU
/// core at 100% retrying an error that will not clear itself instantly.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(20);

/// The error a sensor logs when a listener fails to start after its config validated: names the
/// address and the OS error, keeping the error's kind. Every sensor logs it as
/// `<sensor>: <this error>; refusing to start` (or `; skipping ...` where one failed address is
/// not fatal), so one troubleshooting entry covers every sensor.
pub fn listener_start_error(addr: SocketAddr, error: std::io::Error) -> std::io::Error {
    std::io::Error::new(
        error.kind(),
        format!("cannot start listener on {addr}: {error}"),
    )
}

/// Cap a connected socket's kernel receive and send buffers, for a handler that stops reading its
/// peer while it waits on something else (an FTP control channel during a transfer, a reply to a
/// peer that does not read).
///
/// What a peer sends while the handler is not reading waits in the kernel receive queue. That
/// memory is charged to the unit's cgroup (`memory.stat` `sock`), and no budget in the process
/// sees it: left alone, Linux autotunes the buffer upward as the handler reads quickly, so one
/// parked connection can hold a few hundred KiB and a full listener of them can push the unit past
/// `MemoryMax`. Setting `SO_RCVBUF` fixes the buffer and turns that autotuning off. The kernel
/// stores twice the value asked for (`socket(7)`), so each direction then holds about `2 * bytes`,
/// plus the one segment it admits past the limit before it starts dropping; the peer retransmits
/// what was dropped, so nothing is lost but the peer's time.
///
/// Call it right after accept, before the first read, so the buffer is never larger than this.
pub fn clamp_socket_buffers<S: std::os::fd::AsRawFd>(
    socket: &S,
    bytes: u32,
) -> std::io::Result<()> {
    let value = libc::c_int::try_from(bytes)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    for option in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        set_buffer(socket, option, value)?;
    }
    Ok(())
}

/// What the accept loop asks the kernel to hold, per connection, of replies the peer has not
/// acknowledged. The kernel stores twice this, so a full default listener (256 connections) can
/// park at most 32 MiB here; left to autotune, one socket grows to `net.ipv4.tcp_wmem`'s maximum
/// (4 MiB by default) and 64 peers that never read held 220 MB against a 256 MiB unit.
///
/// Only the send side: it is invisible to the peer. A fixed receive buffer is not, since it is the
/// window the sensor advertises, so a handler that needs one sets it itself
/// ([`clamp_socket_buffers`]).
pub const SEND_BUFFER_BYTES: libc::c_int = 64 * 1024;

fn set_buffer<S: std::os::fd::AsRawFd>(
    socket: &S,
    option: libc::c_int,
    value: libc::c_int,
) -> std::io::Result<()> {
    // SAFETY: the fd is the open socket `socket` borrows for this call, and the option value is
    // a live `c_int` whose exact size is passed as its length.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw const value).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Bind one TCP address and run its accept loop as a spawned task, returning immediately with the
/// actual bound address (useful for an ephemeral `:0` port, as every test in
/// `tests/listener_integration.rs` relies on) and a `JoinHandle` the caller can `.abort()` to stop
/// accepting. A bind failure on this one address is returned as `Err` rather than panicking; see
/// the module doc for why that alone is what makes one bad port non-fatal to a sensor as a whole.
///
/// `handler` receives the raw, unwrapped `TcpStream`, the peer address - not a WAN-resolved
/// address, not a bounded reader (see the module doc and `bounds.rs`) - and a `uuid::Uuid` v7
/// session id minted fresh for this connection, so every event a handler emits over the
/// connection's lifetime can be stamped with a stable, time-ordered identifier. It is called once
/// per accepted connection.
///
/// `per_source_cap`: `Some(n)` admits at most `n` concurrent connections per source IP (IPv4-mapped
/// IPv6 normalized), checked before the global permit so a refused source burns nothing global;
/// `None` disables it (the gateway, whose one trusted shipper opens many connections from one IP).
/// Sensors pass `Some(default_per_source_cap(bounds.max_concurrent))`.
///
/// Two bounds this function enforces directly, without the handler's cooperation:
/// - `max_concurrent`: a `tokio::sync::Semaphore` seeded with `bounds.max_concurrent` permits.
///   Accepting a connection while every permit is held refuses it immediately (the stream is
///   dropped, closing the socket) rather than queuing it - an accepted-but-waiting connection
///   would itself be the unbounded resource this cap exists to prevent.
/// - `max_duration`: the handler future runs inside `tokio::time::timeout`; once it elapses, the
///   future - and everything it owns, the connection included - is dropped in place. Wrapping the
///   future itself (rather than, say, racing a timer against the spawned task's `JoinHandle`)
///   matters: dropping a `JoinHandle` does not abort the task it refers to, so only wrapping the
///   future directly actually reclaims the connection when the bound is hit.
///
/// A handler that panics is isolated at the connection boundary and never reaches this function's
/// caller or any other in-flight connection: tokio's own task harness wraps every spawned task's
/// poll in `std::panic::catch_unwind` and reports the panic through that task's `JoinHandle`
/// rather than unwinding into the scheduler or any other task (`tokio::runtime::Builder`'s
/// `unhandled_panic` doc: "an unhandled panic ... has no impact on the runtime's execution. The
/// panic's error value is forwarded to the task's `JoinHandle` and all other spawned tasks
/// continue running" - confirmed against `tokio` 1.53.1's own `runtime/task/harness.rs`, which
/// wraps every poll in `panic::catch_unwind`). This function spawns the handler in its own task
/// and inspects that `JoinHandle`'s result purely to log the outcome, never to decide whether to
/// keep accepting - the accept loop never awaits a connection's outcome at all.
pub async fn run_tcp_listener<F, Fut>(
    addr: SocketAddr,
    bounds: ConnectionBounds,
    per_source_cap: Option<u32>,
    handler: F,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)>
where
    F: Fn(TcpStream, SocketAddr, uuid::Uuid) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    run_tcp_listener_tracked(addr, bounds, per_source_cap, None, handler).await
}

/// [`run_tcp_listener`] with the connections registered in `tracker`, so the sensor's shutdown can
/// end them in order (see [`ConnectionTracker::quiesce`]): a sensor with a capture hand-off passes
/// `handoff.connections()`, which makes `CaptureHandoff::drain` cut and record the uploads still
/// running instead of losing them. `None` tracks nothing observable (a private tracker nobody
/// quiesces).
pub async fn run_tcp_listener_tracked<F, Fut>(
    addr: SocketAddr,
    bounds: ConnectionBounds,
    per_source_cap: Option<u32>,
    tracker: Option<ConnectionTracker>,
    handler: F,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)>
where
    F: Fn(TcpStream, SocketAddr, uuid::Uuid) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let tracker = tracker.unwrap_or_default();
    let listener = TcpListener::bind(addr).await?;
    let bound_addr = listener.local_addr()?;
    let semaphore = Arc::new(Semaphore::new(bounds.max_concurrent as usize));
    let max_duration = bounds.max_duration;
    let limiter = per_source_cap.map(PerSourceLimiter::new);
    let mut source_refused: u64 = 0;
    let mut capacity_refused: u64 = 0;

    let accept_handle = tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!(local = %bound_addr, error = %e, "tcp accept error; retrying");
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            };

            // Per-source check first so a refused source never burns a global permit.
            let source_guard = match &limiter {
                Some(limiter) => match limiter.try_admit(peer) {
                    Some(guard) => Some(guard),
                    None => {
                        source_refused += 1;
                        // Power-of-two totals: a flood must not fill the log it is probing.
                        if source_refused.is_power_of_two() {
                            tracing::warn!(
                                refused_total = source_refused,
                                %peer,
                                local = %bound_addr,
                                "per-source cap reached; refusing connection"
                            );
                        }
                        drop(stream);
                        continue;
                    }
                },
                None => None,
            };

            let permit = match semaphore.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    capacity_refused += 1;
                    // Power-of-two totals, like the per-source cap above.
                    if capacity_refused.is_power_of_two() {
                        tracing::warn!(
                            refused_total = capacity_refused,
                            %peer,
                            local = %bound_addr,
                            "max_concurrent reached; refusing connection"
                        );
                    }
                    drop(stream);
                    continue;
                }
            };

            // A connection served without the cap could hold megabytes no budget in the process
            // sees, so one that cannot take it is not served.
            if let Err(error) = set_buffer(&stream, libc::SO_SNDBUF, SEND_BUFFER_BYTES) {
                tracing::warn!(%peer, %error, local = %bound_addr, "cannot cap the socket's send buffer; closing");
                continue;
            }

            let session_id = uuid::Uuid::now_v7();
            // The accepted socket's own local port. It cannot differ from the bound port on any
            // socket this loop accepts, so the bound port is an exact stand-in when the lookup
            // fails on an already-broken socket, rather than leaving the event unattributed.
            let local_port = stream
                .local_addr()
                .map_or(bound_addr.port(), |local| local.port());
            let fut = arrival::scope(
                Arrival::from_peer(local_port, peer.port()),
                handler(stream, peer, session_id),
            );
            // Registered before the spawn so a connection is never live but uncounted.
            let tracked = tracker.register();
            let run_tracker = tracker.clone();
            tokio::spawn(async move {
                // Held for the connection's whole lifetime; dropped (releasing the permit, the
                // per-source slot and the tracker slot) when this outer task ends, which happens
                // only once the inner task below has already finished one way or another.
                let _permit = permit;
                let _source_guard = source_guard;
                let _tracked = tracked;
                let inner = tokio::spawn(async move {
                    run_tracker
                        .run(tokio::time::timeout(max_duration, fut))
                        .await
                });
                match inner.await {
                    Ok(Some(Ok(()))) => {}
                    Ok(None) => {
                        tracing::debug!(%peer, "connection cancelled by shutdown");
                    }
                    Ok(Some(Err(_elapsed))) => {
                        // Any scanner can hold a connection open this long, so a line per
                        // connection would let one fill the journal.
                        tracing::debug!(%peer, "handler exceeded max_duration; connection dropped");
                    }
                    Err(join_err) if join_err.is_panic() => {
                        tracing::error!(
                            %peer,
                            error = %join_err,
                            "sensor handler panicked; connection dropped"
                        );
                    }
                    Err(join_err) => {
                        tracing::debug!(%peer, "handler task did not complete: {join_err}");
                    }
                }
            });
        }
    });

    Ok((bound_addr, accept_handle))
}

/// Bind one UDP address and run its receive loop as a spawned task, returning immediately with
/// the actual bound address and a `JoinHandle` the caller can `.abort()`. Mirrors
/// `run_tcp_listener`'s bind-failure and panic-isolation behavior for datagrams; see its doc for
/// both.
///
/// There is no `send_to` call anywhere in this function's body, and the socket it owns is moved
/// into the receive loop alone - `handler` is never given a way to reach it either, since it
/// receives only the datagram bytes and the peer address, not the socket. A UDP sensor therefore
/// cannot answer a probe even by mistake: the capability to respond does not exist in this
/// listener, which is the construction guarantee the design doc's "passive-only" invariant asks
/// for (see `internal/design/02-sensor-framework.md`'s "Catch-all listener": "UDP is log-only ...
/// sends nothing back, by construction").
///
/// `handler` is called once per received datagram, each in its own spawned task (not inline in the
/// receive loop), for the same two reasons `run_tcp_listener` isolates each connection: a
/// panicking handler must not crash the loop that is still supposed to keep draining the socket,
/// and a slow handler must not delay the next `recv_from` call (a UDP socket's kernel receive
/// buffer is finite; not draining it promptly risks silently dropped datagrams under load, the
/// same failure shape the design doc's off-response-path capture hand-off exists to avoid on the
/// emit side).
pub async fn run_udp_listener<F, Fut>(
    addr: SocketAddr,
    bounds: ConnectionBounds,
    per_source_cap: Option<u32>,
    handler: F,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)>
where
    F: Fn(Vec<u8>, SocketAddr) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let socket = UdpSocket::bind(addr).await?;
    let bound_addr = socket.local_addr()?;
    // Bound in-flight datagram handlers and their runtime, mirroring run_tcp_listener: without this
    // a datagram flood spawns unbounded tasks (each datagram spawns two) and a wedged handler runs
    // forever. A datagram that cannot get a permit is dropped - UDP is lossy anyway, and the socket
    // keeps draining so its kernel receive buffer does not back up.
    let semaphore = Arc::new(Semaphore::new(bounds.max_concurrent as usize));
    let max_duration = bounds.max_duration;
    let limiter = per_source_cap.map(PerSourceLimiter::new);
    let mut source_refused: u64 = 0;
    let mut capacity_refused: u64 = 0;

    let recv_handle = tokio::spawn(async move {
        let mut buf = vec![0u8; UDP_MAX_DATAGRAM];
        loop {
            let (n, peer) = match socket.recv_from(&mut buf).await {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!(local = %bound_addr, error = %e, "udp recv error; retrying");
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            };
            let source_guard = match &limiter {
                Some(limiter) => match limiter.try_admit(peer) {
                    Some(guard) => Some(guard),
                    None => {
                        source_refused += 1;
                        if source_refused.is_power_of_two() {
                            tracing::warn!(
                                refused_total = source_refused,
                                local = %bound_addr, %peer,
                                "udp per-source cap reached; dropping datagram"
                            );
                        }
                        continue;
                    }
                },
                None => None,
            };
            let permit = match semaphore.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    capacity_refused += 1;
                    if capacity_refused.is_power_of_two() {
                        tracing::warn!(
                            refused_total = capacity_refused,
                            local = %bound_addr, %peer,
                            "udp max_concurrent reached; dropping datagram"
                        );
                    }
                    continue;
                }
            };
            let data = buf[..n].to_vec();
            let fut = arrival::scope(
                Arrival::from_peer(bound_addr.port(), peer.port()),
                handler(data, peer),
            );
            tokio::spawn(async move {
                let _permit = permit; // released when this handler task ends
                let _source_guard = source_guard;
                let inner =
                    tokio::spawn(async move { tokio::time::timeout(max_duration, fut).await });
                match inner.await {
                    Ok(_) => {}
                    Err(join_err) if join_err.is_panic() => {
                        tracing::error!(%peer, error = %join_err, "sensor udp handler panicked");
                    }
                    Err(join_err) => {
                        tracing::debug!(%peer, "udp handler task did not complete: {join_err}");
                    }
                }
            });
        }
    });

    Ok((bound_addr, recv_handle))
}

/// Resolves when the process receives SIGINT (`Ctrl+C`) or, on Unix, SIGTERM (what `systemctl
/// stop` sends - not SIGINT - to the hardened service units `internal/design/02-sensor-framework.
/// md`'s "Isolation and deployment" section ships). A sensor's `main.rs` races this against
/// continued serving, then aborts every listener `JoinHandle` it is holding. A sensor that has a
/// capture worker then calls `CaptureHandoff::drain`, which first lets the tracked connections
/// finish or cancels them (their Drop-time submit records what they had buffered, marked cut) and
/// then writes the queue before the process exits (see `handoff.rs`'s module doc). This
/// function's only job is to resolve at the right time.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut term) => {
                term.recv().await;
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "failed to install SIGTERM handler; shutdown_signal now waits on SIGINT only"
                );
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

/// Normalize an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) down to its plain IPv4 form, port
/// preserved. A dual-stack listener bound to `[::]` reports an IPv4 client's `local_addr()`/
/// `peer_addr()` in this mapped form; left unnormalized, a `WanResolver` map keyed on plain IPv4
/// addresses silently never matches it, since `HashMap<IpAddr, IpAddr>` treats
/// `IpAddr::V4(a.b.c.d)` and `IpAddr::V6(::ffff:a.b.c.d)` as unequal keys even though they name the
/// same host (this is the deferred item recorded against Task 3). A genuine IPv6 address outside
/// the `::ffff:0:0/96` mapped range, and any address already IPv4, pass through unchanged.
///
/// This listener never calls it itself (it hands the handler the raw, un-normalized stream/peer -
/// see the module doc), so it closes the deferred item only as far as this module can own it:
/// every sensor handler that calls `WanResolver::resolve` or stamps `source_ip` from
/// `TcpStream::local_addr()`/`peer_addr()` (or the UDP equivalent's `peer` argument) must route
/// the address through this first, or the mapping gap this function fixes persists in practice
/// despite the fix existing. See the task report's Concerns section.
pub fn normalize_dual_stack(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_dual_stack_unmaps_ipv4_mapped_ipv6() {
        let addr: SocketAddr = "[::ffff:203.0.113.7]:4242".parse().unwrap();
        assert_eq!(
            normalize_dual_stack(addr),
            "203.0.113.7:4242".parse().unwrap()
        );
    }

    #[test]
    fn normalize_dual_stack_leaves_plain_ipv4_unchanged() {
        let addr: SocketAddr = "203.0.113.7:4242".parse().unwrap();
        assert_eq!(normalize_dual_stack(addr), addr);
    }

    #[test]
    fn normalize_dual_stack_leaves_genuine_ipv6_unchanged() {
        // 2001:db8::1 is not in the ::ffff:0:0/96 mapped range - must pass through untouched.
        let addr: SocketAddr = "[2001:db8::1]:4242".parse().unwrap();
        assert_eq!(normalize_dual_stack(addr), addr);
    }

    #[tokio::test]
    async fn listener_start_error_names_the_address_and_the_os_error() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = taken.local_addr().unwrap();
        let os_error = TcpListener::bind(addr).await.unwrap_err();
        let os_text = os_error.to_string();
        let error = listener_start_error(addr, os_error);
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        assert_eq!(
            error.to_string(),
            format!("cannot start listener on {addr}: {os_text}")
        );
    }

    fn socket_option(stream: &TcpStream, option: libc::c_int) -> libc::c_int {
        use std::os::fd::AsRawFd;
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: the stream's fd is open for this call; `value` and `len` are live and sized.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw mut value).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
        value
    }

    /// A peer that never reads: what the handler can write before it blocks is what the kernel
    /// holds for that peer. Through the accept loop it is bounded; autotuned, it is megabytes.
    #[tokio::test]
    async fn a_peer_that_never_reads_can_park_only_the_capped_send_buffer() {
        let bounds = ConnectionBounds {
            read_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(10),
            max_duration: Duration::from_secs(30),
            max_captured_bytes: 1024,
            max_concurrent: 4,
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let (addr, handle) = run_tcp_listener(
            "127.0.0.1:0".parse().unwrap(),
            bounds,
            None,
            move |mut stream, _peer, _session| {
                let tx = tx.clone();
                async move {
                    use tokio::io::AsyncWriteExt;
                    let option = socket_option(&stream, libc::SO_SNDBUF);
                    let chunk = [b'x'; 4096];
                    let mut parked = 0usize;
                    while let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(500), stream.write(&chunk)).await
                    {
                        parked += n;
                    }
                    tx.send((option, parked)).await.unwrap();
                }
            },
        )
        .await
        .unwrap();

        // The peer's own receive buffer is fixed small so that what is counted is this side's.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let _client = socket.connect(addr).await.unwrap();
        let (option, parked) = rx.recv().await.unwrap();
        assert_eq!(option, 2 * SEND_BUFFER_BYTES);
        assert!(
            parked > 0 && parked < 512 * 1024,
            "{parked} bytes were accepted for a peer that reads nothing"
        );
        handle.abort();
    }

    #[tokio::test]
    async fn clamp_socket_buffers_fixes_both_directions_and_refuses_an_unrepresentable_size() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        clamp_socket_buffers(&accepted, 16 * 1024).unwrap();
        // Linux stores twice the value asked for.
        assert_eq!(socket_option(&accepted, libc::SO_RCVBUF), 32 * 1024);
        assert_eq!(socket_option(&accepted, libc::SO_SNDBUF), 32 * 1024);
        assert_eq!(
            clamp_socket_buffers(&accepted, u32::MAX)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        drop(client);
    }
}
