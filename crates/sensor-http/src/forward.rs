//! In-path reverse-proxy mode: `sensor-http` sits between real traffic and an existing web server,
//! forwards every request to it, records the same two events the honeypot mode records, and answers
//! as exactly one well-known proxy product (nginx or HAProxy), never both.
//!
//! Selected by `PROPOLIS_HTTP_UPSTREAM`; without it the sensor is the honeypot persona
//! (`handler.rs`). Nothing here blocks a request: the classifier only tags it
//! (`event::request_event`), and a source reaches the blocklist feed only through operator
//! approval, as in every other mode.
//!
//! Design constraints:
//! - Forwarding never waits on classification beyond one bounded log append, and a request whose
//!   client cannot be attributed is still forwarded (and recorded for nobody).
//! - At most [`MAX_BODY_CAPTURE`](crate::event::MAX_BODY_CAPTURE) bytes of a request body are
//!   copied for the event; the body itself streams through unchanged.
//! - One upstream connection per request. The upstream driver lives inside the response body
//!   (`DriveBody`), so it is charged to the client connection's session and dies with it.
//! - Upgraded connections (WebSocket) are bridged by tasks that the connection handler waits for,
//!   so they keep their listener slot and are bounded by `max_duration`.

use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::header::{HOST, HeaderMap, HeaderName, HeaderValue, UPGRADE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Version};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use sensor_framework::listener::normalize_dual_stack;
use sensor_framework::session_memory;
use sensor_framework::{ConnectionBounds, EventEmitter, Uuid, WanResolver};

use crate::event::{MAX_BODY_CAPTURE, RequestFacts, connection_event, request_event};
use crate::proxy::TrustedProxies;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type RespBody = UnsyncBoxBody<Bytes, BoxError>;
type Driver = Pin<Box<dyn Future<Output = hyper::Result<()>> + Send>>;

/// The request line and headers kept as text for the classifier.
const MAX_HEAD: usize = 32 * 1024;
/// The longest a request waits on the event log before it is forwarded anyway.
const EMIT_BOUND: Duration = Duration::from_millis(250);
const MAX_SERVER_TOKEN: usize = 64;
pub const DEFAULT_SERVER_TOKEN: &str = "nginx/1.18.0 (Ubuntu)";

/// Hop-by-hop headers (RFC 9110 section 7.6.1) plus the proxy-auth pair: they address this hop.
const HOP_BY_HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
];
/// Headers that name the client. A client's own copies are never forwarded: the origin would
/// believe whatever the client said.
const CLIENT_ID: [&str; 6] = [
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-real-ip",
    "forwarded",
];

/// The one product this proxy presents itself as. Never both: a banner from one and an error page
/// from the other is the tell this exists to avoid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    /// `Server: <token>` on every response, nginx's error pages with the same token in the footer.
    Nginx,
    /// No `Server` header (the origin's is removed), HAProxy's built-in error pages.
    Haproxy,
}

impl Identity {
    pub fn parse(raw: &str) -> Option<Identity> {
        match raw {
            "nginx" => Some(Identity::Nginx),
            "haproxy" => Some(Identity::Haproxy),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ForwardConfig {
    pub upstream: SocketAddr,
    pub identity: Identity,
    /// The `Server` token, for [`Identity::Nginx`]; ignored for HAProxy.
    pub server_token: String,
    pub connect_timeout: Duration,
    /// How long the origin has to send its response head.
    pub response_timeout: Duration,
}

/// A `Server` token an nginx would send: `nginx/<version>` with optional printable text after it.
pub fn valid_server_token(token: &str) -> bool {
    token.starts_with("nginx/")
        && token.len() > "nginx/".len()
        && token.len() <= MAX_SERVER_TOKEN
        && token.bytes().all(|b| (0x20..0x7f).contains(&b))
}

#[derive(Default)]
struct Capture {
    buf: Vec<u8>,
    seen: usize,
}

/// The request body as it streams to the origin; a bounded prefix is copied aside.
struct Tap {
    inner: Incoming,
    cap: Arc<Mutex<Capture>>,
}

impl Body for Tap {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled
            && let Some(data) = frame.data_ref()
        {
            let mut cap = self.cap.lock().unwrap_or_else(PoisonError::into_inner);
            cap.seen = cap.seen.saturating_add(data.len());
            let room = MAX_BODY_CAPTURE.saturating_sub(cap.buf.len());
            cap.buf.extend_from_slice(&data[..data.len().min(room)]);
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The origin's response body together with the task that drives the upstream connection, so the
/// connection is polled exactly while someone reads the body and is dropped with it.
struct DriveBody {
    body: Incoming,
    driver: Option<Driver>,
}

impl Body for DriveBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        if let Some(driver) = this.driver.as_mut()
            && driver.as_mut().poll(cx).is_ready()
        {
            this.driver = None;
        }
        Pin::new(&mut this.body)
            .poll_frame(cx)
            .map(|o| o.map(|r| r.map_err(|e| Box::new(e) as BoxError)))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Ctx {
    peer_ip: IpAddr,
    via_proxy: bool,
    proxies: Arc<TrustedProxies>,
    wan_ip: Option<IpAddr>,
    tls: bool,
    session_id: Uuid,
    emitter: Arc<EventEmitter>,
    fwd: Arc<ForwardConfig>,
    max_duration: Duration,
    conn_logged: AtomicBool,
    /// Tasks of an upgraded connection: the upstream driver, then the bridge.
    upgrade_tasks: Mutex<Vec<AbortOnDrop>>,
}

/// What a request was, kept until its event is written.
struct Snapshot {
    method: String,
    path: String,
    query: Option<String>,
    head: String,
    headers: HeaderMap,
    declared: usize,
}

// Same uniform handler shape as the honeypot handler plus the forwarding config.
#[allow(clippy::too_many_arguments)]
pub async fn handle_connection<S>(
    stream: S,
    peer_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    tls: bool,
    session_id: Uuid,
    emitter: Arc<EventEmitter>,
    wan_resolver: Arc<WanResolver>,
    bounds: ConnectionBounds,
    proxies: Arc<TrustedProxies>,
    fwd: Arc<ForwardConfig>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if session_memory::unaccounted_session() {
        return;
    }
    let peer_ip = normalize_dual_stack(peer_addr).ip();
    let wan_ip = local_addr
        .map(normalize_dual_stack)
        .and_then(|local| wan_resolver.resolve(local.ip()));
    let ctx = Arc::new(Ctx {
        peer_ip,
        via_proxy: proxies.contains(peer_ip),
        proxies,
        wan_ip,
        tls,
        session_id,
        emitter,
        fwd,
        max_duration: bounds.max_duration,
        conn_logged: AtomicBool::new(false),
        upgrade_tasks: Mutex::new(Vec::new()),
    });

    let service = {
        let ctx = ctx.clone();
        service_fn(move |req: Request<Incoming>| {
            let ctx = ctx.clone();
            async move { Ok::<_, Infallible>(serve(req, ctx).await) }
        })
    };
    let served = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(bounds.read_timeout)
        .title_case_headers(true)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
    if let Err(e) = served {
        tracing::debug!(%peer_addr, error = %e, "http proxy: client connection ended with an error");
    }

    // An upgraded connection's bridge outlives the HTTP exchange; waiting here keeps the listener
    // slot and session accounting until it ends. Dropping this future aborts it (AbortOnDrop).
    let mut tasks = std::mem::take(
        &mut *ctx
            .upgrade_tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
    );
    if let Some(bridge) = tasks.last_mut() {
        let _ = (&mut bridge.0).await;
    }
}

async fn serve(mut req: Request<Incoming>, ctx: Arc<Ctx>) -> Response<RespBody> {
    let cfg = ctx.fwd.clone();

    // Who the client is. A listed proxy's connection names its client only in a single
    // `X-Forwarded-For` line; if that is unreadable the request is still forwarded (a monitor must
    // not break the site) but recorded for nobody, never for the proxy's own address.
    let client: Option<IpAddr> = if ctx.via_proxy {
        let lines = req.headers().get_all("x-forwarded-for").iter().count();
        (lines == 1)
            .then(|| req.headers().get("x-forwarded-for"))
            .flatten()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| ctx.proxies.client_from_xff(v))
    } else {
        Some(ctx.peer_ip)
    };
    match client {
        Some(client) => ensure_connection_event(&ctx, client).await,
        None => tracing::warn!(
            peer = %ctx.peer_ip,
            "http proxy: trusted proxy sent no readable X-Forwarded-For; request forwarded but not recorded"
        ),
    }

    let is_upgrade = wants_upgrade(req.headers());
    let client_upgrade = is_upgrade.then(|| hyper::upgrade::on(&mut req));
    let (mut parts, body) = req.into_parts();
    let snap = snapshot(&parts);
    let capture = Arc::new(Mutex::new(Capture::default()));

    if parts.method == Method::CONNECT {
        record(&ctx, &snap, &capture, client).await;
        return error_page(&cfg, StatusCode::BAD_REQUEST);
    }

    let mut headers = std::mem::take(&mut parts.headers);
    strip_request_headers(&mut headers, is_upgrade);
    let attributed = client.unwrap_or(ctx.peer_ip);
    let forwarded_for = match (ctx.via_proxy, snap.headers.get("x-forwarded-for")) {
        (true, Some(prior)) => format!(
            "{}, {}",
            String::from_utf8_lossy(prior.as_bytes()),
            ctx.peer_ip
        ),
        _ => ctx.peer_ip.to_string(),
    };
    set_header(&mut headers, "x-forwarded-for", &forwarded_for);
    set_header(&mut headers, "x-real-ip", &attributed.to_string());
    set_header(
        &mut headers,
        "x-forwarded-proto",
        if ctx.tls { "https" } else { "http" },
    );
    if !headers.contains_key(HOST)
        && let Some(authority) = parts.uri.authority()
    {
        set_header(&mut headers, "host", authority.as_str());
    }

    let target = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let built = Request::builder()
        .method(parts.method.clone())
        .uri(target)
        .version(Version::HTTP_11)
        .body(Tap {
            inner: body,
            cap: capture.clone(),
        });
    let Ok(mut upstream_req) = built else {
        record(&ctx, &snap, &capture, client).await;
        return error_page(&cfg, StatusCode::BAD_REQUEST);
    };
    *upstream_req.headers_mut() = headers;

    let tcp = match timeout(cfg.connect_timeout, TcpStream::connect(cfg.upstream)).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(e)) => {
            tracing::warn!(upstream = %cfg.upstream, error = %e, "http proxy: upstream connect failed");
            return fail(&ctx, &snap, &capture, client, StatusCode::BAD_GATEWAY).await;
        }
        Err(_) => {
            return fail(&ctx, &snap, &capture, client, StatusCode::GATEWAY_TIMEOUT).await;
        }
    };
    let _ = tcp.set_nodelay(true);
    let Ok((mut sender, conn)) = hyper::client::conn::http1::Builder::new()
        .title_case_headers(true)
        .handshake::<_, Tap>(TokioIo::new(tcp))
        .await
    else {
        return fail(&ctx, &snap, &capture, client, StatusCode::BAD_GATEWAY).await;
    };
    let mut driver: Driver = if is_upgrade {
        Box::pin(conn.with_upgrades())
    } else {
        Box::pin(conn)
    };

    // The response may arrive in the same poll in which the origin's connection ends (an origin
    // that answers and closes): when the driver finishes first, the request future gets one last
    // poll before the exchange is called failed.
    let mut driver_done = false;
    let head = timeout(cfg.response_timeout, async {
        let exchange = async {
            sender.ready().await.ok()?;
            sender.send_request(upstream_req).await.ok()
        };
        tokio::pin!(exchange);
        tokio::select! {
            biased;
            r = &mut exchange => r,
            _ = &mut driver => {
                driver_done = true;
                std::future::poll_fn(|cx| match exchange.as_mut().poll(cx) {
                    Poll::Ready(r) => Poll::Ready(r),
                    Poll::Pending => Poll::Ready(None),
                })
                .await
            }
        }
    })
    .await;
    let response = match head {
        Ok(Some(response)) => response,
        Ok(None) => return fail(&ctx, &snap, &capture, client, StatusCode::BAD_GATEWAY).await,
        Err(_) => return fail(&ctx, &snap, &capture, client, StatusCode::GATEWAY_TIMEOUT).await,
    };

    record(&ctx, &snap, &capture, client).await;

    let switching = response.status() == StatusCode::SWITCHING_PROTOCOLS;
    if switching && !is_upgrade {
        return error_page(&cfg, StatusCode::BAD_GATEWAY);
    }
    let (mut rparts, rbody) = response.into_parts();
    rewrite_response_headers(&mut rparts.headers, &cfg, switching);

    if switching {
        let mut upstream_res = Response::from_parts(rparts.clone(), rbody);
        let upstream_upgrade = hyper::upgrade::on(&mut upstream_res);
        let max = ctx.max_duration;
        // For an upgrade the driver normally ends when the connection is handed over.
        let driver_task = tokio::spawn(async move {
            if !driver_done {
                let _ = timeout(max, driver).await;
            }
        });
        let bridge_task = tokio::spawn(async move {
            let Some(client_upgrade) = client_upgrade else {
                return;
            };
            let (c, u) = tokio::join!(client_upgrade, upstream_upgrade);
            if let (Ok(c), Ok(u)) = (c, u) {
                let (mut c, mut u) = (TokioIo::new(c), TokioIo::new(u));
                let _ = timeout(max, tokio::io::copy_bidirectional(&mut c, &mut u)).await;
            }
        });
        ctx.upgrade_tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend([AbortOnDrop(driver_task), AbortOnDrop(bridge_task)]);
        let mut out = Response::new(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync());
        *out.status_mut() = rparts.status;
        *out.headers_mut() = rparts.headers;
        return out;
    }

    let body = DriveBody {
        body: rbody,
        driver: (!driver_done).then_some(driver),
    };
    Response::from_parts(rparts, body.boxed_unsync())
}

async fn fail(
    ctx: &Ctx,
    snap: &Snapshot,
    capture: &Mutex<Capture>,
    client: Option<IpAddr>,
    status: StatusCode,
) -> Response<RespBody> {
    record(ctx, snap, capture, client).await;
    error_page(&ctx.fwd, status)
}

async fn ensure_connection_event(ctx: &Ctx, client: IpAddr) {
    if ctx.conn_logged.swap(true, Ordering::AcqRel) {
        return;
    }
    let event = connection_event(client, ctx.wan_ip, ctx.session_id, ctx.tls);
    append(ctx, &event).await;
}

/// The request event: classified from the raw request, with the body prefix captured so far.
async fn record(ctx: &Ctx, snap: &Snapshot, capture: &Mutex<Capture>, client: Option<IpAddr>) {
    let Some(client) = client else {
        return;
    };
    let (body, seen) = {
        let cap = capture.lock().unwrap_or_else(PoisonError::into_inner);
        (cap.buf.clone(), cap.seen)
    };
    let event = request_event(
        &RequestFacts {
            method: &snap.method,
            path: &snap.path,
            query: snap.query.as_deref(),
            head: &snap.head,
            header: &|name| {
                snap.headers
                    .get(name)
                    .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            },
            body: &body,
            body_declared: snap.declared,
            body_received: seen,
            forwarded: true,
        },
        client,
        ctx.wan_ip,
        ctx.session_id,
        ctx.tls,
    );
    append(ctx, &event).await;
}

async fn append(ctx: &Ctx, event: &sensor_wire::SensorEvent) {
    match timeout(EMIT_BOUND, ctx.emitter.append(event)).await {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => tracing::error!("http proxy: failed to append event"),
        Err(_) => tracing::warn!("http proxy: event log slow; request forwarded without waiting"),
    }
}

fn snapshot(parts: &hyper::http::request::Parts) -> Snapshot {
    let mut head = format!("{} {} {:?}\r\n", parts.method, parts.uri, parts.version);
    for (name, value) in &parts.headers {
        if head.len() >= MAX_HEAD {
            break;
        }
        head.push_str(name.as_str());
        head.push_str(": ");
        head.push_str(&String::from_utf8_lossy(value.as_bytes()));
        head.push_str("\r\n");
    }
    let declared = parts
        .headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    Snapshot {
        method: parts.method.as_str().to_owned(),
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().map(str::to_owned),
        head,
        headers: parts.headers.clone(),
        declared,
    }
}

fn connection_tokens(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

fn wants_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(UPGRADE) && connection_tokens(headers).iter().any(|t| t == "upgrade")
}

fn set_header(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(HeaderName::from_static(name), value);
    }
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    for token in connection_tokens(headers) {
        if let Ok(name) = HeaderName::from_bytes(token.as_bytes()) {
            headers.remove(name);
        }
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
}

/// The request as the origin should see it: no hop-by-hop headers, none of the client's own
/// forwarding headers. An upgrade request keeps `Upgrade` and is re-marked `Connection: upgrade`.
fn strip_request_headers(headers: &mut HeaderMap, keep_upgrade: bool) {
    // `Connection: upgrade` names the `Upgrade` header as hop-by-hop; an upgrade request puts it
    // back after the strip.
    let upgrade = keep_upgrade
        .then(|| headers.get(UPGRADE).cloned())
        .flatten();
    strip_hop_by_hop(headers);
    headers.remove(UPGRADE);
    for name in CLIENT_ID {
        headers.remove(name);
    }
    if let Some(upgrade) = upgrade {
        headers.insert(UPGRADE, upgrade);
        set_header(headers, "connection", "upgrade");
    }
}

/// The response as this proxy presents it: hop-by-hop headers removed (kept for a 101), and the
/// one identity applied: nginx's `Server` token, or no `Server` at all for HAProxy.
fn rewrite_response_headers(headers: &mut HeaderMap, cfg: &ForwardConfig, switching: bool) {
    if !switching {
        strip_hop_by_hop(headers);
        headers.remove(UPGRADE);
    }
    match cfg.identity {
        Identity::Nginx => {
            if let Ok(token) = HeaderValue::from_str(&cfg.server_token) {
                headers.insert(hyper::header::SERVER, token);
            }
        }
        Identity::Haproxy => {
            headers.remove(hyper::header::SERVER);
        }
    }
}

fn reason(status: StatusCode) -> &'static str {
    match status {
        StatusCode::BAD_REQUEST => "Bad Request",
        StatusCode::BAD_GATEWAY => "Bad Gateway",
        _ => "Gateway Time-out",
    }
}

/// The page the chosen product generates for `status` (400, 502 or 504).
fn error_body(
    cfg: &ForwardConfig,
    status: StatusCode,
) -> (String, Vec<(&'static str, &'static str)>) {
    match cfg.identity {
        Identity::Nginx => {
            let code = status.as_u16();
            let reason = reason(status);
            (
                format!(
                    "<html>\r\n<head><title>{code} {reason}</title></head>\r\n<body>\r\n<center><h1>{code} {reason}</h1></center>\r\n<hr><center>{}</center>\r\n</body>\r\n</html>\r\n",
                    cfg.server_token
                ),
                vec![("content-type", "text/html")],
            )
        }
        // HAProxy's built-in pages (src/http.c, checked 2026-11-29 against 3.5-dev).
        Identity::Haproxy => {
            let body = match status {
                StatusCode::BAD_REQUEST => {
                    "<html><body><h1>400 Bad request</h1>\nYour browser sent an invalid request.\n</body></html>\n"
                }
                StatusCode::BAD_GATEWAY => {
                    "<html><body><h1>502 Bad Gateway</h1>\nThe server returned an invalid or incomplete response.\n</body></html>\n"
                }
                _ => {
                    "<html><body><h1>504 Gateway Time-out</h1>\nThe server didn't respond in time.\n</body></html>\n"
                }
            };
            (
                body.to_owned(),
                vec![("cache-control", "no-cache"), ("content-type", "text/html")],
            )
        }
    }
}

fn error_page(cfg: &ForwardConfig, status: StatusCode) -> Response<RespBody> {
    let (body, headers) = error_body(cfg, status);
    let mut response = Response::new(
        Full::new(Bytes::from(body))
            .map_err(|e| match e {})
            .boxed_unsync(),
    );
    *response.status_mut() = status;
    for (name, value) in headers {
        response.headers_mut().insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    if cfg.identity == Identity::Nginx
        && let Ok(token) = HeaderValue::from_str(&cfg.server_token)
    {
        response.headers_mut().insert(hyper::header::SERVER, token);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(identity: Identity) -> ForwardConfig {
        ForwardConfig {
            upstream: "127.0.0.1:1".parse().unwrap(),
            identity,
            server_token: DEFAULT_SERVER_TOKEN.to_owned(),
            connect_timeout: Duration::from_secs(1),
            response_timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn server_tokens_must_look_like_nginx() {
        assert!(valid_server_token("nginx/1.18.0 (Ubuntu)"));
        assert!(valid_server_token("nginx/1.14.0"));
        for bad in [
            "",
            "nginx/",
            "Apache/2.4",
            "nginx/1.18\r\nX: y",
            "nginx/\u{e9}",
        ] {
            assert!(!valid_server_token(bad), "{bad:?}");
        }
        assert!(!valid_server_token(&format!("nginx/{}", "1".repeat(80))));
    }

    #[test]
    fn identities_parse_exactly() {
        assert_eq!(Identity::parse("nginx"), Some(Identity::Nginx));
        assert_eq!(Identity::parse("haproxy"), Some(Identity::Haproxy));
        for bad in ["", "Nginx", "passthrough", "nginx,haproxy"] {
            assert_eq!(Identity::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn request_headers_lose_hop_by_hop_and_client_supplied_forwarding() {
        let mut h = HeaderMap::new();
        for (n, v) in [
            ("connection", "keep-alive, x-private"),
            ("x-private", "1"),
            ("keep-alive", "timeout=5"),
            ("proxy-authorization", "Basic eDp5"),
            ("x-forwarded-for", "6.6.6.6"),
            ("x-real-ip", "6.6.6.6"),
            ("forwarded", "for=6.6.6.6"),
            ("upgrade", "websocket"),
            ("user-agent", "curl/8"),
        ] {
            h.insert(
                HeaderName::from_bytes(n.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        strip_request_headers(&mut h, false);
        let names: Vec<_> = h.keys().map(|k| k.as_str()).collect();
        assert_eq!(names, ["user-agent"]);
    }

    #[test]
    fn an_upgrade_request_keeps_its_upgrade() {
        let mut h = HeaderMap::new();
        h.insert("connection", "keep-alive, Upgrade".parse().unwrap());
        h.insert("upgrade", "websocket".parse().unwrap());
        assert!(wants_upgrade(&h));
        strip_request_headers(&mut h, true);
        assert_eq!(h.get("connection").unwrap(), "upgrade");
        assert_eq!(h.get("upgrade").unwrap(), "websocket");
        assert!(!wants_upgrade(&HeaderMap::new()));
    }

    #[test]
    fn exactly_one_identity_shows_in_responses_and_pages() {
        let nginx = cfg(Identity::Nginx);
        let mut h = HeaderMap::new();
        h.insert("server", "Apache/2.4.41".parse().unwrap());
        h.insert("connection", "close".parse().unwrap());
        rewrite_response_headers(&mut h, &nginx, false);
        assert_eq!(h.get("server").unwrap(), DEFAULT_SERVER_TOKEN);
        assert!(!h.contains_key("connection"));
        let (body, _) = error_body(&nginx, StatusCode::BAD_GATEWAY);
        assert!(body.contains("502 Bad Gateway") && body.contains(DEFAULT_SERVER_TOKEN));
        assert!(!body.to_ascii_lowercase().contains("haproxy"));

        let ha = cfg(Identity::Haproxy);
        let mut h = HeaderMap::new();
        h.insert("server", "nginx/1.25.0".parse().unwrap());
        rewrite_response_headers(&mut h, &ha, false);
        assert!(!h.contains_key("server"));
        for status in [
            StatusCode::BAD_REQUEST,
            StatusCode::BAD_GATEWAY,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            let (body, _) = error_body(&ha, status);
            assert!(!body.to_ascii_lowercase().contains("nginx"), "{status}");
        }
        let page = error_page(&ha, StatusCode::BAD_GATEWAY);
        assert!(!page.headers().contains_key("server"));
    }
}
