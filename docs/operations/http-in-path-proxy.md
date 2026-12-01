<!--
title: HTTP in-path proxy
audience: deployer
status: current
owner: maintainer
applies-to: 1.0.0 (untagged; latest tag v0.1.0)
last-verified: 2026-11-30
-->

# HTTP in-path proxy in front of an existing web server

`sensor-http` has two modes, chosen by one variable. Without `PROPOLIS_HTTP_UPSTREAM` it is the
honeypot persona and answers every request itself. With it, the sensor is a reverse proxy: real
traffic reaches the sensor, the sensor forwards each request to the existing web server, relays the
answer, and records what it saw. The web server needs no change beyond moving to an address only
the sensor can reach.

Nothing here blocks a request. A matched request is tagged and recorded; the source reaches the
blocklist feed only after operator approval, as in every other mode
([scoring and feed](../reference/scoring-and-feed.md)). To watch a site without being in its path,
use the [mirror monitor](http-monitor-proxy.md) instead.

## Setup

1. Move the real web server off the public address: bind it to loopback or an internal address, for
   example `127.0.0.1:8080`, so only the sensor reaches it.
2. In `/etc/propolis/http.env` (see [environment variables](../reference/environment-variables.md)):

   ```
   PROPOLIS_HTTP_BIND=0.0.0.0:80
   PROPOLIS_HTTP_UPSTREAM=127.0.0.1:8080
   PROPOLIS_HTTP_PROXY_IDENTITY=nginx
   ```

   For HTTPS, give the sensor the cert and key of the site (`PROPOLIS_HTTP_TLS_BIND`,
   `PROPOLIS_HTTP_TLS_CERT`, `PROPOLIS_HTTP_TLS_KEY`). The sensor terminates TLS and speaks plain
   HTTP to the upstream; it does not speak TLS to the upstream.
3. `systemctl restart sensor-http`, then request a page through the sensor. The page comes from the
   real site, and the sensor's log holds a `connection` and a `command_exec` event with the
   client's address.

To go back to the honeypot persona, unset `PROPOLIS_HTTP_UPSTREAM` (and the other proxy variables,
which are refused without it) and restart.

## Identity: one product, never both

The proxy presents itself as exactly one product, so a scanner sees one consistent server.

| | `nginx` (default) | `haproxy` |
|---|---|---|
| `Server` header | `PROPOLIS_HTTP_PROXY_SERVER_TOKEN` (default `nginx/1.18.0 (Ubuntu)`), replacing the origin's | none; the origin's is removed |
| 400, 502, 504 pages | nginx's generated pages, the token in the footer | HAProxy's built-in pages |

The origin's own `Server` header never shows through in either identity, so an Apache or Node origin
is not announced next to a different proxy's error page
(`crates/sensor-http/src/forward.rs#rewrite_response_headers`,
`crates/sensor-http/src/forward.rs#error_body`). A token is accepted only with the `nginx`
identity: HAProxy sends no version, so there is none to configure
(`crates/sensor-http/src/main.rs#parse_forward`).

The HAProxy pages are the built-in texts in HAProxy's `src/http.c` (3.5-dev, read 2026-11-29);
older releases answered with HTTP/1.0 and `Connection: close`, which this does not reproduce.

Choosing a token is choosing which published vulnerability the banner advertises. For example,
nginx 1.18.0 is below the fix for CVE-2021-23017, a resolver off-by-one that is fixed in 1.20.1; the
default is the Ubuntu 20.04 packaging of 1.18.0. The sensor is not nginx and is not vulnerable to it.

## What the sensor does with a request

- The client is the TCP peer. Behind a trusted proxy or CDN, list it in
  `PROPOLIS_HTTP_TRUSTED_PROXIES` and the client is the rightmost `X-Forwarded-For` entry that is not
  a listed proxy ([monitor page](http-monitor-proxy.md#what-the-sensor-does-with-a-mirrored-request)).
  A listed proxy with no readable client is still forwarded, so the site keeps working; the request is
  recorded for nobody.
- Forwarding never waits on classification. The event is written when the origin's response head
  arrives (or the exchange fails) and the write is bounded to 250 ms
  (`crates/sensor-http/src/forward.rs#EMIT_BOUND`); a slow log delays one request by at most that.
- The origin receives the request without hop-by-hop headers and without any `X-Forwarded-*`,
  `X-Real-IP` or `Forwarded` the client sent. It gets `X-Forwarded-For` (the client, appended to the
  chain for a trusted proxy), `X-Real-IP`, `X-Forwarded-Proto`, and the client's `Host`
  (`crates/sensor-http/src/forward.rs#strip_request_headers`).
- A request body streams through unchanged. Up to 64 KiB is copied for the event and the classifier;
  chunked bodies are recorded without `body_declared`.
- `Upgrade` (WebSocket) requests are bridged in both directions until either side closes or
  `PROPOLIS_HTTP_MAX_DURATION_SECS` (default 3600 in this mode) passes; the bridge holds its listener
  slot meanwhile.
- `CONNECT` is answered with the product's 400 and recorded. An origin that is down or refuses
  answers 502; one that does not answer in time answers 504.
- Events and tags are the ones the honeypot mode writes ([attack tagging](http-monitor-proxy.md#attack-tagging)).

## What still gives it away

The identity is a coherent surface, not a perfect imitation. These remain:

- **TLS handshake.** The sensor's TLS stack is rustls, not OpenSSL; its handshake fingerprint
  (JA3/JA4) is not nginx's or HAProxy's. A scanner that fingerprints TLS can tell.
- **Header details.** Header order, and the case of a few names (HAProxy writes `Content-length`;
  this writes `Content-Length`), differ from the real products. nginx's `Connection: keep-alive`
  on persistent responses is not sent.
- **Malformed requests.** A request the HTTP parser refuses is answered by the parser's own bare
  `400`, not the product's page.
- **Behavior.** nginx's limits (large headers, `client_max_body_size`) are the origin's, not
  nginx's defaults.

## Operating it

- **It is in the request path.** A stopped or crashed sensor is a down site, where the mirror
  monitor could not take the site down. The unit restarts it (`Restart=always`); the sensor has no
  failover. Put it where you would put any single reverse proxy, and watch it
  ([health](health-and-observability.md)).
- **It connects out.** Every other sensor is egress-free; in this mode `sensor-http` opens a
  connection to `PROPOLIS_HTTP_UPSTREAM` for each request. Keep the upstream on loopback or an
  internal address, and if you restrict the unit's egress, allow exactly that address.
- **Capacity.** Each client connection holds a session slot and, while a request runs, one upstream
  connection. Size `PROPOLIS_HTTP_MAX_CONCURRENT` for the site's real concurrency; the per-source cap
  (a quarter of it) applies per client address, so a large office behind one address can reach it.
- **A banner invites its CVE.** Scanners and exploit kits that look for the advertised version will
  aim at the real site behind the proxy. The sensor tags such requests when they match a signature;
  keep the real server patched.
- **One matched request reaches the aggressive tier**, as in the other modes
  ([events and signals](../reference/events-and-signals.md)). Operator approval still gates the
  listing.
