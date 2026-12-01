# HTTP monitor behind an existing web server

`sensor-http` can watch the traffic of a real web server without being in its data path. The web
server mirrors each request to the sensor; the sensor records it, classifies it, and its reply is
thrown away. A sensor that is slow, down or crashing cannot delay or fail a real request.

To put the sensor in the request path instead (it forwards, so a down sensor is a down site), see
[the in-path proxy](http-in-path-proxy.md).

This is a monitor feeding the same operator-approved path as every other sensor. Nothing here
blocks a request. A source that sends attack requests reaches the blocklist feed only after
operator approval ([scoring and feed](../reference/scoring-and-feed.md)); firewalls then consume
that feed as they do for any other source.

## Setup

1. On the sensor host, set in `/etc/propolis/http.env` (see
   [environment variables](../reference/environment-variables.md)):

   ```
   PROPOLIS_HTTP_BIND=127.0.0.1:8081
   PROPOLIS_HTTP_TRUSTED_PROXIES=127.0.0.1
   ```

   Bind the sensor to loopback or an internal address. It must be reachable only from the web
   server: a peer that is listed in `PROPOLIS_HTTP_TRUSTED_PROXIES` chooses the client address the
   sensor records.

2. Merge [`deploy/nginx-http-monitor.conf.example`](../../deploy/nginx-http-monitor.conf.example)
   into the existing server block (`mirror`, `mirror_request_body on`, and the internal mirror
   location) and reload nginx.

3. Send one request through the site and confirm two events in the sensor log, with `source_ip` the
   client's address and not the web server's.

## What the sensor does with a mirrored request

- The connecting peer is checked against `PROPOLIS_HTTP_TRUSTED_PROXIES`. For a listed peer the
  client is the rightmost `X-Forwarded-For` entry that is not itself a listed proxy. For any other
  peer the header is ignored and the TCP peer is the source.
- **Fail closed.** From a listed proxy, a request with no `X-Forwarded-For`, an unreadable one, or
  one naming only proxies, or more than one such header line, is recorded for nobody: no connection event, no request event, one
  warning in the sensor's log. The proxy's own address is never scored.
- The connection event is written after the request is read, since the client is only known then.
- The per-source connection cap is the global cap while a proxy is listed: every mirrored request
  arrives from the proxy's one address.
- Events do not carry `"tls": true` for traffic nginx terminated; the mirror leg is plain.

## Attack tagging

A request that matches an attack signature is written with `authenticated: true` and
`metadata.http_attack`, a list of classes from this fixed set:

| Class | Matches |
|---|---|
| `path_traversal` | `../` or `..\` sequences, or a request for `/etc/passwd` and similar files, after decoding |
| `sensitive_file` | `/.env`, `/.git/`, `/.aws/`, `/.ssh/`, `/.htpasswd`, `wp-config.php` backups and the like |
| `sql_injection` | `union select`, tautologies, time-delay and error-based functions, `information_schema` |
| `command_injection` | a shell separator or command substitution followed by a command such as `wget`, `curl`, `sh`, `id` |
| `exploit_probe` | known-exploited endpoints and payloads: Log4Shell lookups, Shellshock headers, PHPUnit `eval-stdin`, ThinkPHP, Spring4Shell and similar |
| `scanner_ua` | a `User-Agent` of an offensive tool (sqlmap, nikto, acunetix, wpscan, dirbuster, gobuster, nuclei, havij) |

Fields are percent-decoded twice, lowercased and whitespace-collapsed before matching, so encoding
and case do not evade a rule. Research crawlers (Censys, Shodan, zgrab, masscan) are deliberately
not matched. The classifier is a set of precise signatures, not a WAF; a request it misses is
recorded exactly as before, as an unauthenticated `honeypot_command_exec`.

One matched request carries a `command_exec` and a `connection` signal and so scores at the
aggressive tier at once ([events and signals](../reference/events-and-signals.md)). Operator
approval still gates every listing, report and feed entry.

## Limits

- The monitor sees what the web server forwards to the mirror. Traffic the web server answers
  itself without mirroring (a different `location` with no `mirror`) is not seen.
- Exactly one `X-Forwarded-For` header line is accepted from a listed proxy; two or more are
  treated as unreadable and the request is not recorded. The example config sets exactly one value.
- The classifier reads at most the 64 KiB of body the sensor captures.
- A client address from `X-Forwarded-For` is as trustworthy as the proxy that wrote it. Behind a CDN,
  restore the client with `ngx_http_realip_module` from the CDN's ranges only, as the example
  config describes, or `$remote_addr` is the CDN and every request is attributed to it.
