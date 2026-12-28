//! Mock-HTTP-server tests for the vendor adapters (Task 3): payload
//! construction per vendor, category mapping, and the shared response
//! classification (success / "already reported" / transient 5xx / permanent
//! 4xx).
//!
//! No `wiremock`-class dependency: a small hand-rolled tokio `TcpListener`
//! speaks just enough HTTP/1.1 (headers + `Content-Length` body, no chunked
//! transfer-encoding - reqwest never sends chunked requests for the small
//! bodies these adapters build) to serve one canned response and capture the
//! one request the adapter under test sends. See `respond_once`.
//!
//! Unlike `gatekeeper_test.rs`/`queue_test.rs`, nothing here touches a
//! database - every test binds its own OS-assigned
//! loopback port, so this file runs safely under the default parallel test
//! runner (no `--test-threads=1` needed).
//!
//! AbuseIPDB's real endpoint accepts `application/x-www-form-urlencoded`
//! only, verified live against `docs.abuseipdb.com` while implementing the
//! adapter (see `crates/review/src/vendor/abuseipdb.rs`), so its captured
//! body is decoded with `url::form_urlencoded` rather than `serde_json`.

use std::collections::HashMap;

use chrono::{Duration, Utc};
use core_scoring::Category;
use rust_decimal::Decimal;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use review::vendor::{
    AbuseIpDb, DShield, FullVendorConfig, OtxAdapter, Sighting, Spamhaus, VendorAdapter,
    VendorError, VendorReport, build_categories, build_dshield_categories, build_otx_categories,
    build_spamhaus_categories, disabled_vendor_notice,
};

// ---------------------------------------------------------------------
// Mock HTTP server
// ---------------------------------------------------------------------

/// One request as the mock server saw it, for the test to assert against.
struct CapturedRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

/// Starts a one-shot mock HTTP server on an OS-assigned loopback port,
/// replies to the single request it receives with `status`/`reason`/`body`,
/// and returns the server's base URL plus a join handle that resolves to the
/// captured request once the adapter under test has called it. Await the
/// handle only after the adapter's `submit` call has returned.
async fn respond_once(
    status: u16,
    reason: &'static str,
    body: &'static str,
) -> (String, tokio::task::JoinHandle<CapturedRequest>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let captured = read_request(&mut stream).await;
        write_response(&mut stream, status, reason, body).await;
        captured
    });
    (format!("http://{addr}"), handle)
}

/// A loopback URL nothing is listening on: bind then immediately drop the
/// listener, so a client connecting to it gets an instant connection
/// refusal (used to exercise the connection-level-failure path, which never
/// produces an HTTP response at all).
async fn unreachable_base_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{addr}")
}

async fn read_request(stream: &mut TcpStream) -> CapturedRequest {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0, "connection closed before headers were complete");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();

    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    let body_start = header_end + 4;
    while buf.len() < body_start + content_length {
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0, "connection closed before body was complete");
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&buf[body_start..body_start + content_length]).into_owned();

    CapturedRequest {
        method,
        path,
        headers,
        body,
    }
}

async fn write_response(stream: &mut TcpStream, status: u16, reason: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
    let _ = stream.shutdown().await;
}

fn sample_report(categories: Vec<String>) -> VendorReport {
    report_for("203.0.113.50", categories)
}

/// `sample_report` with the source address chosen by the caller, for the tests that turn on which
/// address family the report carries.
fn report_for(ip: &str, categories: Vec<String>) -> VendorReport {
    let now = Utc::now();
    VendorReport {
        source_ip: ip.parse().unwrap(),
        categories,
        comment: "repeated ssh login attempts against the honeypot".to_string(),
        evidence_window: (now - Duration::hours(2), now),
        sighting: None,
    }
}

// ---------------------------------------------------------------------
// Category mapping (build_categories / build_dshield_categories / build_otx_categories)
// ---------------------------------------------------------------------

#[test]
fn ssh_maps_regardless_of_honeypot_or_auth_category() {
    // SignalType::HoneypotLoginAttempt (Category::Honeypot) and
    // SignalType::SshBruteForce (Category::Auth) both carry
    // protocol_label = "ssh" and must map to the same vendor codes - the
    // design spec's combined "Honeypot/Auth" cell for the ssh row.
    for category in [Category::Honeypot, Category::Auth] {
        assert_eq!(
            build_categories(Some("ssh"), category),
            vec!["22".to_string()]
        );
        assert_eq!(
            build_dshield_categories(Some("ssh"), category),
            vec!["ssh".to_string()]
        );
        assert_eq!(
            build_otx_categories(Some("ssh"), category),
            vec!["ssh-bruteforce".to_string()]
        );
    }
}

#[test]
fn telnet_and_ftp_map_to_their_own_codes() {
    assert_eq!(
        build_categories(Some("telnet"), Category::Honeypot),
        vec!["23".to_string()]
    );
    assert_eq!(
        build_categories(Some("ftp"), Category::Honeypot),
        vec!["5".to_string()]
    );
}

#[test]
fn generic_categories_fall_through_when_protocol_label_absent() {
    assert_eq!(
        build_categories(None, Category::Network),
        vec!["14".to_string()]
    );
    assert_eq!(
        build_categories(None, Category::Waf),
        vec!["21".to_string()]
    );
    assert_eq!(
        build_categories(None, Category::Ids),
        vec!["15".to_string()]
    );
}

#[test]
fn unrecognized_protocol_label_collapses_to_generic_category() {
    // A daemon-style label or near miss (per
    // internal/design/02-sensor-framework.md's own example: "ftpd",
    // "mysqld", "mysql", "http") that does not match ssh/telnet/ftp
    // silently falls through to the Category-keyed row - no error.
    assert_eq!(
        build_categories(Some("mysqld"), Category::Network),
        vec!["14".to_string()]
    );
    assert_eq!(
        build_dshield_categories(Some("http"), Category::Waf),
        vec!["web".to_string()]
    );
}

#[test]
fn unmapped_honeypot_or_auth_falls_back_to_ids_row() {
    // Not reachable from any currently defined SignalType (see
    // `review::vendor::resolve`'s doc comment), but must not panic.
    assert_eq!(
        build_categories(None, Category::Honeypot),
        vec!["15".to_string()]
    );
    assert_eq!(
        build_otx_categories(Some("smtp"), Category::Auth),
        vec!["intrusion-attempt".to_string()]
    );
}

// ---------------------------------------------------------------------
// FullVendorConfig reconciliation with gatekeeper::VendorConfig
// ---------------------------------------------------------------------

#[test]
fn full_vendor_config_gate_config_drops_secrets_keeps_gate_fields() {
    let full = FullVendorConfig {
        name: "abuseipdb".to_string(),
        enabled: true,
        api_key: "super-secret-key".to_string(),
        api_url: "https://api.abuseipdb.com".to_string(),
        cooldown_hours: 24,
        rate_limit: 15,
        rate_window_hours: 1,
        score_floor: Some(Decimal::from(50)),
        category_filter: Some(vec!["Honeypot".to_string()]),
    };
    let gate = full.gate_config();
    assert_eq!(gate.name, "abuseipdb");
    assert!(gate.enabled);
    assert_eq!(gate.cooldown_hours, 24);
    assert_eq!(gate.rate_limit, 15);
    assert_eq!(gate.rate_window_hours, 1);
    assert_eq!(gate.score_floor, Some(Decimal::from(50)));
    assert_eq!(gate.category_filter, Some(vec!["Honeypot".to_string()]));
    // gatekeeper::VendorConfig has no api_key/api_url field at all, so this
    // holds by construction; assert it explicitly anyway via Debug so a
    // future field addition to that struct cannot silently smuggle the
    // secret back in without this test catching it.
    assert!(!format!("{gate:?}").contains("super-secret-key"));
}

fn vendor_with(name: &str, enabled: bool, api_key: &str) -> FullVendorConfig {
    FullVendorConfig {
        name: name.to_string(),
        enabled,
        api_key: api_key.to_string(),
        api_url: "https://vendor.invalid".to_string(),
        cooldown_hours: 24,
        rate_limit: 15,
        rate_window_hours: 1,
        score_floor: None,
        category_filter: None,
    }
}

// Live: every pair was held as Disabled, logged at debug only, and nothing at startup said the
// vendors were off. The notice names the vendor, the reason and the variable that fixes it, and
// never the key.
#[test]
fn a_disabled_vendor_gets_a_plain_startup_notice_and_an_enabled_one_none() {
    assert_eq!(
        disabled_vendor_notice(&vendor_with("abuseipdb", true, "k")),
        None
    );
    assert_eq!(
        disabled_vendor_notice(&vendor_with("abuseipdb", false, "")).as_deref(),
        Some(
            "vendor abuseipdb is off: no API key is set, so it is treated as disabled and every \
             approved address is held for it. Set PROPOLIS_VENDOR_ABUSEIPDB_KEY and \
             PROPOLIS_VENDOR_ABUSEIPDB_ENABLED=true to report to it"
        )
    );
    let flag_off = disabled_vendor_notice(&vendor_with("dshield", false, "secret-key")).unwrap();
    assert_eq!(
        flag_off,
        "vendor dshield is off: PROPOLIS_VENDOR_DSHIELD_ENABLED is not true, so every approved \
         address is held for it. Set it to true to report to it"
    );
    assert!(!flag_off.contains("secret-key"));
}

// DShield's credential is `user:key`, assembled only when both variables are set
// (crates/review/src/main.rs, crates/propolis/src/config.rs): the notice for a missing key must
// name the user variable too, and an enabled DShield given only a key must be called out at
// startup instead of failing every submission later.
#[test]
fn dshield_notices_name_the_user_variable_it_needs() {
    let no_key = disabled_vendor_notice(&vendor_with("dshield", false, "")).unwrap();
    assert!(
        no_key.contains("PROPOLIS_VENDOR_DSHIELD_USER, PROPOLIS_VENDOR_DSHIELD_KEY"),
        "{no_key}"
    );
    let key_only = disabled_vendor_notice(&vendor_with("dshield", true, "secret-key")).unwrap();
    assert!(
        key_only.contains("PROPOLIS_VENDOR_DSHIELD_USER is not set"),
        "{key_only}"
    );
    assert!(!key_only.contains("secret-key"));
    assert_eq!(
        disabled_vendor_notice(&vendor_with("dshield", true, "user:secret-key")),
        None,
        "a complete user:key credential is enabled and needs no notice"
    );
    assert_eq!(
        disabled_vendor_notice(&vendor_with("abuseipdb", true, "no-colon-key")),
        None,
        "only DShield's credential has the user:key shape"
    );
}

#[test]
fn adapter_names_match_vendor_submission_table_convention() {
    let client = reqwest::Client::new();
    assert_eq!(
        AbuseIpDb::new(client.clone(), "k", "http://127.0.0.1:1").name(),
        "abuseipdb"
    );
    assert_eq!(
        DShield::new(client.clone(), "k", "http://127.0.0.1:1").name(),
        "dshield"
    );
    assert_eq!(
        OtxAdapter::new(client.clone(), "k", "http://127.0.0.1:1").name(),
        "otx"
    );
    assert_eq!(
        Spamhaus::new(client, "k", "http://127.0.0.1:1").name(),
        "spamhaus"
    );
}

// ---------------------------------------------------------------------
// AbuseIPDB
// ---------------------------------------------------------------------

#[tokio::test]
async fn abuseipdb_payload_has_ip_categories_and_comment() {
    let (base_url, server) = respond_once(
        200,
        "OK",
        r#"{"data":{"ipAddress":"203.0.113.50","abuseConfidenceScore":50}}"#,
    )
    .await;
    let adapter = AbuseIpDb::new(reqwest::Client::new(), "test-key", base_url);
    let report = sample_report(build_categories(Some("ssh"), Category::Auth));

    let result = adapter.submit(&report).await.unwrap();
    assert!(result.accepted);
    assert_eq!(result.status, 200);

    let captured = server.await.unwrap();
    assert_eq!(captured.method, "POST");
    assert!(captured.path.ends_with("/api/v2/report"));
    // `Key`, not `X-Key`. The adapter sent `X-Key` originally and every live submission came back
    // 401; the API's own documentation and a manual curl both confirm `Key`. This test asserted
    // the broken header and so agreed with the bug, which cost a full debugging round to find -
    // it never ran, because the CI gate was failing at the format step before reaching the tests.
    assert_eq!(
        captured.headers.get("key").map(String::as_str),
        Some("test-key")
    );
    let form: HashMap<String, String> = url::form_urlencoded::parse(captured.body.as_bytes())
        .into_owned()
        .collect();
    assert_eq!(form.get("ip").unwrap(), "203.0.113.50");
    assert_eq!(form.get("categories").unwrap(), "22");
    assert_eq!(
        form.get("comment").unwrap(),
        "repeated ssh login attempts against the honeypot"
    );
    assert!(form.contains_key("timestamp"));
}

#[tokio::test]
async fn abuseipdb_429_already_reported_is_treated_as_success() {
    // Live-verified real response text ("You can only report the same IP
    // address ... once in 15 minutes") - see abuseipdb.rs's module doc for
    // why the adapter keys this off status alone, not this body text.
    let (base_url, server) = respond_once(
        429,
        "Too Many Requests",
        r#"{"errors":[{"detail":"You can only report the same IP address (`203.0.113.50`) once in 15 minutes.","status":429}]}"#,
    )
    .await;
    let adapter = AbuseIpDb::new(reqwest::Client::new(), "test-key", base_url);
    let report = sample_report(build_categories(Some("ssh"), Category::Auth));

    let result = adapter.submit(&report).await.unwrap();
    assert!(result.accepted);
    assert_eq!(result.status, 429);
    server.await.unwrap();
}

#[tokio::test]
async fn abuseipdb_5xx_is_transient() {
    let (base_url, server) = respond_once(503, "Service Unavailable", "upstream down").await;
    let adapter = AbuseIpDb::new(reqwest::Client::new(), "test-key", base_url);
    let report = sample_report(build_categories(Some("ssh"), Category::Auth));

    let err = adapter.submit(&report).await.unwrap_err();
    assert!(
        matches!(err, VendorError::Transient { status: 503, .. }),
        "expected Transient(503), got {err:?}"
    );
    server.await.unwrap();
}

#[tokio::test]
async fn abuseipdb_4xx_non_429_is_permanent() {
    let (base_url, server) = respond_once(
        422,
        "Unprocessable Entity",
        r#"{"errors":[{"detail":"invalid ip","status":422}]}"#,
    )
    .await;
    let adapter = AbuseIpDb::new(reqwest::Client::new(), "test-key", base_url);
    let report = sample_report(build_categories(Some("ssh"), Category::Auth));

    let err = adapter.submit(&report).await.unwrap_err();
    assert!(
        matches!(err, VendorError::Permanent { status: 422, .. }),
        "expected Permanent(422), got {err:?}"
    );
    server.await.unwrap();
}

#[tokio::test]
async fn abuseipdb_connection_failure_is_transient() {
    let base_url = unreachable_base_url().await;
    let adapter = AbuseIpDb::new(reqwest::Client::new(), "test-key", base_url);
    let report = sample_report(build_categories(Some("ssh"), Category::Auth));

    let err = adapter.submit(&report).await.unwrap_err();
    assert!(
        matches!(err, VendorError::Transient { status: 0, .. }),
        "expected Transient(0) for a connection failure, got {err:?}"
    );
}

#[tokio::test]
async fn permanent_error_never_echoes_the_api_key() {
    let (base_url, server) =
        respond_once(400, "Bad Request", r#"{"errors":[{"detail":"bad ip"}]}"#).await;
    let adapter = AbuseIpDb::new(
        reqwest::Client::new(),
        "super-secret-abuseipdb-key",
        base_url,
    );
    let report = sample_report(build_categories(Some("ssh"), Category::Auth));

    let err = adapter.submit(&report).await.unwrap_err();
    assert!(!format!("{err}").contains("super-secret-abuseipdb-key"));
    assert!(!format!("{err:?}").contains("super-secret-abuseipdb-key"));
    server.await.unwrap();
}

// ---------------------------------------------------------------------
// DShield
// ---------------------------------------------------------------------

#[tokio::test]
async fn dshield_payload_uses_cowrie_schema_fields() {
    let (base_url, server) = respond_once(200, "OK", r#"{"status":"ok"}"#).await;
    let adapter = DShield::new(reqwest::Client::new(), "test-user:test-key", base_url);
    let report = sample_report(build_dshield_categories(Some("telnet"), Category::Honeypot));

    let result = adapter.submit(&report).await.unwrap();
    assert!(result.accepted);

    let captured = server.await.unwrap();
    // Every value below was wrong in this test until it was finally run. It asserted
    // `/api/submit` with an `X-Api-Key` header - neither exists. The real endpoint is
    // `/submitapi/`, authenticated with an ISC-HMAC-SHA256 credential that must appear in BOTH
    // the `X-ISC-Authorization` header AND the JSON body's `authheader` field; sending only the
    // header returns "ERROR: no authinfo", and the wrong path returns the site's HTML landing
    // page with a 200, which the adapter had been recording as a successful submission.
    assert!(
        captured.path.ends_with("/submitapi/"),
        "path was {}",
        captured.path
    );
    let auth = captured
        .headers
        .get("x-isc-authorization")
        .expect("X-ISC-Authorization header missing");
    assert!(
        auth.starts_with("ISC-HMAC-SHA256 Credentials=") && auth.contains("Userid=test-user"),
        "unexpected auth header: {auth}"
    );
    assert_eq!(
        captured.headers.get("x-isc-logtype").map(String::as_str),
        Some("cowrie")
    );

    let json: serde_json::Value = serde_json::from_str(&captured.body).unwrap();
    assert_eq!(json["type"], "cowrie");
    assert_eq!(
        json["authheader"], *auth,
        "the body's authheader must carry the same credential as the header"
    );
    // The entry must carry EXACTLY Cowrie's cowrie-schema field set. ISC does not reject an entry
    // whose fields it cannot read - it answers "OK <n> Bytes received" - but it silently DROPS a
    // cowrie record missing an expected key, attributing nothing. A four-field entry (no
    // password/hassh/banner) submitted cleanly yet never appeared on the account's report; the fix
    // is to match `cowrie/src/cowrie/output/dshield.py`'s seven fields exactly.
    let log = &json["logs"][0];
    let mut keys: Vec<&str> = log
        .as_object()
        .expect("log entry object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "banner",
            "hassh",
            "lastcommand",
            "password",
            "source_ip",
            "timestamp",
            "user",
        ],
        "entry must carry exactly Cowrie's cowrie-schema fields, or ISC drops it"
    );
    assert_eq!(log["source_ip"], "203.0.113.50");
    assert!(
        log["timestamp"].as_str().is_some_and(|t| t.contains('T')),
        "timestamp must be RFC 3339, got {:?}",
        log["timestamp"]
    );

    // The password field is PRESENT (the schema requires it, or the record is dropped) but always
    // EMPTY: this honeypot drops captured passwords on capture, so its content is never a
    // credential - the field's presence is required, its value is not.
    assert_eq!(
        log["password"], "",
        "the password field must be present but empty - never a transmitted credential"
    );
}

/// A mock that serves `n` requests in turn, each answered `200 OK <body>`, returning them in order.
async fn respond_n(
    n: usize,
    body: &'static str,
) -> (String, tokio::task::JoinHandle<Vec<CapturedRequest>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut seen = Vec::new();
        for _ in 0..n {
            let (mut stream, _) = listener.accept().await.unwrap();
            seen.push(read_request(&mut stream).await);
            write_response(&mut stream, 200, "OK", body).await;
        }
        seen
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn dshield_sends_a_firewall_log_of_recorded_facts_after_the_session_log() {
    let (base_url, server) = respond_n(2, "OK 100 Bytes received").await;
    let adapter = DShield::new(reqwest::Client::new(), "test-user:test-key", base_url);
    let mut report = sample_report(build_dshield_categories(Some("ssh"), Category::Honeypot));
    report.sighting = Some(Sighting {
        observed_at: "2026-12-05T14:45:19Z".parse().unwrap(),
        dest_ip: "192.0.2.10".parse().unwrap(),
        dest_port: 22,
        source_port: 51514,
    });

    let result = adapter.submit(&report).await.unwrap();
    assert!(result.accepted);
    assert!(
        result.body.contains("firewall: 200"),
        "the row must show what happened to the firewall log: {}",
        result.body
    );

    let seen = server.await.unwrap();
    let first: serde_json::Value = serde_json::from_str(&seen[0].body).unwrap();
    assert_eq!(first["type"], "cowrie");
    let second: serde_json::Value = serde_json::from_str(&seen[1].body).unwrap();
    assert_eq!(second["type"], "firewall");
    assert_eq!(
        seen[1].headers.get("x-isc-logtype").map(String::as_str),
        Some("firewall")
    );
    assert_eq!(
        second["authheader"],
        *seen[1].headers.get("x-isc-authorization").unwrap(),
        "the body must carry the same credential as the header"
    );
    let log = &second["logs"][0];
    assert_eq!(
        log["time"], 1_796_481_919_i64,
        "epoch seconds of the sighting, an integer"
    );
    assert_eq!(log["sip"], "203.0.113.50");
    assert_eq!(log["dip"], "192.0.2.10");
    assert_eq!(log["proto"], 6, "TCP, as an IANA number not a name");
    assert_eq!(
        log["sport"], "51514",
        "ports are strings, as the reference client sends them"
    );
    assert_eq!(log["dport"], "22");
    assert_eq!(
        log["flags"], "",
        "no flags recorded: the key is present and empty"
    );
    assert_eq!(log["version"], 4);
    // The reference client's exact key set.
    let mut keys: Vec<&str> = log
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "dip", "dport", "flags", "proto", "sip", "sport", "time", "version"
        ]
    );
}

#[tokio::test]
async fn dshield_sends_no_firewall_log_without_a_recorded_destination() {
    // One request served: a second would hang the mock's accept, and `submit` would error.
    let (base_url, server) = respond_once(200, "OK", "OK 100 Bytes received").await;
    let adapter = DShield::new(reqwest::Client::new(), "test-user:test-key", base_url);
    let report = sample_report(build_dshield_categories(Some("ssh"), Category::Honeypot));
    assert!(report.sighting.is_none());

    let result = adapter.submit(&report).await.unwrap();
    assert!(!result.body.contains("firewall"), "{}", result.body);
    assert_eq!(server.await.unwrap().path, "/submitapi/");
}

#[tokio::test]
async fn a_failed_firewall_log_does_not_fail_an_accepted_session_log() {
    // The mock answers the first request and then refuses the second with a body-level ERROR.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        for body in ["OK 100 Bytes received", "ERROR: bad firewall log"] {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            write_response(&mut stream, 200, "OK", body).await;
        }
    });
    let adapter = DShield::new(
        reqwest::Client::new(),
        "test-user:test-key",
        format!("http://{addr}"),
    );
    let mut report = sample_report(build_dshield_categories(Some("ssh"), Category::Honeypot));
    report.sighting = Some(Sighting {
        observed_at: Utc::now(),
        dest_ip: "2001:db8::1".parse().unwrap(),
        dest_port: 23,
        source_port: 51515,
    });

    let result = adapter.submit(&report).await.unwrap();
    assert!(result.accepted, "the session log was accepted");
    assert!(result.body.contains("firewall: failed"), "{}", result.body);
}

#[tokio::test]
async fn dshield_body_level_error_is_permanent_despite_http_200() {
    // The failure that made this adapter look healthy for a full day: DShield answers a rejected
    // submission with HTTP 200 and an "ERROR: ..." body, so classifying on status alone recorded
    // 34 consecutive failures as successes.
    let (base_url, server) = respond_once(200, "OK", "ERROR: no authinfo").await;
    let adapter = DShield::new(reqwest::Client::new(), "test-user:test-key", base_url);
    let report = sample_report(build_dshield_categories(Some("ssh"), Category::Honeypot));

    let result = adapter.submit(&report).await;
    let _ = server.await;

    match result {
        Err(VendorError::Permanent { status, body }) => {
            assert_eq!(status, 200);
            assert!(body.starts_with("ERROR"), "body was {body}");
        }
        other => panic!("a 200 carrying an ERROR body must not count as accepted: {other:?}"),
    }
}

#[tokio::test]
async fn dshield_without_a_userid_refuses_to_submit_at_all() {
    // The credential is `userid:apikey`. A key alone cannot produce a valid HMAC, so the adapter
    // must refuse locally rather than send a request that will be rejected server-side.
    let adapter = DShield::new(
        reqwest::Client::new(),
        "key-only",
        "http://127.0.0.1:1".to_string(),
    );
    let report = sample_report(build_dshield_categories(Some("ssh"), Category::Honeypot));

    match adapter.submit(&report).await {
        Err(VendorError::Permanent { body, .. }) => {
            assert!(body.contains("DSHIELD_USER"), "body was {body}");
        }
        other => panic!("expected a local refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn dshield_5xx_is_transient() {
    let (base_url, server) = respond_once(500, "Internal Server Error", "oops").await;
    let adapter = DShield::new(reqwest::Client::new(), "test-user:test-key", base_url);
    let report = sample_report(build_dshield_categories(Some("ftp"), Category::Honeypot));

    let err = adapter.submit(&report).await.unwrap_err();
    assert!(
        matches!(err, VendorError::Transient { status: 500, .. }),
        "expected Transient(500), got {err:?}"
    );
    server.await.unwrap();
}

#[tokio::test]
async fn dshield_4xx_is_permanent() {
    let (base_url, server) = respond_once(401, "Unauthorized", "bad api key").await;
    let adapter = DShield::new(reqwest::Client::new(), "test-user:test-key", base_url);
    let report = sample_report(build_dshield_categories(Some("ftp"), Category::Honeypot));

    let err = adapter.submit(&report).await.unwrap_err();
    assert!(
        matches!(err, VendorError::Permanent { status: 401, .. }),
        "expected Permanent(401), got {err:?}"
    );
    server.await.unwrap();
}

// ---------------------------------------------------------------------
// OTX
// ---------------------------------------------------------------------

#[tokio::test]
async fn otx_payload_creates_pulse_with_correct_indicator_and_tags() {
    let (base_url, server) = respond_once(201, "Created", r#"{"id":"abc123"}"#).await;
    let adapter = OtxAdapter::new(reqwest::Client::new(), "test-key", base_url);
    let report = sample_report(build_otx_categories(Some("ssh"), Category::Auth));

    let result = adapter.submit(&report).await.unwrap();
    assert!(result.accepted);
    assert_eq!(result.status, 201);

    let captured = server.await.unwrap();
    assert!(captured.path.ends_with("/api/v1/pulses/create"));
    assert_eq!(
        captured.headers.get("x-otx-api-key").map(String::as_str),
        Some("test-key")
    );
    let json: serde_json::Value = serde_json::from_str(&captured.body).unwrap();
    assert_eq!(json["tags"], serde_json::json!(["ssh-bruteforce"]));
    let indicators = json["indicators"].as_array().unwrap();
    assert_eq!(indicators.len(), 1);
    assert_eq!(indicators[0]["indicator"], "203.0.113.50");
    assert_eq!(indicators[0]["type"], "IPv4");
}

/// OTX validates an indicator's value against its declared `type`, so the type has to follow the
/// address family rather than be fixed at `IPv4`. `VendorReport` accepts either family and the
/// review queue surfaces both, so an IPv6 report reaching a hard-coded `IPv4` is a real path.
#[tokio::test]
async fn otx_labels_an_ipv6_indicator_as_ipv6_not_ipv4() {
    let (base_url, server) = respond_once(201, "Created", r#"{"id":"abc123"}"#).await;
    let adapter = OtxAdapter::new(reqwest::Client::new(), "test-key", base_url);
    let report = report_for(
        "2001:db8::50",
        build_otx_categories(Some("ssh"), Category::Auth),
    );

    adapter.submit(&report).await.unwrap();

    let captured = server.await.unwrap();
    let json: serde_json::Value = serde_json::from_str(&captured.body).unwrap();
    let indicators = json["indicators"].as_array().unwrap();
    assert_eq!(indicators[0]["indicator"], "2001:db8::50");
    assert_eq!(
        indicators[0]["type"], "IPv6",
        "an IPv6 source address must be declared as IPv6: {}",
        captured.body
    );
}

#[tokio::test]
async fn otx_5xx_is_transient() {
    let (base_url, server) = respond_once(502, "Bad Gateway", "upstream unreachable").await;
    let adapter = OtxAdapter::new(reqwest::Client::new(), "test-key", base_url);
    let report = sample_report(build_otx_categories(Some("ssh"), Category::Honeypot));

    let err = adapter.submit(&report).await.unwrap_err();
    assert!(
        matches!(err, VendorError::Transient { status: 502, .. }),
        "expected Transient(502), got {err:?}"
    );
    server.await.unwrap();
}

#[tokio::test]
async fn otx_4xx_is_permanent() {
    let (base_url, server) = respond_once(403, "Forbidden", "invalid api key").await;
    let adapter = OtxAdapter::new(reqwest::Client::new(), "test-key", base_url);
    let report = sample_report(build_otx_categories(Some("ssh"), Category::Honeypot));

    let err = adapter.submit(&report).await.unwrap_err();
    assert!(
        matches!(err, VendorError::Permanent { status: 403, .. }),
        "expected Permanent(403), got {err:?}"
    );
    server.await.unwrap();
}

// ---------------------------------------------------------------------
// Spamhaus
// ---------------------------------------------------------------------

/// The portal's IP codes are `attack`, `bulletproof` and `spam`; every category and protocol
/// Propolis observes is an attack on this node, so all of them map to `attack`.
#[test]
fn spamhaus_maps_every_category_and_protocol_to_attack() {
    for label in [
        Some("ssh"),
        Some("telnet"),
        Some("ftp"),
        Some("unknown"),
        None,
    ] {
        for category in [
            Category::Honeypot,
            Category::Auth,
            Category::Network,
            Category::Waf,
            Category::Ids,
        ] {
            assert_eq!(
                build_spamhaus_categories(label, category),
                vec!["attack".to_string()],
                "{label:?} / {category:?}"
            );
        }
    }
}

#[tokio::test]
async fn spamhaus_payload_has_threat_type_reason_and_source_with_a_bearer_key() {
    let (base_url, server) = respond_once(200, "OK", r#"{"id":"f51d3ba4"}"#).await;
    let adapter = Spamhaus::new(reqwest::Client::new(), "test-key", base_url);
    let report = sample_report(build_spamhaus_categories(Some("ssh"), Category::Auth));

    let result = adapter.submit(&report).await.unwrap();
    assert!(result.accepted);
    assert_eq!(result.status, 200);

    let captured = server.await.unwrap();
    assert_eq!(captured.method, "POST");
    assert!(
        captured.path.ends_with("/portal/api/v1/submissions/add/ip"),
        "{}",
        captured.path
    );
    assert_eq!(
        captured.headers.get("authorization").map(String::as_str),
        Some("Bearer test-key")
    );
    let json: serde_json::Value = serde_json::from_str(&captured.body).unwrap();
    assert_eq!(json["threat_type"], "attack");
    assert_eq!(json["reason"], report.comment);
    assert_eq!(json["source"]["object"], "203.0.113.50");
}

/// The portal rejects a `reason` over 3,999 characters, so a longer comment is cut to the limit
/// (on a character boundary, not a byte one) rather than failing the whole submission.
#[tokio::test]
async fn spamhaus_cuts_an_overlong_reason_to_the_documented_limit() {
    let (base_url, server) = respond_once(200, "OK", "{}").await;
    let adapter = Spamhaus::new(reqwest::Client::new(), "test-key", base_url);
    let mut report = sample_report(vec!["attack".to_string()]);
    report.comment = "\u{e9}".repeat(5_000);

    adapter.submit(&report).await.unwrap();

    let json: serde_json::Value = serde_json::from_str(&server.await.unwrap().body).unwrap();
    assert_eq!(json["reason"].as_str().unwrap().chars().count(), 3_999);
}

/// 208 is the portal's "already reported": a repeat is not a failure and must not be retried.
#[tokio::test]
async fn spamhaus_208_already_reported_is_treated_as_success() {
    let (base_url, server) = respond_once(208, "Already Reported", "{}").await;
    let adapter = Spamhaus::new(reqwest::Client::new(), "test-key", base_url);
    let report = sample_report(build_spamhaus_categories(Some("ssh"), Category::Auth));

    let result = adapter.submit(&report).await.unwrap();
    assert!(result.accepted);
    assert_eq!(result.status, 208);
    server.await.unwrap();
}

#[tokio::test]
async fn spamhaus_400_is_permanent() {
    let (base_url, server) = respond_once(
        400,
        "Bad Request",
        r#"{"status":400,"message":"invalid IP address provided"}"#,
    )
    .await;
    let adapter = Spamhaus::new(reqwest::Client::new(), "test-key", base_url);
    let report = sample_report(vec!["attack".to_string()]);

    let err = adapter.submit(&report).await.unwrap_err();
    assert!(
        matches!(err, VendorError::Permanent { status: 400, .. }),
        "expected Permanent(400), got {err:?}"
    );
    server.await.unwrap();
}

/// A rejected key is permanent (retrying the same key cannot succeed) and its error text must not
/// carry the key back into the submission log.
#[tokio::test]
async fn spamhaus_401_is_permanent_and_never_echoes_the_key() {
    let (base_url, server) = respond_once(
        401,
        "Unauthorized",
        r#"{"status":401,"message":"user is not authorized"}"#,
    )
    .await;
    let adapter = Spamhaus::new(
        reqwest::Client::new(),
        "super-secret-spamhaus-key",
        base_url,
    );
    let report = sample_report(vec!["attack".to_string()]);

    let err = adapter.submit(&report).await.unwrap_err();
    assert!(
        matches!(err, VendorError::Permanent { status: 401, .. }),
        "expected Permanent(401), got {err:?}"
    );
    assert!(!format!("{err:?}").contains("super-secret-spamhaus-key"));
    server.await.unwrap();
}

#[tokio::test]
async fn spamhaus_5xx_is_transient() {
    let (base_url, server) = respond_once(503, "Service Unavailable", "upstream down").await;
    let adapter = Spamhaus::new(reqwest::Client::new(), "test-key", base_url);
    let report = sample_report(vec!["attack".to_string()]);

    let err = adapter.submit(&report).await.unwrap_err();
    assert!(
        matches!(err, VendorError::Transient { status: 503, .. }),
        "expected Transient(503), got {err:?}"
    );
    server.await.unwrap();
}

// ---------------------------------------------------------------------
// Outbound deadlines: a vendor that accepts and never answers
// ---------------------------------------------------------------------

/// A server that accepts every connection and then says nothing, holding the sockets open so the
/// client sees neither a response nor a reset. With `trickle`, it first reads the request and sends
/// a status line and headers promising a body it never finishes.
async fn stalled_server(trickle: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            if trickle {
                let _ = read_request(&mut stream).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
                    .await;
            }
            held.push(stream);
        }
    });
    format!("http://{addr}")
}

fn short_timeouts() -> review::vendor::ClientTimeouts {
    review::vendor::ClientTimeouts {
        connect: std::time::Duration::from_millis(500),
        read: std::time::Duration::from_millis(300),
        total: std::time::Duration::from_millis(900),
    }
}

/// Every adapter, one stalled server per stall shape: the submit must come back `Transient`
/// (retried by the runner) well inside the outer guard, which only fires if the deadline is missing.
#[tokio::test]
async fn every_adapter_gives_up_on_a_vendor_that_never_answers() {
    for trickle in [false, true] {
        let base = stalled_server(trickle).await;
        let client = review::vendor::http_client(short_timeouts()).unwrap();
        let adapters: Vec<Box<dyn VendorAdapter>> = vec![
            Box::new(AbuseIpDb::new(client.clone(), "k", base.clone())),
            Box::new(DShield::new(client.clone(), "k:k", base.clone())),
            Box::new(OtxAdapter::new(client.clone(), "k", base.clone())),
            Box::new(Spamhaus::new(client.clone(), "k", base.clone())),
        ];
        for adapter in adapters {
            let report = sample_report(vec!["22".to_string()]);
            let started = std::time::Instant::now();
            let res =
                tokio::time::timeout(std::time::Duration::from_secs(10), adapter.submit(&report))
                    .await
                    .unwrap_or_else(|_| {
                        panic!(
                            "{} (trickle={trickle}) never returned: the client has no deadline",
                            adapter.name()
                        )
                    });
            let err = res.unwrap_err();
            assert!(
                matches!(err, VendorError::Transient { status: 0, .. }),
                "{} (trickle={trickle}): expected a transient request error, got {err:?}",
                adapter.name()
            );
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "{} (trickle={trickle}) took {:?}",
                adapter.name(),
                started.elapsed()
            );
        }
    }
}

/// The production constants are finite and ordered, so a future edit cannot quietly turn a deadline
/// into "effectively never".
#[test]
fn the_production_vendor_timeouts_are_conservative_and_ordered() {
    let t = review::vendor::ClientTimeouts::VENDOR;
    assert!(t.connect <= t.read && t.read <= t.total);
    assert!(t.total <= std::time::Duration::from_secs(120));
    assert!(!t.connect.is_zero());
    review::vendor::http_client(t).expect("the production client builds");
}

/// reqwest's read timeout is one timer from the start of the request until the response headers
/// arrive, not a gap between reads: a server that is merely slow to answer is cut at `read` even
/// though `total` has plenty left. This pins that behaviour, which is why VirusTotal (an upload
/// followed by server-side processing) must not set `read` below `total`.
#[tokio::test]
async fn the_read_deadline_bounds_the_wait_for_response_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = read_request(&mut stream).await;
                tokio::time::sleep(std::time::Duration::from_millis(900)).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            });
        }
    });
    let url = format!("http://{addr}");
    let slow_read = review::vendor::http_client(review::vendor::ClientTimeouts {
        connect: std::time::Duration::from_secs(5),
        read: std::time::Duration::from_millis(300),
        total: std::time::Duration::from_secs(5),
    })
    .unwrap();
    assert!(slow_read.post(&url).body("x").send().await.is_err());
    let read_equals_total = review::vendor::http_client(review::vendor::ClientTimeouts {
        connect: std::time::Duration::from_secs(5),
        read: std::time::Duration::from_secs(5),
        total: std::time::Duration::from_secs(5),
    })
    .unwrap();
    assert!(read_equals_total.post(&url).body("x").send().await.is_ok());
}

/// VirusTotal's upload plus its processing share one header wait, so `read` may not undercut
/// `total` (it did, at 15 s against 30 s, halving the upload window).
#[test]
fn the_virustotal_read_deadline_does_not_undercut_its_total() {
    let t = review::vendor::ClientTimeouts::VIRUSTOTAL;
    assert!(t.read >= t.total, "{t:?}");
    assert!(t.total <= std::time::Duration::from_secs(120));
    assert!(!t.connect.is_zero());
    review::vendor::http_client(t).expect("the VirusTotal client builds");
}
