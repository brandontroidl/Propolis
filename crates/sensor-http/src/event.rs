//! The two events an HTTP request produces, built from the request's facts.
//!
//! Shared by the honeypot handler and by `proxy-http`, so a request records the same fields whether
//! the sensor answered it or a proxy forwarded it: credential redaction, value caps, the claimed
//! crawler label and the `http_attack` classification live here once.

use std::net::IpAddr;

use sensor_framework::{Uuid, canary, sanitize_value};
use sensor_wire::{
    PROTO_TCP, SIGNAL_HONEYPOT_COMMAND_EXEC, SIGNAL_HONEYPOT_CONNECTION, SensorEvent, WIRE_VERSION,
};

use crate::{attack, redact};

pub const PROTOCOL_LABEL: &str = "http";

/// The most of a body that is kept for the event's preview and for classification.
pub const MAX_BODY_CAPTURE: usize = 65536;

/// What one request was, as received.
pub struct RequestFacts<'a> {
    pub method: &'a str,
    /// The request target's path, as sent.
    pub path: &'a str,
    pub query: Option<&'a str>,
    /// The request line and header lines, for payloads carried in a header.
    pub head: &'a str,
    /// First value of a header by lowercase name.
    pub header: &'a dyn Fn(&str) -> Option<String>,
    /// The captured prefix of the body, at most [`MAX_BODY_CAPTURE`] bytes.
    pub body: &'a [u8],
    /// Bytes of body the request declared, and bytes of it that arrived.
    pub body_declared: usize,
    pub body_received: usize,
    /// Whether the request went on to a real site, where sending a file is ordinary use.
    pub forwarded: bool,
}

pub fn connection_event(
    source_ip: IpAddr,
    wan_ip: Option<IpAddr>,
    session_id: Uuid,
    tls: bool,
) -> SensorEvent {
    // The key is absent (not false) on the plain path so plain events stay byte-identical.
    let mut metadata = serde_json::json!({ "protocol_label": PROTOCOL_LABEL });
    if tls {
        metadata["tls"] = serde_json::Value::Bool(true);
    }
    SensorEvent {
        v: WIRE_VERSION,
        source_ip,
        wan_ip,
        sensor: PROTOCOL_LABEL.to_string(),
        signal_type: SIGNAL_HONEYPOT_CONNECTION.to_string(),
        protocol: PROTO_TCP.to_string(),
        authenticated: false,
        observed_at: chrono::Utc::now(),
        metadata,
        sample: None,
        session_id: Some(session_id),
        occurrence_id: None,
        reply: None,
    }
}

/// The request event. `authenticated` is the sensor's claim that the request matched an attack
/// signature (`attack::classify`); it is what lets the source reach the operator-approved
/// blocklist (`sensor_wire::origin`).
pub fn request_event(
    facts: &RequestFacts<'_>,
    source_ip: IpAddr,
    wan_ip: Option<IpAddr>,
    session_id: Uuid,
    tls: bool,
) -> SensorEvent {
    // Credentials are cut out before the sanitizer and the caps: every value under a
    // password-like name, the Authorization/Proxy-Authorization credentials, every cookie value, a
    // userinfo password in the target (docs/security/sample-and-credential-privacy.md states what
    // the textual scanners do and do not promise). The flag is absent, not false, when nothing was
    // replaced, so credential-free events stay byte-identical.
    let mut credentials_redacted = false;
    let method = sanitize_value(facts.method, 16);
    let kept = redact::redact_target(facts.path).inspect(|_| credentials_redacted = true);
    let path = sanitize_value(kept.as_deref().unwrap_or(facts.path), 2048);
    let user_agent = (facts.header)("user-agent")
        .map(|v| sanitize_value(&v, 512))
        .unwrap_or_default();
    let host = (facts.header)("host")
        .map(|v| sanitize_value(&v, 255))
        .unwrap_or_default();

    let mut metadata = serde_json::json!({
        "protocol_label": PROTOCOL_LABEL,
        "method": method,
        "path": path,
    });
    if !user_agent.is_empty() {
        // Display annotation only: the header is attacker-controlled, so this label never feeds
        // scoring or exclusion (see `crawler`).
        if let Some(label) = crate::crawler::claimed_crawler(&user_agent) {
            metadata["claimed_crawler"] = serde_json::Value::String(label.to_string());
        }
        metadata["user_agent"] = serde_json::Value::String(user_agent);
    }
    if !host.is_empty() {
        metadata["host"] = serde_json::Value::String(host);
    }
    if let Some(query) = facts.query {
        let kept = redact::redact_form(query).inspect(|_| credentials_redacted = true);
        metadata["query"] =
            serde_json::Value::String(sanitize_value(kept.as_deref().unwrap_or(query), 2048));
    }
    for (header, scheme_key, username_key) in [
        ("authorization", "auth_scheme", "auth_username"),
        (
            "proxy-authorization",
            "proxy_auth_scheme",
            "proxy_auth_username",
        ),
    ] {
        let Some(value) = (facts.header)(header) else {
            continue;
        };
        let Some(auth) = redact::redact_authorization(&value) else {
            continue;
        };
        credentials_redacted |= auth.credential_dropped;
        metadata[scheme_key] = serde_json::Value::String(sanitize_value(&auth.scheme, 32));
        if let Some(username) = auth.username {
            metadata[username_key] = serde_json::Value::String(sanitize_value(&username, 255));
        }
    }
    if let Some(cookie) = (facts.header)("cookie") {
        let kept = redact::redact_cookie(&cookie).inspect(|_| credentials_redacted = true);
        metadata["cookie"] =
            serde_json::Value::String(sanitize_value(kept.as_deref().unwrap_or(&cookie), 2048));
    }
    if facts.body_declared > 0 {
        metadata["body_size"] = serde_json::Value::Number(facts.body_received.into());
        metadata["body_declared"] = serde_json::Value::Number(facts.body_declared.into());
        metadata["body_complete"] =
            serde_json::Value::Bool(facts.body_received == facts.body_declared);
        metadata["truncated"] = serde_json::Value::Bool(facts.body_received > facts.body.len());
    }
    let body_text = String::from_utf8_lossy(facts.body);
    if !facts.body.is_empty() {
        let kept = redact::redact_body(&body_text, (facts.header)("content-type").as_deref())
            .inspect(|_| credentials_redacted = true);
        let body_preview = sanitize_value(
            kept.as_deref().unwrap_or(&body_text),
            MAX_BODY_CAPTURE.min(4096),
        );
        metadata["body_preview"] = serde_json::Value::String(body_preview);
    }
    // A file sent to the server: in a form, or as the whole body of a PUT. The name is what the
    // client says; the content is in the preview above, not captured as a sample.
    // Not recorded for a forwarded request: an upload to a real site says nothing about the client.
    let upload = match facts.method {
        _ if facts.forwarded => None,
        "PUT" if facts.body_received > 0 => facts.path.rsplit('/').next().map(str::to_string),
        _ => (facts.header)("content-type")
            .and_then(|kind| redact::multipart_file(&body_text, &kind)),
    };
    if let Some(name) = upload.filter(|name| !name.is_empty()) {
        metadata["http_upload"] = serde_json::Value::String(sanitize_value(&name, 255));
    }
    if let Some(hit) = canary::active().and_then(|c| {
        let basic = (facts.header)("authorization").and_then(|v| redact::basic_password(&v));
        basic
            .and_then(|p| c.check(&p))
            .or_else(|| c.find(facts.query.unwrap_or_default()))
            .or_else(|| c.find(&body_text))
    }) {
        canary::record(&mut metadata, &hit);
    }
    if credentials_redacted {
        metadata["credentials_redacted"] = serde_json::Value::Bool(true);
    }
    if tls {
        metadata["tls"] = serde_json::Value::Bool(true);
    }

    // Classified on the raw request, before redaction and caps; only the class tags leave.
    let user_agent_raw = (facts.header)("user-agent");
    let attack_classes = attack::classify(&attack::RequestView {
        path: facts.path,
        query: facts.query,
        user_agent: user_agent_raw.as_deref(),
        head: facts.head,
        body: &body_text,
    });
    let attack = !attack_classes.is_empty();
    if attack {
        metadata["http_attack"] = serde_json::json!(attack_classes);
    }

    SensorEvent {
        v: WIRE_VERSION,
        source_ip,
        wan_ip,
        sensor: PROTOCOL_LABEL.to_string(),
        signal_type: SIGNAL_HONEYPOT_COMMAND_EXEC.to_string(),
        protocol: PROTO_TCP.to_string(),
        authenticated: attack,
        observed_at: chrono::Utc::now(),
        metadata,
        sample: None,
        session_id: Some(session_id),
        occurrence_id: None,
        reply: None,
    }
}
