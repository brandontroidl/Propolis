//! DShield / SANS ISC submission adapter.
//!
//! Submits honeypot observations to `POST /submitapi/` using ISC's HMAC-SHA256
//! authentication, verified against the reference client at
//! `github.com/DShield-ISC/dshield/srv/dshield/DShield.py`.
//!
//! Auth: `X-ISC-Authorization: ISC-HMAC-SHA256 Credentials=<hash> Userid=<id> Nonce=<nonce>`
//! where hash = base64(HMAC-SHA256(key=nonce+userid, msg=api_key)).
//!
//! The `api_key` field arrives as `"userid:apikey"` from config.rs (which concatenates
//! PROPOLIS_VENDOR_DSHIELD_USER and PROPOLIS_VENDOR_DSHIELD_KEY). This adapter splits
//! on the first `:` to recover both parts.

use async_trait::async_trait;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use super::{VendorAdapter, VendorError, VendorReport, VendorResponse, send_and_classify};

pub const DEFAULT_BASE_URL: &str = "https://www.dshield.org";

pub struct DShield {
    client: reqwest::Client,
    user_id: String,
    api_key: String,
    base_url: String,
}

impl DShield {
    pub fn new(
        client: reqwest::Client,
        combined_key: impl Into<String>,
        base_url: impl Into<String>,
    ) -> Self {
        let combined = combined_key.into();
        let (user_id, api_key) = match combined.split_once(':') {
            Some((u, k)) => (u.to_string(), k.to_string()),
            None => (String::new(), combined),
        };
        Self {
            client,
            user_id,
            api_key,
            base_url: base_url.into(),
        }
    }

    fn build_auth_header(&self) -> String {
        let nonce_bytes: [u8; 8] = rand::random();
        let nonce = base64::engine::general_purpose::STANDARD.encode(nonce_bytes);

        let hmac_key = format!("{}{}", nonce, self.user_id);
        let mut mac = Hmac::<Sha256>::new_from_slice(hmac_key.as_bytes())
            .expect("HMAC accepts any key length");
        mac.update(self.api_key.as_bytes());
        let hash = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());

        format!(
            "ISC-HMAC-SHA256 Credentials={hash} Userid={} Nonce={nonce}",
            self.user_id
        )
    }
}

/// The log-type this adapter submits under, and the schema `LogEntry` below implements.
///
/// ISC accepts several (`firewall`, `sshlogin`, `telnetlogin`, `404report`, `httprequest`,
/// `webhoneypot`, `cowrie`), each with its OWN per-entry field names, and it does not reject an
/// entry whose fields it does not recognise - it answers `OK <n> Bytes received` and drops the
/// record. That is precisely what happened here: entries were sent as `{time, source, port}`,
/// which matches no schema ISC defines, so every submission was accepted and none was ever
/// attributed to the account.
///
/// `cowrie` is the honeypot-session schema, verified against Cowrie's own DShield output plugin
/// (`cowrie/src/cowrie/output/dshield.py`). It is used here in preference to `firewall` because
/// it needs no field this crate would have to invent: the `firewall` schema wants
/// `sip`/`dip`/`sport`/`dport`/`proto`, of which only the source IP is actually known at
/// submission time - a destination IP and an attacker source port would both have to be
/// fabricated or omitted, and a fabricated field is how a record gets silently dropped.
const LOG_TYPE: &str = "cowrie";

#[derive(serde::Serialize)]
struct SubmitPayload {
    r#type: String,
    logs: Vec<serde_json::Value>,
    authheader: String,
}

/// The log type DShield's firewall page is built from, and the one the account's "Log Submission
/// Summary" counts. Sent in addition to `cowrie`, and only when the ledger holds a real
/// destination for the address (see [`FirewallEntry`]).
const FIREWALL_LOG_TYPE: &str = "firewall";

/// One connection, in ISC's `firewall` schema, as the reference sensor's `fwlogparser.py` builds it:
/// `time` (epoch seconds), `sip`, `dip`, `proto` (IANA number), `sport`, `dport`, `flags` and
/// `version` (4 or 6).
///
/// The shape is the reference client's exactly: its parser takes `sport` and `dport` from the
/// kernel log as strings, always sets the `flags` key (an empty string when no flag bits are
/// known), and keeps `time`, `proto` and `version` as integers. ISC silently drops an entry that
/// lacks a key it expects (see [`LogEntry`]), so a missing `flags` is the likeliest reason an
/// entry that returned `200` never reached the account.
///
/// Every value is a recorded fact: `time` is the event's `observed_at`, `sip` the attacker, `dip`
/// the event's `wan_ip` (the node's own address, not masked as the reference sensor's optional
/// anonymising does), `sport` the event's `remote_port` (the attacker's own source port, which ISC's
/// spec lists as required) and `dport` its `local_port`. The ledger records no TCP flags, so `flags` is the
/// empty string, which is what the reference sends when none are known, never a guessed flag set.
#[derive(serde::Serialize)]
struct FirewallEntry {
    time: i64,
    sip: String,
    dip: String,
    proto: u8,
    sport: String,
    dport: String,
    flags: &'static str,
    version: u8,
}

/// IANA protocol number for TCP: the ledger's sighting is an established connection.
const PROTO_TCP: u8 = 6;

fn firewall_entry(source_ip: std::net::IpAddr, s: &super::Sighting) -> FirewallEntry {
    FirewallEntry {
        time: s.observed_at.timestamp(),
        sip: source_ip.to_string(),
        dip: s.dest_ip.to_string(),
        proto: PROTO_TCP,
        sport: s.source_port.to_string(),
        dport: s.dest_port.to_string(),
        flags: "",
        version: if source_ip.is_ipv4() { 4 } else { 6 },
    }
}

/// One honeypot session, in ISC's `cowrie` schema.
///
/// The field set matches Cowrie's own DShield output plugin EXACTLY (verified against
/// `cowrie/src/cowrie/output/dshield.py`, which sends `timestamp, source_ip, user, password,
/// lastcommand, hassh, banner` per log). DShield silently DROPS a cowrie record that is missing any
/// of those keys - it answers `OK <n> Bytes received` and attributes nothing - which is why an
/// earlier four-field entry (no `password`/`hassh`/`banner`) submitted cleanly yet never showed up
/// on the account's report. Every field is therefore present; the ones this crate does not thread
/// through (`user`, `last_command`, `hassh`, `banner`) are empty strings.
///
/// `password` is present but ALWAYS empty: this honeypot drops captured passwords by design, so it
/// has none to send. Sending an empty string satisfies the schema without transmitting a
/// credential - the field's presence is required for attribution, its content is not.
#[derive(serde::Serialize)]
struct LogEntry {
    timestamp: String,
    source_ip: String,
    user: String,
    password: String,
    #[serde(rename = "lastcommand")]
    last_command: String,
    hassh: String,
    banner: String,
}

impl DShield {
    /// POST one log type. DShield answers 200 whatever it did with the entries, so a 200 means
    /// only that the request was accepted; a body starting `ERROR` is a refusal.
    async fn post(
        &self,
        log_type: &str,
        logs: Vec<serde_json::Value>,
    ) -> Result<VendorResponse, VendorError> {
        let url = format!("{}/submitapi/", self.base_url);
        let auth_header = self.build_auth_header();
        let payload = SubmitPayload {
            r#type: log_type.to_string(),
            logs,
            authheader: auth_header.clone(),
        };
        let builder = self
            .client
            .post(url)
            .header("X-ISC-Authorization", &auth_header)
            .header("X-ISC-LogType", log_type)
            .header("User-Agent", "Propolis/0.1")
            .json(&payload);

        match send_and_classify(builder).await {
            Ok(resp) if resp.body.starts_with("ERROR") => Err(VendorError::Permanent {
                status: resp.status,
                body: resp.body,
            }),
            other => other,
        }
    }
}

#[async_trait]
impl VendorAdapter for DShield {
    fn name(&self) -> &str {
        "dshield"
    }

    async fn submit(&self, report: &VendorReport) -> Result<VendorResponse, VendorError> {
        if self.user_id.is_empty() || self.api_key.is_empty() {
            return Err(VendorError::Permanent {
                status: 0,
                body: "DShield requires both PROPOLIS_VENDOR_DSHIELD_USER and PROPOLIS_VENDOR_DSHIELD_KEY".into(),
            });
        }

        let session = LogEntry {
            timestamp: report.evidence_window.1.to_rfc3339(),
            source_ip: report.source_ip.to_string(),
            user: String::new(),
            password: String::new(),
            last_command: String::new(),
            hassh: String::new(),
            banner: String::new(),
        };
        let mut response = self.post(LOG_TYPE, vec![to_log(&session)]).await?;

        // The firewall log rides along once the cowrie log was accepted. Its failure never fails
        // the report (the session log already went), but it is recorded in the response body so the
        // submission row shows what happened to each.
        if let Some(sighting) = &report.sighting {
            let entry = firewall_entry(report.source_ip, sighting);
            let note = match self.post(FIREWALL_LOG_TYPE, vec![to_log(&entry)]).await {
                Ok(fw) => format!("{} {}", fw.status, fw.body.trim()),
                Err(e) => {
                    tracing::warn!(error = %e, ip = %report.source_ip, "dshield firewall log failed");
                    format!("failed: {e}")
                }
            };
            response.body = format!("{}; firewall: {note}", response.body.trim());
        }
        Ok(response)
    }
}

fn to_log<T: serde::Serialize>(entry: &T) -> serde_json::Value {
    serde_json::to_value(entry).expect("a plain struct of strings and integers serializes")
}
