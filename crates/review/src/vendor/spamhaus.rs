//! Spamhaus Threat Intel Community portal adapter.
//!
//! Endpoint contract read from `submit.spamhaus.org/api` on 2026-12-22 and confirmed with one live
//! submission: `POST /portal/api/v1/submissions/add/ip`, JSON body `{threat_type, reason,
//! source: {object}}`, auth `Authorization: Bearer <key>`. The valid `threat_type` codes come from
//! `GET /portal/api/v1/lookup/threats-types`; for an IP they are `attack`, `bulletproof` and `spam`,
//! and every Propolis category is an attack on this node, so the code is always `attack`.
//!
//! Status handling rides on the shared classifier: 200 is accepted, 208 ("already reported") is
//! also 2xx and so also accepted, 400 (an unusable address) and 401 (a bad key) are permanent, and
//! 5xx or a transport failure is transient. The portal documents no rate limit, so the per-vendor
//! rate and cooldown settings are the only throttle. A listing is never automatic: Spamhaus reviews
//! each submission, which is why only operator-approved addresses reach this adapter.

use async_trait::async_trait;

use super::{VendorAdapter, VendorError, VendorReport, VendorResponse, send_and_classify};

pub const DEFAULT_BASE_URL: &str = "https://submit.spamhaus.org";

/// The portal's code for an IP that attacks other hosts.
pub const THREAT_TYPE_ATTACK: &str = "attack";

/// The portal caps `reason` at 3,999 characters; a longer value is a 400.
const REASON_MAX_CHARS: usize = 3_999;

pub struct Spamhaus {
    client: reqwest::Client,
    api_key: String,
    base_url: String,
}

impl Spamhaus {
    pub fn new(
        client: reqwest::Client,
        api_key: impl Into<String>,
        base_url: impl Into<String>,
    ) -> Self {
        Self {
            client,
            api_key: api_key.into(),
            base_url: base_url.into(),
        }
    }
}

#[derive(serde::Serialize)]
struct Source {
    object: String,
}

#[derive(serde::Serialize)]
struct Payload {
    threat_type: &'static str,
    reason: String,
    source: Source,
}

#[async_trait]
impl VendorAdapter for Spamhaus {
    fn name(&self) -> &str {
        "spamhaus"
    }

    async fn submit(&self, report: &VendorReport) -> Result<VendorResponse, VendorError> {
        let url = format!("{}/portal/api/v1/submissions/add/ip", self.base_url);
        let payload = Payload {
            threat_type: THREAT_TYPE_ATTACK,
            reason: report.comment.chars().take(REASON_MAX_CHARS).collect(),
            source: Source {
                object: report.source_ip.to_string(),
            },
        };
        let builder = self
            .client
            .post(url)
            .bearer_auth(&self.api_key)
            .header("Accept", "application/json")
            .json(&payload);
        send_and_classify(builder).await
    }
}
