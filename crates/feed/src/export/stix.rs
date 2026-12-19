//! STIX 2.1 exporter: the feed as a bundle of `indicator` objects, for threat-intelligence
//! platforms that import STIX (MISP, OpenCTI and the like) from a file or an HTTP feed. It is a file
//! format only; Propolis does not serve TAXII.
//!
//! The bundle is valid JSON laid out one object per line, so a consumer or the sync script can
//! check it line by line:
//!
//! ```text
//! {"type":"bundle","id":"bundle--...","objects":[
//! <identity>,
//! <grouping>,
//! <indicator>,
//! ...
//! <indicator>
//! ]}
//! ```
//!
//! Like the JSON format it carries no score, no confidence and no per-address tier: the tier is the
//! file, and it is named once, by the `grouping` that lists every indicator. A feed with no entries
//! is a bundle holding only the identity, since a grouping must list at least one object.
//!
//! Identifiers are UUIDv5 over a fixed namespace and the thing named, so an address keeps the same
//! indicator id from one build to the next and a platform updates it instead of piling up copies.
//! `created` is when the address was first seen, `modified` is the build, and `valid_until` is when
//! the feed says the listing lapses. All of them are hour boundaries, like every timestamp the feed
//! publishes.

use std::collections::HashSet;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use sha1::{Digest, Sha1};

use crate::FeedEntry;

use super::format_timestamp;

/// The namespace of every Propolis STIX id. Fixed for ever: changing it gives every address a new
/// id and strands what consumers already hold.
/// When Propolis's own objects (the identity, a tier's grouping) were first created. A STIX object
/// keeps its `created` for every later version, so these are constants and only `modified` moves.
const FIRST_CREATED: &str = "2026-01-01T00:00:00.000Z";

const NAMESPACE: [u8; 16] = [
    0x7f, 0x1b, 0x6c, 0x0e, 0x2b, 0x84, 0x4a, 0x3e, 0x9c, 0x53, 0x5d, 0x0a, 0x1e, 0x8f, 0x4b, 0x72,
];

/// RFC 4122 UUIDv5 of `name` in [`NAMESPACE`], in its text form.
fn uuid5(name: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(NAMESPACE);
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// A STIX timestamp: the feed's hour-boundary form with the three fractional digits STIX 2.1
/// requires of `created` and `modified`.
fn stix_time(dt: DateTime<Utc>) -> String {
    let text = format_timestamp(dt);
    format!("{}.000Z", text.trim_end_matches('Z'))
}

/// Render `entries` (already built, sorted and exclusion-filtered) as this tier's STIX bundle.
/// `tier_name` is the feed's own name (`aggressive`, `standard`, `all-7d`).
pub fn export_stix(
    tier_name: &str,
    generated: DateTime<Utc>,
    valid_until: DateTime<Utc>,
    entries: &[FeedEntry],
) -> String {
    let modified = stix_time(generated);
    let until = stix_time(valid_until);
    let identity = format!("identity--{}", uuid5("identity:propolis"));

    let mut seen = HashSet::new();
    let mut indicators: Vec<(String, String)> = Vec::new();
    for entry in entries {
        let ip = entry.source_ip.to_canonical();
        if !seen.insert(ip) {
            continue;
        }
        let kind = match ip {
            IpAddr::V4(_) => "ipv4-addr",
            IpAddr::V6(_) => "ipv6-addr",
        };
        let id = format!("indicator--{}", uuid5(&format!("indicator:{ip}")));
        let line = format!(
            "{{\"type\":\"indicator\",\"spec_version\":\"2.1\",\"id\":\"{id}\",\
             \"created_by_ref\":\"{identity}\",\"created\":\"{created}\",\"modified\":\"{modified}\",\
             \"name\":\"{ip}\",\"indicator_types\":[\"malicious-activity\"],\
             \"pattern\":\"[{kind}:value = '{ip}']\",\"pattern_type\":\"stix\",\
             \"pattern_version\":\"2.1\",\"valid_from\":\"{modified}\",\"valid_until\":\"{until}\"}}",
            created = stix_time(entry.first_seen),
        );
        indicators.push((id, line));
    }

    let bundle = format!(
        "bundle--{}",
        uuid5(&format!("bundle:{tier_name}:{modified}"))
    );
    let mut out = format!("{{\"type\":\"bundle\",\"id\":\"{bundle}\",\"objects\":[\n");
    let mut objects = vec![format!(
        "{{\"type\":\"identity\",\"spec_version\":\"2.1\",\"id\":\"{identity}\",\
         \"created\":\"{FIRST_CREATED}\",\"modified\":\"{FIRST_CREATED}\",\
         \"name\":\"Propolis\",\"identity_class\":\"system\"}}"
    )];
    if !indicators.is_empty() {
        let refs = indicators
            .iter()
            .map(|(id, _)| format!("\"{id}\""))
            .collect::<Vec<_>>()
            .join(",");
        objects.push(format!(
            "{{\"type\":\"grouping\",\"spec_version\":\"2.1\",\"id\":\"grouping--{}\",\
             \"created_by_ref\":\"{identity}\",\"created\":\"{FIRST_CREATED}\",\"modified\":\"{modified}\",\
             \"name\":\"Propolis {tier_name} tier\",\"context\":\"suspicious-activity\",\
             \"object_refs\":[{refs}]}}",
            uuid5(&format!("grouping:{tier_name}")),
        ));
    }
    objects.extend(indicators.into_iter().map(|(_, line)| line));
    out.push_str(&objects.join(",\n"));
    out.push_str("\n]}\n");
    out
}
