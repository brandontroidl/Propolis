//! The DNSBL zone and the STIX 2.1 bundle, pinned against exact text and, for STIX, parsed as the
//! JSON a consumer will read. The UUIDs are the RFC 4122 version-5 values computed independently
//! (Python's `uuid.uuid5` over the same namespace), so a hand-rolled hash that merely looks like a
//! UUID does not pass.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use feed::FeedEntry;
use feed::export::{export_dnsbl, export_stix};
use serde_json::Value;

fn generated() -> DateTime<Utc> {
    "2026-07-29T14:37:52Z".parse().unwrap()
}

fn until() -> DateTime<Utc> {
    "2026-07-30T14:00:00Z".parse().unwrap()
}

fn entry(ip: &str, first_seen: &str) -> FeedEntry {
    let at: DateTime<Utc> = first_seen.parse().unwrap();
    FeedEntry {
        source_ip: ip.parse::<IpAddr>().unwrap(),
        tier: None,
        first_seen: at,
        last_seen: at,
        event_count: 7,
        distinct_categories: 2,
        categories: vec!["port_scan".into()],
        valid_from: at,
        valid_until: at,
    }
}

/// Both families, plus an IPv4-mapped IPv6 address naming the same host as the first entry.
fn mixed() -> Vec<FeedEntry> {
    vec![
        entry("45.10.30.7", "2026-07-20T09:00:00Z"),
        entry("45.10.30.90", "2026-07-21T10:00:00Z"),
        entry("2003:aaaa:bbbb::7", "2026-07-22T11:00:00Z"),
        entry("::ffff:45.10.30.7", "2026-07-23T12:00:00Z"),
    ]
}

// ---------- DNSBL ----------

#[test]
fn the_dnsbl_lists_each_address_by_its_reversed_name_with_a_text_record() {
    let v6 = format!("7{}.b.b.b.b.a.a.a.a.3.0.0.2", ".0".repeat(19));
    assert_eq!(
        export_dnsbl("aggressive", generated(), &mixed()),
        format!(
            "; Propolis DNSBL - aggressive tier\n\
             ; Generated: 2026-07-29T14:00:00Z\n\
             $TTL 300\n\
             @ IN SOA localhost. hostmaster.localhost. 2026072914 3600 600 86400 300\n\
             @ IN NS localhost.\n\
             7.30.10.45 IN A 127.0.0.2\n\
             7.30.10.45 IN TXT \"Listed by Propolis (aggressive tier)\"\n\
             90.30.10.45 IN A 127.0.0.2\n\
             90.30.10.45 IN TXT \"Listed by Propolis (aggressive tier)\"\n\
             {v6} IN A 127.0.0.2\n\
             {v6} IN TXT \"Listed by Propolis (aggressive tier)\"\n"
        )
    );
}

#[test]
fn an_empty_dnsbl_is_a_valid_zone_that_lists_nothing() {
    let out = export_dnsbl("standard", generated(), &[]);
    assert_eq!(out.lines().count(), 5);
    assert!(out.ends_with("@ IN NS localhost.\n"));
}

// ---------- STIX ----------

fn parse(out: &str) -> Value {
    serde_json::from_str(out).expect("the bundle is one JSON document")
}

fn objects(doc: &Value) -> &Vec<Value> {
    doc["objects"].as_array().unwrap()
}

#[test]
fn the_bundle_is_json_with_one_object_per_line() {
    let out = export_stix("aggressive", generated(), until(), &mixed());
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines[0].starts_with("{\"type\":\"bundle\",\"id\":\"bundle--"));
    assert!(lines[0].ends_with("\"objects\":["));
    assert_eq!(*lines.last().unwrap(), "]}");
    // identity, grouping, then three indicators (the mapped address is the first one again).
    assert_eq!(lines.len(), 2 + 5);
    for line in &lines[1..lines.len() - 1] {
        let json = line.strip_suffix(',').unwrap_or(line);
        serde_json::from_str::<Value>(json).expect("each object line is JSON");
    }
    assert_eq!(objects(&parse(&out)).len(), 5);
}

#[test]
fn indicators_name_each_address_once_with_stable_version_5_ids() {
    let doc = parse(&export_stix("aggressive", generated(), until(), &mixed()));
    let indicators: Vec<&Value> = objects(&doc)
        .iter()
        .filter(|o| o["type"] == "indicator")
        .collect();
    assert_eq!(indicators.len(), 3);

    let first = indicators[0];
    assert_eq!(
        first["id"],
        "indicator--c49add3c-8528-5179-ac5e-415fe48e6d18"
    );
    assert_eq!(first["pattern"], "[ipv4-addr:value = '45.10.30.7']");
    assert_eq!(first["pattern_type"], "stix");
    assert_eq!(first["spec_version"], "2.1");
    // The first sighting of the address, the build hour, and the feed's own expiry.
    assert_eq!(first["created"], "2026-07-20T09:00:00.000Z");
    assert_eq!(first["modified"], "2026-07-29T14:00:00.000Z");
    assert_eq!(first["valid_from"], "2026-07-29T14:00:00.000Z");
    assert_eq!(first["valid_until"], "2026-07-30T14:00:00.000Z");
    assert_eq!(first["indicator_types"][0], "malicious-activity");
    assert_eq!(
        indicators[2]["id"],
        "indicator--ca1cace6-8be8-5b89-801f-bd9dcd44b82e"
    );
    assert_eq!(
        indicators[2]["pattern"],
        "[ipv6-addr:value = '2003:aaaa:bbbb::7']"
    );

    // The same address in another tier, a later build, is the same indicator.
    let later: DateTime<Utc> = "2026-07-30T01:00:00Z".parse().unwrap();
    let other = parse(&export_stix("standard", later, until(), &mixed()));
    let again = objects(&other)
        .iter()
        .find(|o| o["type"] == "indicator")
        .unwrap();
    assert_eq!(again["id"], first["id"]);
    assert_eq!(again["created"], first["created"]);
    assert_ne!(again["modified"], first["modified"]);
}

#[test]
fn the_grouping_names_the_tier_once_and_lists_every_indicator() {
    let doc = parse(&export_stix("standard", generated(), until(), &mixed()));
    let objs = objects(&doc);
    assert_eq!(objs[0]["type"], "identity");
    assert_eq!(
        objs[0]["id"],
        "identity--fd5563d7-a0d7-54d7-8c56-55ca576f33d6"
    );
    let grouping = &objs[1];
    assert_eq!(grouping["type"], "grouping");
    assert_eq!(grouping["name"], "Propolis standard tier");
    assert_eq!(grouping["context"], "suspicious-activity");
    let refs: Vec<&str> = grouping["object_refs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    let ids: Vec<&str> = objs[2..]
        .iter()
        .map(|o| o["id"].as_str().unwrap())
        .collect();
    assert_eq!(refs, ids);
    // The tier is the file: no indicator carries it, and nothing carries a score.
    for object in &objs[2..] {
        let text = object.to_string();
        assert!(!text.contains("standard"), "{text}");
        for field in ["confidence", "score", "labels"] {
            assert!(object.get(field).is_none(), "{field}");
        }
    }
}

#[test]
fn an_empty_feed_is_a_bundle_of_the_identity_alone() {
    let doc = parse(&export_stix("standard", generated(), until(), &[]));
    assert_eq!(objects(&doc).len(), 1);
    assert_eq!(objects(&doc)[0]["type"], "identity");
}

#[test]
fn every_timestamp_is_an_hour_boundary_with_the_three_digits_stix_requires() {
    let out = export_stix("aggressive", generated(), until(), &mixed());
    for line in out.lines() {
        let mut rest = line;
        while let Some(at) = rest.find("T") {
            let stamp = &rest[at - 10..at + 14];
            if stamp.as_bytes()[0].is_ascii_digit() && stamp.ends_with('Z') {
                assert!(stamp.ends_with(":00:00.000Z"), "{stamp}");
            }
            rest = &rest[at + 1..];
        }
    }
}
