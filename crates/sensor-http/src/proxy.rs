//! Client addresses behind a trusted proxy.
//!
//! The sensor takes a connection's source from the TCP peer. Behind a reverse proxy (the
//! monitor setup in `docs/operations/http-monitor-proxy.md`, where the proxy mirrors each request
//! to this sensor) every connection comes from the proxy, so the real client is only named in a
//! header. A header is whatever its sender wrote, so it is believed from exactly one kind of peer:
//! one the operator listed in `PROPOLIS_HTTP_TRUSTED_PROXIES`. From any other peer the header is
//! ignored and the TCP peer stays the source. With the list empty (the default) none of this runs.
//!
//! Fail closed: when the peer is trusted but the header cannot be read unambiguously, the request
//! has no attributable client and the handler records nothing for it, rather than scoring the
//! proxy's own address or a guess.

use std::net::IpAddr;

/// The widest trust an entry may grant: a list entry shorter than this is refused at startup, so a
/// typo such as `0.0.0.0/0` cannot let anyone name their own address.
const MIN_PREFIX_V4: u8 = 8;
const MIN_PREFIX_V6: u8 = 16;

/// The most `X-Forwarded-For` entries read. A longer chain is not a proxy hop chain.
const MAX_XFF_ENTRIES: usize = 16;

/// One network of the trusted list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cidr {
    net: IpAddr,
    prefix: u8,
}

fn canonical(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

fn masked(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let keep = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            IpAddr::V4((bits & keep).into())
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let keep = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            IpAddr::V6((bits & keep).into())
        }
    }
}

impl Cidr {
    /// `addr` or `addr/prefix`. `None` for anything else or a prefix past the address length.
    fn parse(entry: &str) -> Option<Cidr> {
        let (addr, prefix) = match entry.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (entry, None),
        };
        let ip = canonical(addr.trim().parse::<IpAddr>().ok()?);
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p.trim().parse::<u8>().ok()?,
            None => max,
        };
        if prefix > max {
            return None;
        }
        Some(Cidr {
            net: masked(ip, prefix),
            prefix,
        })
    }

    fn wide_enough_to_refuse(&self) -> bool {
        match self.net {
            IpAddr::V4(_) => self.prefix < MIN_PREFIX_V4,
            IpAddr::V6(_) => self.prefix < MIN_PREFIX_V6,
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        ip.is_ipv4() == self.net.is_ipv4() && masked(ip, self.prefix) == self.net
    }
}

/// The peers whose `X-Forwarded-For` is believed. Empty by default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    nets: Vec<Cidr>,
}

impl TrustedProxies {
    /// No trusted proxy: the TCP peer is always the source.
    pub fn none() -> Self {
        Self::default()
    }

    /// A comma-separated list of addresses or CIDRs. The error is the entry that is not one, or
    /// that trusts a range wider than a /8 (IPv4) or /16 (IPv6).
    pub fn parse_list(raw: &str) -> Result<Self, String> {
        let mut nets = Vec::new();
        for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let cidr = Cidr::parse(entry).ok_or_else(|| entry.to_string())?;
            if cidr.wide_enough_to_refuse() {
                return Err(entry.to_string());
            }
            nets.push(cidr);
        }
        Ok(Self { nets })
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    /// Whether `peer` is a listed proxy.
    pub fn contains(&self, peer: IpAddr) -> bool {
        self.nets.iter().any(|net| net.contains(peer))
    }

    /// The client named by one `X-Forwarded-For` value: the rightmost entry that is not itself a
    /// listed proxy, so a client that sends its own `X-Forwarded-For` only adds entries to the left
    /// of the one the proxy appended. `None` when the value cannot be read unambiguously: an entry
    /// that is not an address, more than [`MAX_XFF_ENTRIES`] entries, or every entry a proxy.
    pub fn client_from_xff(&self, value: &str) -> Option<IpAddr> {
        let entries: Vec<&str> = value.split(',').map(str::trim).collect();
        if entries.len() > MAX_XFF_ENTRIES {
            return None;
        }
        for entry in entries.iter().rev() {
            let ip = canonical(entry.parse::<IpAddr>().ok()?);
            if !self.contains(ip) {
                return Some(ip);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn proxies(list: &str) -> TrustedProxies {
        TrustedProxies::parse_list(list).unwrap()
    }

    #[test]
    fn an_empty_or_blank_list_trusts_nobody() {
        for raw in ["", "  ", " , "] {
            let p = proxies(raw);
            assert!(p.is_empty());
            assert!(!p.contains(ip("127.0.0.1")));
        }
    }

    #[test]
    fn addresses_and_cidrs_match_exactly_their_network() {
        let p = proxies("192.0.2.10, 198.51.100.0/24, 2001:db8::/32");
        assert!(p.contains(ip("192.0.2.10")));
        assert!(!p.contains(ip("192.0.2.11")));
        assert!(p.contains(ip("198.51.100.200")));
        assert!(!p.contains(ip("198.51.101.1")));
        assert!(p.contains(ip("2001:db8:ffff::1")));
        assert!(!p.contains(ip("2001:db9::1")));
        // The families never match each other, and a mapped IPv4 is judged as the IPv4.
        assert!(p.contains(ip("::ffff:192.0.2.10")));
        assert!(!p.contains(ip("::ffff:192.0.2.11")));
    }

    #[test]
    fn a_malformed_or_too_wide_entry_is_refused_by_name() {
        for bad in [
            "nope",
            "192.0.2.1/33",
            "2001:db8::/129",
            "192.0.2.0/-1",
            "0.0.0.0/0",
            "10.0.0.0/7",
            "::/0",
            "2001::/15",
        ] {
            assert_eq!(
                TrustedProxies::parse_list(&format!("127.0.0.1, {bad}")),
                Err(bad.to_string()),
                "{bad}"
            );
        }
        assert!(TrustedProxies::parse_list("10.0.0.0/8, 2001::/16").is_ok());
    }

    #[test]
    fn the_client_is_the_rightmost_entry_that_is_not_a_proxy() {
        let p = proxies("127.0.0.1, 192.0.2.0/24");
        assert_eq!(p.client_from_xff("203.0.113.9"), Some(ip("203.0.113.9")));
        // A hop chain: client, then the proxies that forwarded it.
        assert_eq!(
            p.client_from_xff("203.0.113.9, 192.0.2.5, 127.0.0.1"),
            Some(ip("203.0.113.9"))
        );
        // The client wrote its own header: what it prepended is to the left of the entry the
        // proxy appended, so it is never reached.
        assert_eq!(
            p.client_from_xff("10.9.9.9, 203.0.113.9"),
            Some(ip("203.0.113.9"))
        );
        // Garbage to the left of the proxy-appended entry is the client's own and never read.
        assert_eq!(
            p.client_from_xff("garbage, 203.0.113.9"),
            Some(ip("203.0.113.9"))
        );
        assert_eq!(
            p.client_from_xff("2001:db8::7"),
            Some(ip("2001:db8::7")),
            "an IPv6 client"
        );
    }

    #[test]
    fn an_unreadable_or_all_proxy_chain_names_no_client() {
        let p = proxies("127.0.0.1");
        for value in [
            "",
            "garbage",
            "203.0.113.9, garbage",
            "203.0.113.9:443",
            "127.0.0.1",
            "127.0.0.1, 127.0.0.1",
        ] {
            assert_eq!(p.client_from_xff(value), None, "{value:?}");
        }
        let long = vec!["203.0.113.9"; MAX_XFF_ENTRIES + 1].join(",");
        assert_eq!(p.client_from_xff(&long), None);
    }
}
