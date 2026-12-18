//! Built-in resolver list, the system resolver and user-supplied resolvers.

use serde::Serialize;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Builtin,
    System,
    User,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolver {
    pub name: String,
    pub addr: SocketAddr,
    pub source: Source,
}

/// (name, address, primary?, note). Only well-known, long-standing addresses.
pub const BUILTIN: &[(&str, &str, bool, &str)] = &[
    ("Cloudflare", "1.1.1.1", true, "global anycast"),
    ("Cloudflare", "1.0.0.1", false, "global anycast"),
    ("Google", "8.8.8.8", true, "global anycast"),
    ("Google", "8.8.4.4", false, "global anycast"),
    ("Quad9", "9.9.9.9", true, "blocks known-malicious domains"),
    ("Quad9", "149.112.112.112", false, "blocks known-malicious domains"),
    ("OpenDNS", "208.67.222.222", true, "Cisco"),
    ("OpenDNS", "208.67.220.220", false, "Cisco"),
    ("AdGuard", "94.140.14.14", true, "blocks ads and trackers"),
    ("KT (KR)", "168.126.63.1", true, "Korean ISP resolver"),
    ("KT (KR)", "168.126.63.2", false, "Korean ISP resolver"),
    ("SK Broadband (KR)", "210.220.163.82", true, "Korean ISP resolver; may answer subscribers only"),
    ("LG U+ (KR)", "164.124.101.2", true, "Korean ISP resolver; may answer subscribers only"),
    ("Cloudflare v6", "2606:4700:4700::1111", true, "global anycast"),
    ("Google v6", "2001:4860:4860::8888", true, "global anycast"),
    ("Quad9 v6", "2620:fe::fe", true, "blocks known-malicious domains"),
];

pub fn builtin(include_secondary: bool, include_v6: bool) -> Vec<Resolver> {
    BUILTIN
        .iter()
        .filter(|(_, _, primary, _)| include_secondary || *primary)
        .filter_map(|(name, ip, _, _)| {
            let ip: IpAddr = ip.parse().ok()?;
            if ip.is_ipv6() && !include_v6 {
                return None;
            }
            Some(Resolver { name: (*name).to_string(), addr: SocketAddr::new(ip, 53), source: Source::Builtin })
        })
        .collect()
}

/// Parse `nameserver` lines of a resolv.conf file.
pub fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("").trim();
        let mut it = line.split_whitespace();
        if it.next() != Some("nameserver") {
            continue;
        }
        if let Some(addr) = it.next() {
            // Drop an IPv6 zone id such as fe80::1%eth0.
            let addr = addr.split('%').next().unwrap_or(addr);
            if let Ok(ip) = addr.parse::<IpAddr>() {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

/// The resolvers the operating system uses (Unix only; on Windows use --resolver).
pub fn system() -> Vec<Resolver> {
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    parse_resolv_conf(&text)
        .into_iter()
        .map(|ip| {
            let stub = ip.is_loopback();
            Resolver {
                name: if stub { "System (local stub)".into() } else { "System".into() },
                addr: SocketAddr::new(ip, 53),
                source: Source::System,
            }
        })
        .collect()
}

/// Parse a user resolver spec: `IP`, `IP:PORT`, `[IPv6]:PORT` or `NAME=...`.
pub fn parse_spec(spec: &str) -> Result<Resolver, String> {
    let (name, addr) = match spec.split_once('=') {
        Some((n, a)) => (Some(n.trim().to_string()), a.trim()),
        None => (None, spec.trim()),
    };
    let sock = if let Ok(ip) = addr.parse::<IpAddr>() {
        SocketAddr::new(ip, 53)
    } else {
        addr.parse::<SocketAddr>()
            .map_err(|_| format!("not an IP address or IP:PORT: {addr:?}"))?
    };
    Ok(Resolver { name: name.unwrap_or_else(|| sock.ip().to_string()), addr: sock, source: Source::User })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolv_conf_parsing() {
        let t = "# comment\nnameserver 192.168.1.1\nsearch lan\nnameserver fe80::1%eth0 ; x\n nameserver 192.168.1.1\nnameserver bogus\n";
        let v = parse_resolv_conf(t);
        assert_eq!(v, vec!["192.168.1.1".parse::<IpAddr>().unwrap(), "fe80::1".parse().unwrap()]);
    }

    #[test]
    fn spec_parsing() {
        let r = parse_spec("Office=10.0.0.2").unwrap();
        assert_eq!((r.name.as_str(), r.addr.port()), ("Office", 53));
        let r = parse_spec("127.0.0.1:5353").unwrap();
        assert_eq!(r.addr.port(), 5353);
        assert_eq!(parse_spec("[::1]:53").unwrap().addr.ip().to_string(), "::1");
        assert!(parse_spec("dns.google").is_err());
    }

    #[test]
    fn builtin_filters() {
        assert!(builtin(false, false).iter().all(|r| r.addr.is_ipv4()));
        assert!(builtin(true, true).len() == BUILTIN.len());
    }
}
