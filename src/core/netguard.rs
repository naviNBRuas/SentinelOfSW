//! Internal-address guard. A host name in scope says nothing about where it
//! resolves: a dangling wildcard record, or a DNS-rebinding answer, can point
//! at loopback, the LAN, the tailnet (100.64/10) or a cloud metadata service
//! (169.254.169.254). Targets that resolve to such addresses are refused
//! unless the scope manifest lists the address with an `ip` or `cidr` rule.
//! Resolution goes through the system resolver, so numeric-ish names that libc
//! turns into addresses ("127.1", "2130706433", "0x7f000001") are caught too.

use crate::core::scope::{self, ScopeManifest};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};

static ALLOW_INTERNAL: AtomicBool = AtomicBool::new(false);

/// Lab switch (`--allow-internal-targets`): with no scope manifest, let host
/// names resolve to internal addresses. Ignored when a manifest is loaded: the
/// manifest then has to list the addresses.
pub fn set_allow_internal(v: bool) {
    ALLOW_INTERNAL.store(v, Ordering::Relaxed);
}

fn v4_internal(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_broadcast()
        || a.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT + tailnet
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15
        || o[0] >= 240
}

fn v6_internal(a: Ipv6Addr) -> bool {
    if let Some(v4) = a.to_ipv4_mapped() {
        return v4_internal(v4);
    }
    let s = a.segments();
    a.is_loopback()
        || a.is_unspecified()
        || a.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA (fd00:ec2::254 metadata)
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0]) // NAT64 64:ff9b::/96
}

/// True for loopback, private, link-local, CGNAT/tailnet, metadata, multicast,
/// unspecified and other non-global addresses.
pub fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => v4_internal(a),
        IpAddr::V6(a) => v6_internal(a),
    }
}

/// Decide whether `host` (name or IP literal) resolving to `addrs` may be
/// contacted. Pure, for tests.
pub fn check_addrs(host: &str, addrs: &[IpAddr], manifest: Option<&ScopeManifest>, allow_internal: bool) -> Result<(), String> {
    if addrs.is_empty() {
        return Err(format!("{} did not resolve to any address", host));
    }
    let literal = host.parse::<IpAddr>().is_ok();
    for &ip in addrs {
        if !is_internal(ip) {
            continue;
        }
        match manifest {
            Some(m) => {
                if !m.lists_ip_explicitly(ip) {
                    return Err(format!("{} resolves to internal address {} which the scope manifest does not list as an ip/cidr rule", host, ip));
                }
            }
            // No manifest: an address the operator typed is theirs to scan
            // (CTF and lab ranges are private); a *name* resolving there is the
            // rebinding / dangling-record case and needs the explicit switch.
            None => {
                if !literal && !allow_internal {
                    return Err(format!("{} resolves to internal address {} (use --allow-internal-targets for a lab)", host, ip));
                }
            }
        }
    }
    Ok(())
}

/// Resolve `host` now and check every address. Call it on every resolution
/// that precedes traffic (seed target and again before each module), so a name
/// that was public a moment ago cannot be rebound to an internal address.
pub async fn resolve_and_check(host: &str) -> Result<(), String> {
    let host = host.trim().trim_matches(|c| c == '[' || c == ']').trim_end_matches('.');
    let addrs: Vec<IpAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => match tokio::net::lookup_host((host, 0)).await {
            Ok(it) => it.map(|s| s.ip()).collect(),
            Err(e) => return Err(format!("cannot resolve {}: {}", host, e)),
        },
    };
    check_addrs(host, &addrs, scope::global(), ALLOW_INTERNAL.load(Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::scope::{RuleKind, ScopeRule};

    fn ip(s: &str) -> IpAddr { s.parse().unwrap() }

    fn manifest(rules: &[(RuleKind, &str)]) -> ScopeManifest {
        ScopeManifest {
            in_scope: rules.iter().map(|(k, v)| ScopeRule { kind: *k, value: v.to_string() }).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn internal_ranges() {
        for s in ["127.0.0.1", "127.1.2.3", "10.0.0.1", "172.31.255.255", "192.168.0.1", "169.254.169.254", "100.64.0.1", "100.100.100.100",
                  "0.0.0.0", "0.1.2.3", "192.0.0.8", "198.19.0.1", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fd00:ec2::254", "::ffff:10.0.0.1", "64:ff9b::7f00:1"] {
            assert!(is_internal(ip(s)), "{} should be internal", s);
        }
        for s in ["8.8.8.8", "203.0.113.5", "100.63.255.255", "100.128.0.1", "198.20.0.1", "2606:4700::1111", "::ffff:8.8.8.8"] {
            assert!(!is_internal(ip(s)), "{} should be public", s);
        }
    }

    #[test]
    fn manifest_requires_explicit_listing() {
        let m = manifest(&[(RuleKind::Wildcard, "*.example.com")]);
        let a = [ip("127.0.0.1")];
        assert!(check_addrs("a.example.com", &a, Some(&m), false).is_err());
        assert!(check_addrs("a.example.com", &a, Some(&m), true).is_err(), "the lab switch does not override a manifest");
        let listed = manifest(&[(RuleKind::Wildcard, "*.example.com"), (RuleKind::Cidr, "127.0.0.0/8")]);
        assert!(check_addrs("a.example.com", &a, Some(&listed), false).is_ok());
        let listed_ip = manifest(&[(RuleKind::Ip, "100.101.102.103")]);
        assert!(check_addrs("100.101.102.103", &[ip("100.101.102.103")], Some(&listed_ip), false).is_ok());
        assert!(check_addrs("100.101.102.104", &[ip("100.101.102.104")], Some(&listed_ip), false).is_err());
        assert!(check_addrs("a.example.com", &[ip("203.0.113.1"), ip("192.168.1.1")], Some(&m), false).is_err(), "any internal answer refuses");
    }

    #[test]
    fn explicit_listing_loses_to_exclusion() {
        let mut m = manifest(&[(RuleKind::Cidr, "10.0.0.0/8")]);
        m.out_of_scope = vec![ScopeRule { kind: RuleKind::Ip, value: "10.0.0.5".into() }];
        assert!(check_addrs("10.0.0.5", &[ip("10.0.0.5")], Some(&m), false).is_err());
        assert!(check_addrs("10.0.0.6", &[ip("10.0.0.6")], Some(&m), false).is_ok());
    }

    #[test]
    fn without_a_manifest_names_need_the_lab_switch_but_literals_do_not() {
        assert!(check_addrs("10.10.10.10", &[ip("10.10.10.10")], None, false).is_ok());
        assert!(check_addrs("box.htb", &[ip("10.10.10.10")], None, false).is_err());
        assert!(check_addrs("box.htb", &[ip("10.10.10.10")], None, true).is_ok());
        assert!(check_addrs("a.example.com", &[ip("203.0.113.1")], None, false).is_ok());
        assert!(check_addrs("gone.example.com", &[], None, false).is_err());
    }

    #[tokio::test]
    async fn numeric_ish_hosts_are_resolved_by_libc_and_refused() {
        for h in ["127.1", "2130706433", "0x7f000001", "localhost"] {
            // libc may or may not accept every spelling; when it does, the
            // answer is loopback and must be refused (a name, no manifest).
            if let Err(e) = resolve_and_check(h).await {
                assert!(!e.is_empty());
            } else {
                panic!("{} must not pass the guard", h);
            }
        }
    }
}
