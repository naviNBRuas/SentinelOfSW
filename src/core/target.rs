use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum TargetType {
    Ip(IpAddr),
    Domain(String),
    Url(String),
    Cidr(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    pub raw: String,
    pub target_type: TargetType,
    pub display: String,
    pub normalized: String,
    /// URL targets only: the scheme, explicit port and path the operator gave.
    /// `normalized` is the bare host (modules take a host), so these keep what
    /// would otherwise be lost: the service to test and the path it is under.
    #[serde(default)]
    pub scheme: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub path: String,
}

/// The service a URL target names, for modules that probe web services.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlHint {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
}

static URL_HINT: std::sync::OnceLock<Option<UrlHint>> = std::sync::OnceLock::new();

/// Record the URL target (if any) for [`url_hint`]. Call once at start-up.
pub fn set_url_hint(t: &Target) {
    let hint = match (&t.target_type, &t.scheme) {
        (TargetType::Url(_), Some(scheme)) => Some(UrlHint {
            scheme: scheme.clone(),
            host: host_of(&t.display),
            port: t.port,
            path: t.path.clone(),
        }),
        _ => None,
    };
    let _ = URL_HINT.set(hint);
}

pub fn url_hint() -> Option<&'static UrlHint> {
    URL_HINT.get().and_then(|h| h.as_ref())
}

/// Split `scheme://authority/path` into its parts. `original` keeps the
/// operator's casing for the path; scheme and host are lower-cased.
fn split_url(original: &str) -> Option<(String, String, Option<u16>, String)> {
    let (scheme, rest) = original.split_once("://")?;
    let end = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let authority = authority.to_lowercase();
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (h, after) = r.split_once(']')?;
        (format!("[{}]", h), after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()))
    } else if authority.parse::<IpAddr>().is_ok() {
        (authority.clone(), None)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (h.to_string(), p.parse::<u16>().ok()),
            _ => (authority.clone(), None),
        }
    };
    Some((scheme.to_lowercase(), host, port, path.to_string()))
}

impl Target {
    pub fn detect(raw: &str) -> Self {
        let input = raw.trim().to_lowercase();

        if input.contains("://") {
            let host = input
                .split("://")
                .nth(1)
                .and_then(|s| s.split('/').next())
                .unwrap_or(&input);
            let display = host.to_string();
            let normalized = strip_common_ports(host);
            let (scheme, port, path) = match split_url(raw.trim()) {
                Some((sc, _h, p, path)) => (Some(sc), p, path),
                None => (None, None, String::new()),
            };
            return Self {
                raw: input.clone(),
                target_type: TargetType::Url(input),
                display,
                normalized,
                scheme,
                port,
                path,
            };
        }

        if input.contains('/') {
            return Self {
                raw: input.clone(),
                target_type: TargetType::Cidr(input.clone()),
                display: input.clone(),
                normalized: input,
                scheme: None,
                port: None,
                path: String::new(),
            };
        }

        if let Ok(ip) = IpAddr::from_str(&input) {
            return Self {
                raw: input.clone(),
                target_type: TargetType::Ip(ip),
                display: input.clone(),
                normalized: input,
                scheme: None,
                port: None,
                path: String::new(),
            };
        }

        Self {
            raw: input.clone(),
            target_type: TargetType::Domain(input.clone()),
            display: input.clone(),
            normalized: input,
            scheme: None,
            port: None,
            path: String::new(),
        }
    }

    /// Expand a CIDR notation into a list of individual IPs.
    /// Returns `None` if the target is not a CIDR or parsing fails.
    pub fn expand_cidr(&self) -> Option<Vec<String>> {
        match &self.target_type {
            TargetType::Cidr(cidr) => expand_cidr_str(cidr),
            _ => None,
        }
    }

    /// Reject input that is not a plain IP, host name, http(s) URL or IPv4
    /// CIDR (at most /16). Targets end up as arguments to external tools, so
    /// anything else (option-looking strings, shell metacharacters, spaces) is
    /// refused before a scan starts.
    pub fn validate(&self) -> Result<(), String> {
        if self.raw.starts_with('-') {
            return Err(format!("target {:?} looks like an option", self.raw));
        }
        match &self.target_type {
            TargetType::Ip(_) => Ok(()),
            TargetType::Cidr(c) => {
                if expand_cidr_str(c).is_some() {
                    Ok(())
                } else {
                    Err(format!("CIDR {:?} is invalid, not IPv4, or wider than /16", c))
                }
            }
            TargetType::Domain(d) => {
                if crate::core::scope::valid_hostname(d) {
                    Ok(())
                } else {
                    Err(format!("target {:?} is not a valid host name", d))
                }
            }
            TargetType::Url(u) => {
                if !(u.starts_with("http://") || u.starts_with("https://")) {
                    return Err(format!("URL {:?} must use http or https", u));
                }
                if !self.path.chars().all(|c| c.is_ascii_alphanumeric() || "/-._~%".contains(c)) || self.path.split('/').any(|s| s == "..") {
                    return Err(format!("URL path {:?} contains characters that are not allowed", self.path));
                }
                let host = host_of(&self.normalized);
                if host.parse::<IpAddr>().is_ok() || crate::core::scope::valid_hostname(&host) {
                    Ok(())
                } else {
                    Err(format!("URL host {:?} is not a valid host name", host))
                }
            }
        }
    }

    /// Return a list of target strings to scan.
    /// For CIDR, this expands to all hosts in the range.
    /// For single IP/domain, returns just `[normalized]`.
    pub fn hosts(&self) -> Vec<String> {
        if let Some(hosts) = self.expand_cidr() {
            hosts
        } else {
            vec![self.normalized.clone()]
        }
    }
}

/// Expand "10.10.10.0/24" into all 256 addresses, etc.
pub fn expand_cidr_str(cidr: &str) -> Option<Vec<String>> {
    let (ip_str, bits_str) = cidr.split_once('/')?;
    let prefix: u8 = bits_str.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let raw = u32::from(ip);
    let shift = 32 - prefix;
    let mask = if shift == 32 { 0 } else { !0u32 << shift };
    let base = raw & mask;

    let count = 1u32 << shift;
    // Cap at /16 (65536 hosts) — above that, warn and return None
    if count > 65536 {
        return None;
    }

    Some(
        (0..count)
            .map(|i| Ipv4Addr::from(base | i).to_string())
            .collect(),
    )
}

/// The bare host of a `host`, `host:port` or `[v6]:port` string.
pub fn host_of(hostport: &str) -> String {
    let h = hostport.trim();
    if let Some(rest) = h.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("").to_string();
    }
    if h.parse::<IpAddr>().is_ok() {
        return h.to_string();
    }
    match h.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host.to_string(),
        _ => h.to_string(),
    }
}

fn strip_common_ports(host: &str) -> String {
    let parts: Vec<&str> = host.split(':').collect();
    if parts.len() == 2 {
        match parts[1] {
            "80" | "443" | "8080" | "8443" => parts[0].to_string(),
            _ => host.to_string(),
        }
    } else {
        host.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_rejects_injection_and_options() {
        assert!(Target::detect("10.10.10.10").validate().is_ok());
        assert!(Target::detect("scanme.nmap.org").validate().is_ok());
        assert!(Target::detect("http://localhost:3000/").validate().is_ok());
        assert!(Target::detect("10.0.0.0/24").validate().is_ok());
        assert!(Target::detect("--docker").validate().is_err());
        assert!(Target::detect("a.com;id").validate().is_err());
        assert!(Target::detect("a.com $(id)").validate().is_err());
        assert!(Target::detect("ftp://a.com").validate().is_err());
        assert!(Target::detect("10.0.0.0/8").validate().is_err());
        assert!(Target::detect("http://a.com`id`/").validate().is_err());
    }

    #[test]
    fn url_target_keeps_port_and_path() {
        let t = Target::detect("https://Example.com:8443/Admin/Panel");
        assert_eq!(t.scheme.as_deref(), Some("https"));
        assert_eq!(t.port, Some(8443));
        assert_eq!(t.path, "/Admin/Panel");
        assert_eq!(t.normalized, "example.com");
        assert!(t.validate().is_ok());
        let t = Target::detect("http://example.com:8080/");
        assert_eq!((t.port, t.path.as_str()), (Some(8080), "/"));
        let t = Target::detect("http://[::1]:8080/x");
        assert_eq!(t.port, Some(8080));
        assert_eq!(t.path, "/x");
        assert!(Target::detect("http://a.com/a b").validate().is_err());
        assert!(Target::detect("http://a.com/../etc").validate().is_err());
        assert!(Target::detect("http://a.com/x?y=1").validate().is_err());
    }

    #[test]
    fn numeric_ish_hosts_are_rejected() {
        for bad in ["127.1", "2130706433", "0x7f000001", "10.1", "http://127.1/", "http://2130706433:8080/", "a.0x10"] {
            assert!(Target::detect(bad).validate().is_err(), "{} must be rejected", bad);
        }
        assert!(Target::detect("127.0.0.1").validate().is_ok());
        assert!(Target::detect("host1.example.com").validate().is_ok());
    }

    #[test]
    fn test_host_of() {
        assert_eq!(host_of("a.com:3000"), "a.com");
        assert_eq!(host_of("a.com"), "a.com");
        assert_eq!(host_of("[::1]:80"), "::1");
        assert_eq!(host_of("::1"), "::1");
    }
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_detect_ip() {
        let t = Target::detect("10.10.10.10");
        assert!(matches!(t.target_type, TargetType::Ip(_)));
        assert_eq!(t.normalized, "10.10.10.10");
    }

    #[test]
    fn test_detect_ipv6() {
        let t = Target::detect("::1");
        assert!(matches!(t.target_type, TargetType::Ip(_)));
    }

    #[test]
    fn test_detect_domain() {
        let t = Target::detect("google.com");
        assert!(matches!(t.target_type, TargetType::Domain(_)));
        assert_eq!(t.normalized, "google.com");
    }

    #[test]
    fn test_detect_url() {
        let t = Target::detect("https://example.com/admin");
        assert!(matches!(t.target_type, TargetType::Url(_)));
        assert_eq!(t.normalized, "example.com");
    }

    #[test]
    fn test_detect_cidr() {
        let t = Target::detect("10.10.10.0/24");
        assert!(matches!(t.target_type, TargetType::Cidr(_)));
        assert_eq!(t.normalized, "10.10.10.0/24");
    }

    #[test]
    fn test_strip_common_ports_http() {
        let t = Target::detect("http://google.com:80");
        assert_eq!(t.normalized, "google.com");
    }

    #[test]
    fn test_strip_common_ports_https() {
        let t = Target::detect("https://example.com:443");
        assert_eq!(t.normalized, "example.com");
    }

    #[test]
    fn test_keep_uncommon_port() {
        let t = Target::detect("http://example.com:8080");
        assert_eq!(t.normalized, "example.com");
    }

    #[test]
    fn test_keep_unusual_port() {
        let t = Target::detect("https://example.com:9999");
        assert_eq!(t.normalized, "example.com:9999");
    }

    #[test]
    fn test_url_with_path_and_query() {
        let t = Target::detect("https://example.com/path?q=1");
        assert!(matches!(t.target_type, TargetType::Url(_)));
        assert_eq!(t.normalized, "example.com");
    }

    #[test]
    fn test_ip_type_value() {
        let t = Target::detect("192.168.1.1");
        if let TargetType::Ip(ip) = t.target_type {
            assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        } else {
            panic!("Expected Ip");
        }
    }

    #[test]
    fn test_domain_display_matches_raw() {
        let t = Target::detect("sub.example.com");
        assert_eq!(t.display, "sub.example.com");
        assert_eq!(t.raw, "sub.example.com");
    }

    #[test]
    fn test_trim_whitespace() {
        let t = Target::detect("  10.10.10.10  ");
        assert!(matches!(t.target_type, TargetType::Ip(_)));
    }

    #[test]
    fn test_target_partial_eq() {
        let t1 = Target::detect("10.10.10.10");
        let t2 = Target::detect("10.10.10.10");
        assert_eq!(t1.target_type, t2.target_type);
        assert_eq!(t1.normalized, t2.normalized);
    }

    #[test]
    fn test_cidr_expand_24() {
        let hosts = expand_cidr_str("10.10.10.0/24").unwrap();
        assert_eq!(hosts.len(), 256);
        assert_eq!(hosts[0], "10.10.10.0");
        assert_eq!(hosts[1], "10.10.10.1");
        assert_eq!(hosts[255], "10.10.10.255");
    }

    #[test]
    fn test_cidr_expand_28() {
        let hosts = expand_cidr_str("192.168.1.0/28").unwrap();
        assert_eq!(hosts.len(), 16);
        assert_eq!(hosts[0], "192.168.1.0");
        assert_eq!(hosts[15], "192.168.1.15");
    }

    #[test]
    fn test_cidr_expand_32() {
        let hosts = expand_cidr_str("10.0.0.1/32").unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0], "10.0.0.1");
    }

    #[test]
    fn test_cidr_expand_16() {
        let hosts = expand_cidr_str("10.0.0.0/16").unwrap();
        assert_eq!(hosts.len(), 65536);
        assert_eq!(hosts[0], "10.0.0.0");
        assert_eq!(hosts[65535], "10.0.255.255");
    }

    #[test]
    fn test_cidr_too_large() {
        let hosts = expand_cidr_str("10.0.0.0/8");
        assert!(hosts.is_none());
    }

    #[test]
    fn test_cidr_invalid_ip() {
        let hosts = expand_cidr_str("not-an-ip/24");
        assert!(hosts.is_none());
    }

    #[test]
    fn test_cidr_invalid_prefix() {
        let hosts = expand_cidr_str("10.0.0.0/33");
        assert!(hosts.is_none());
    }

    #[test]
    fn test_cidr_no_slash() {
        let hosts = expand_cidr_str("10.0.0.0");
        assert!(hosts.is_none());
    }

    #[test]
    fn test_hosts_returns_single_for_ip() {
        let t = Target::detect("10.10.10.10");
        let hosts = t.hosts();
        assert_eq!(hosts, vec!["10.10.10.10"]);
    }

    #[test]
    fn test_hosts_expands_cidr() {
        let t = Target::detect("10.10.10.0/30");
        let hosts = t.hosts();
        assert_eq!(hosts.len(), 4);
        assert_eq!(hosts[0], "10.10.10.0");
        assert_eq!(hosts[3], "10.10.10.3");
    }
}
