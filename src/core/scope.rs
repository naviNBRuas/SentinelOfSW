//! Engagement scope manifest (`--scope FILE`).
//!
//! When Sentinel runs for an authorized engagement (a bug-bounty program, an
//! internal assessment, a lab), the caller hands it a scope manifest. Sentinel
//! then refuses to touch any host the manifest does not authorize, and only
//! runs the modules the manifest allows. This is defense in depth: the caller
//! (for example tc-bounty's scope policy engine) still decides first, but a
//! Sentinel module can no longer wander off scope on its own (a zone-transfer
//! attempt against a third-party nameserver, a CIDR wider than the program, a
//! credential check the program never allowed).
//!
//! Matching is deliberately conservative and fails closed: anything that
//! cannot be parsed does not match, exclusions win over inclusions, and an
//! empty in-scope list authorizes nothing.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::OnceLock;

/// Modules that never send traffic to a target unless the manifest allows
/// credential testing.
pub const CREDENTIAL_MODULES: &[&str] = &["creds"];

/// The modules a scope manifest allows when it does not list any: passive or
/// low-impact enumeration only. No credential checks, no exploit research, no
/// privilege-escalation playbooks, no ICMP/traceroute.
pub const SAFE_DEFAULT_MODULES: &[&str] = &["recon", "port_scan", "web"];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RuleKind {
    /// Exact host name, e.g. `api.example.com`.
    Domain,
    /// `*.example.com`: any subdomain, not the apex.
    Wildcard,
    /// A single IP address.
    Ip,
    /// An IP range, e.g. `203.0.113.0/24`.
    Cidr,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScopeRule {
    pub kind: RuleKind,
    pub value: String,
}

/// The on-disk scope manifest. JSON, written by the engagement owner (or by
/// tc-bounty from an immutable scope snapshot).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScopeManifest {
    /// Program / engagement identifier, echoed into the JSON output.
    #[serde(default)]
    pub program_id: String,
    /// Scope snapshot identifier, echoed into the JSON output.
    #[serde(default)]
    pub snapshot_id: String,
    #[serde(default)]
    pub in_scope: Vec<ScopeRule>,
    #[serde(default)]
    pub out_of_scope: Vec<ScopeRule>,
    /// Modules allowed to run. Empty means [`SAFE_DEFAULT_MODULES`].
    #[serde(default)]
    pub modules: Vec<String>,
    /// Credential checks (default creds, hydra, credential reuse) are denied
    /// unless this is true, even if `modules` lists `creds`.
    #[serde(default)]
    pub credential_testing: bool,
    /// Minimum milliseconds between probes; the larger of this and
    /// `--rate-limit` wins.
    #[serde(default)]
    pub rate_limit_ms: Option<u64>,
    /// Maximum concurrent probes; the smaller of this and `--threads` wins.
    #[serde(default)]
    pub max_concurrency: Option<usize>,
    /// Allow nikto's denial-of-service (6), command-execution (8) and
    /// SQL-injection (9) tuning classes. Off unless the program says so.
    #[serde(default)]
    pub nikto_intrusive: bool,
}

static GLOBAL_SCOPE: OnceLock<Option<ScopeManifest>> = OnceLock::new();

/// Install the process-wide scope. Call once, before any scan starts.
pub fn set_global(m: Option<ScopeManifest>) {
    let _ = GLOBAL_SCOPE.set(m);
}

/// The process-wide scope, if a manifest was loaded.
pub fn global() -> Option<&'static ScopeManifest> {
    GLOBAL_SCOPE.get().and_then(|m| m.as_ref())
}

/// Whether `host` may be contacted. With no manifest loaded every host is
/// allowed (interactive / lab use, the operator is responsible).
pub fn host_allowed(host: &str) -> bool {
    match global() {
        Some(m) => m.permits_host(host).is_ok(),
        None => true,
    }
}

static MODULE_FILTER: OnceLock<Option<Vec<String>>> = OnceLock::new();

/// Install the `--modules` allowlist (None = no CLI restriction).
pub fn set_module_filter(f: Option<Vec<String>>) {
    let _ = MODULE_FILTER.set(f);
}

/// Whether `module` may run: it must pass the `--modules` allowlist (when
/// given) AND the loaded manifest (when given). With neither, all modules run.
pub fn module_allowed(module: &str) -> bool {
    if let Some(Some(f)) = MODULE_FILTER.get() {
        if !f.iter().any(|m| m == module) {
            return false;
        }
    }
    match global() {
        Some(m) => m.permits_module(module),
        None => true,
    }
}

/// Adaptive follow-ups (credential reuse, secret harvest) replay harvested
/// credentials against the target, so they only run when the `creds` module is
/// allowed.
pub fn adaptive_allowed() -> bool {
    module_allowed("creds")
}

impl ScopeManifest {
    pub fn load(path: &str) -> Result<Self> {
        let raw = std::fs::read_to_string(path).with_context(|| format!("reading scope manifest {}", path))?;
        let m: ScopeManifest = serde_json::from_str(&raw).with_context(|| format!("parsing scope manifest {}", path))?;
        m.validate()?;
        Ok(m)
    }

    /// Reject manifests that cannot be enforced: no in-scope rules, or a rule
    /// whose value does not parse for its kind.
    pub fn validate(&self) -> Result<()> {
        if self.in_scope.is_empty() {
            anyhow::bail!("scope manifest has no in_scope rules; refusing to run");
        }
        for r in self.in_scope.iter().chain(self.out_of_scope.iter()) {
            let ok = match r.kind {
                RuleKind::Domain => valid_hostname(&r.value),
                RuleKind::Wildcard => r.value.starts_with("*.") && valid_hostname(&r.value[2..]),
                RuleKind::Ip => r.value.parse::<IpAddr>().is_ok(),
                RuleKind::Cidr => parse_cidr(&r.value).is_some(),
            };
            if !ok {
                anyhow::bail!("scope rule {:?} {:?} is not valid", r.kind, r.value);
            }
        }
        Ok(())
    }

    /// Decide whether `host` (a host name or IP literal, no port) is in scope.
    pub fn permits_host(&self, host: &str) -> std::result::Result<(), String> {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return Err("empty target".into());
        }
        if let Some(r) = self.out_of_scope.iter().find(|r| rule_matches(r, &h)) {
            return Err(format!("{} matches out-of-scope rule {}", h, r.value));
        }
        if self.in_scope.iter().any(|r| rule_matches(r, &h)) {
            Ok(())
        } else {
            Err(format!("{} is not within any in-scope rule", h))
        }
    }

    /// True when an `ip` or `cidr` in-scope rule (not a domain or wildcard)
    /// covers `ip` and no out-of-scope rule excludes it. This is the only way a
    /// manifest authorizes an internal (loopback, private, tailnet) address.
    pub fn lists_ip_explicitly(&self, ip: IpAddr) -> bool {
        let host = ip.to_string();
        if self.out_of_scope.iter().any(|r| rule_matches(r, &host)) {
            return false;
        }
        self.in_scope.iter().any(|r| matches!(r.kind, RuleKind::Ip | RuleKind::Cidr) && rule_matches(r, &host))
    }

    pub fn permits_module(&self, module: &str) -> bool {
        if CREDENTIAL_MODULES.contains(&module) && !self.credential_testing {
            return false;
        }
        if self.modules.is_empty() {
            SAFE_DEFAULT_MODULES.contains(&module)
        } else {
            self.modules.iter().any(|m| m == module)
        }
    }
}

fn rule_matches(r: &ScopeRule, host: &str) -> bool {
    match r.kind {
        RuleKind::Domain => host == r.value.trim_end_matches('.').to_ascii_lowercase(),
        RuleKind::Wildcard => {
            let suffix = r.value.trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
            !suffix.is_empty() && host.ends_with(&format!(".{}", suffix))
        }
        RuleKind::Ip => match (host.parse::<IpAddr>(), r.value.parse::<IpAddr>()) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        },
        RuleKind::Cidr => match (host.parse::<IpAddr>(), parse_cidr(&r.value)) {
            (Ok(ip), Some((net, bits))) => cidr_contains(net, bits, ip),
            _ => false,
        },
    }
}

fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, bits) = s.split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let bits: u8 = bits.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if bits > max {
        return None;
    }
    Some((ip, bits))
}

fn cidr_contains(net: IpAddr, bits: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            (u32::from(n) & mask) == (u32::from(i) & mask)
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            (u128::from(n) & mask) == (u128::from(i) & mask)
        }
        _ => false,
    }
}

/// RFC 1123-ish host name check: labels of [a-z0-9-] (underscore tolerated
/// for service labels), no leading/trailing hyphen, total <= 253.
pub fn valid_hostname(s: &str) -> bool {
    let s = s.trim_end_matches('.');
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    // A final all-digit or 0x-hex label is how "127.1", "2130706433" and
    // "0x7f000001" spell an IPv4 address to libc. Real TLDs are never numeric.
    let last = s.rsplit('.').next().unwrap_or("");
    if last.chars().all(|c| c.is_ascii_digit()) || last.to_ascii_lowercase().starts_with("0x") {
        return false;
    }
    s.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> ScopeManifest {
        ScopeManifest {
            program_id: "p1".into(),
            snapshot_id: "s1".into(),
            in_scope: vec![
                ScopeRule { kind: RuleKind::Domain, value: "app.example.com".into() },
                ScopeRule { kind: RuleKind::Wildcard, value: "*.api.example.com".into() },
                ScopeRule { kind: RuleKind::Cidr, value: "203.0.113.0/24".into() },
                ScopeRule { kind: RuleKind::Ip, value: "198.51.100.7".into() },
            ],
            out_of_scope: vec![
                ScopeRule { kind: RuleKind::Domain, value: "admin.api.example.com".into() },
                ScopeRule { kind: RuleKind::Ip, value: "203.0.113.9".into() },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn exact_wildcard_ip_cidr() {
        let m = manifest();
        assert!(m.permits_host("app.example.com").is_ok());
        assert!(m.permits_host("APP.example.com.").is_ok());
        assert!(m.permits_host("v1.api.example.com").is_ok());
        assert!(m.permits_host("203.0.113.44").is_ok());
        assert!(m.permits_host("198.51.100.7").is_ok());
    }

    #[test]
    fn fails_closed() {
        let m = manifest();
        assert!(m.permits_host("example.com").is_err());
        assert!(m.permits_host("api.example.com").is_err(), "wildcard does not cover apex");
        assert!(m.permits_host("app.example.com.evil.net").is_err());
        assert!(m.permits_host("evilapi.example.com").is_err());
        assert!(m.permits_host("203.0.114.1").is_err());
        assert!(m.permits_host("").is_err());
        assert!(m.permits_host("203.0.113.0/16").is_err());
    }

    #[test]
    fn exclusions_win() {
        let m = manifest();
        assert!(m.permits_host("admin.api.example.com").is_err());
        assert!(m.permits_host("203.0.113.9").is_err());
    }

    #[test]
    fn modules_default_safe_and_creds_need_permission() {
        let mut m = manifest();
        assert!(m.permits_module("port_scan"));
        assert!(!m.permits_module("creds"));
        assert!(!m.permits_module("exploit"));
        m.modules = vec!["creds".into(), "smb".into()];
        assert!(!m.permits_module("creds"), "creds needs credential_testing");
        assert!(m.permits_module("smb"));
        m.credential_testing = true;
        assert!(m.permits_module("creds"));
    }

    #[test]
    fn validate_rejects_empty_and_bad_rules() {
        assert!(ScopeManifest::default().validate().is_err());
        let mut m = manifest();
        m.in_scope.push(ScopeRule { kind: RuleKind::Cidr, value: "10.0.0.0/99".into() });
        assert!(m.validate().is_err());
        let mut m = manifest();
        m.in_scope.push(ScopeRule { kind: RuleKind::Domain, value: "a.com;id".into() });
        assert!(m.validate().is_err());
        assert!(manifest().validate().is_ok());
    }

    #[test]
    fn ipv6_cidr() {
        let m = ScopeManifest {
            in_scope: vec![ScopeRule { kind: RuleKind::Cidr, value: "2001:db8::/32".into() }],
            ..Default::default()
        };
        assert!(m.permits_host("2001:db8::1").is_ok());
        assert!(m.permits_host("2001:db9::1").is_err());
    }
}
