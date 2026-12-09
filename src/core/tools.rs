#![allow(dead_code)]

use crate::core::docker::DockerManager;
use tokio::process::Command;

/// Represents an external security tool available for use
#[derive(Debug, Clone)]
pub struct SecurityTool {
    pub name: &'static str,
    pub binary: &'static str,
    pub install_hint: &'static str,
    pub available_via_docker: bool,
    pub available_via_system: bool,
}

impl SecurityTool {
    pub fn all() -> Vec<SecurityTool> {
        vec![
            SecurityTool { name: "Nmap", binary: "nmap", install_hint: "sudo apt install nmap", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "Ffuf", binary: "ffuf", install_hint: "sudo apt install ffuf", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "Gobuster", binary: "gobuster", install_hint: "sudo apt install gobuster", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "Nikto", binary: "nikto", install_hint: "sudo apt install nikto", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "Hydra", binary: "hydra", install_hint: "sudo apt install hydra", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "Enum4linux", binary: "enum4linux-ng", install_hint: "sudo apt install enum4linux-ng", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "Dnsrecon", binary: "dnsrecon", install_hint: "sudo apt install dnsrecon", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "theHarvester", binary: "theHarvester", install_hint: "sudo apt install theharvester", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "Searchsploit", binary: "searchsploit", install_hint: "sudo apt install exploitdb", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "Sslscan", binary: "sslscan", install_hint: "sudo apt install sslscan", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "Smbclient", binary: "smbclient", install_hint: "sudo apt install smbclient", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "Smbmap", binary: "smbmap", install_hint: "sudo apt install smbmap", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "Ldapsearch", binary: "ldapsearch", install_hint: "sudo apt install ldap-utils", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "Rpcclient", binary: "rpcclient", install_hint: "sudo apt install rpcclient", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "Whois", binary: "whois", install_hint: "sudo apt install whois", available_via_docker: true, available_via_system: false },
            SecurityTool { name: "Curl", binary: "curl", install_hint: "sudo apt install curl", available_via_docker: true, available_via_system: false },
        ]
    }

    pub fn find(name: &str) -> Option<SecurityTool> {
        Self::all().into_iter().find(|t| t.name.eq_ignore_ascii_case(name) || t.binary.eq_ignore_ascii_case(name))
    }
}

/// Results from running an external tool
#[derive(Debug, Clone)]
pub struct ToolResult {
    pub tool: String,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub timed_out: bool,
}

/// Execute a security tool, optionally via Docker
pub async fn run_tool(
    tool_name: &str,
    args: &[&str],
    docker: Option<&DockerManager>,
    timeout_secs: u64,
) -> ToolResult {
    if let Some(dm) = docker {
        let result = dm.exec_with_timeout(tool_name, args, timeout_secs).await;
        match result {
            Ok((stdout, stderr)) => ToolResult {
                tool: tool_name.to_string(),
                stdout,
                stderr,
                exit_code: 0,
                timed_out: false,
            },
            Err(e) => ToolResult {
                tool: tool_name.to_string(),
                stdout: String::new(),
                stderr: format!("{}", e),
                exit_code: -1,
                timed_out: e.to_string().contains("timeout"),
            },
        }
    } else {
        // Try system binary
        let binary = SecurityTool::find(tool_name)
            .map(|t| t.binary.to_string())
            .unwrap_or_else(|| tool_name.to_string());

        let output = Command::new(&binary)
            .args(args)
            .output()
            .await;

        match output {
            Ok(o) => {
                let stdout = String::from_utf8_lossy(&o.stdout).to_string();
                let stderr = String::from_utf8_lossy(&o.stderr).to_string();
                ToolResult {
                    tool: tool_name.to_string(),
                    stdout,
                    stderr,
                    exit_code: o.status.code().unwrap_or(-1),
                    timed_out: false,
                }
            }
            Err(e) => ToolResult {
                tool: tool_name.to_string(),
                stdout: String::new(),
                stderr: format!("Failed to execute {}: {}", binary, e),
                exit_code: -1,
                timed_out: false,
            },
        }
    }
}

use crate::core::throttle::Pacing;

/// nmap pacing: never faster than `-T3`, `--max-rate` / `--scan-delay` from
/// the effective rate limit, and a connect scan (`-sT`) so it needs neither
/// root nor NET_RAW inside the sandbox. `--unprivileged` is required: Kali's
/// nmap wrapper adds `--privileged`, which aborts without NET_RAW.
pub fn nmap_pacing_args(p: &Pacing) -> Vec<String> {
    let mut a: Vec<String> = vec!["--unprivileged".into(), "-sT".into(), "-T3".into()];
    if let Some(r) = p.rate_per_sec {
        a.push("--max-rate".into());
        a.push(r.to_string());
    }
    if let Some(d) = p.delay_ms {
        a.push("--scan-delay".into());
        a.push(format!("{}ms", d));
    }
    a
}

/// ffuf: `-t` threads and `-rate` (requests per second).
pub fn ffuf_pacing_args(p: &Pacing) -> Vec<String> {
    let mut a: Vec<String> = vec!["-t".into(), p.threads.to_string()];
    if let Some(r) = p.rate_per_sec {
        a.push("-rate".into());
        a.push(r.to_string());
    }
    a
}

/// gobuster: `-t` threads and `--delay` between requests per thread.
pub fn gobuster_pacing_args(p: &Pacing) -> Vec<String> {
    let mut a: Vec<String> = vec!["-t".into(), p.threads.to_string()];
    if let Some(d) = p.delay_ms {
        a.push("--delay".into());
        // `--delay` is per thread, so scale it to keep the global gap.
        a.push(format!("{}ms", d * p.threads as u64));
    }
    a
}

/// nikto: `-Pause` seconds between requests.
pub fn nikto_pacing_args(p: &Pacing) -> Vec<String> {
    match p.delay_ms {
        Some(d) => vec!["-Pause".into(), format!("{:.3}", d as f64 / 1000.0)],
        None => Vec::new(),
    }
}

/// hydra: `-t` tasks, and `-W` wait between a task's attempts when limited.
pub fn hydra_pacing_args(p: &Pacing) -> Vec<String> {
    let mut a: Vec<String> = vec!["-t".into(), p.threads.to_string()];
    if let Some(d) = p.delay_ms {
        let secs = (d * p.threads as u64).div_ceil(1000);
        if secs > 0 {
            a.push("-W".into());
            a.push(secs.to_string());
        }
    }
    a
}

/// nikto tuning classes. 6 (denial of service), 8 (command execution) and 9
/// (SQL injection) are only added when the scope manifest explicitly allows
/// intrusive nikto checks.
pub fn nikto_tuning(intrusive_allowed: bool) -> &'static str {
    if intrusive_allowed { "123456789" } else { "12345" }
}

/// Convenient wrapper: run Nmap scan
pub async fn run_nmap(target: &str, ports: &[u16], args: &[&str], docker: Option<&DockerManager>, timeout: u64) -> ToolResult {
    let mut all_args: Vec<String> = Vec::new();
    all_args.push("-oG".into());
    all_args.push("-".into()); // Grepable output to stdout
    // Caller-supplied timing templates would override the pacing below.
    all_args.extend(args.iter().filter(|a| !a.starts_with("-T")).map(|a| a.to_string()));
    all_args.extend(nmap_pacing_args(&Pacing::current(1)));

    if !ports.is_empty() {
        let port_str = ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
        all_args.push("-p".into());
        all_args.push(port_str);
    }

    all_args.push(target.to_string());

    let str_args: Vec<&str> = all_args.iter().map(|s| s.as_str()).collect();
    run_tool("nmap", &str_args, docker, timeout).await
}

fn with_extra<'a>(base: Vec<&'a str>, extra: &'a [String]) -> Vec<&'a str> {
    let mut v = base;
    v.extend(extra.iter().map(|s| s.as_str()));
    v
}

/// Wrapper: run Nikto web scan
pub async fn run_nikto(target: &str, port: u16, docker: Option<&DockerManager>, timeout: u64) -> ToolResult {
    let url = format!("http://{}:{}", target, port);
    let pace = nikto_pacing_args(&Pacing::current(1));
    let tuning = nikto_tuning(crate::core::scope::global().map(|m| m.nikto_intrusive).unwrap_or(false));
    let args = with_extra(vec!["-h", &url, "-nointeractive", "-Tuning", tuning], &pace);
    run_tool("nikto", &args, docker, timeout).await
}

/// Wrapper: run Ffuf directory scan
pub async fn run_ffuf(target: &str, port: u16, wordlist: &str, docker: Option<&DockerManager>, timeout: u64) -> ToolResult {
    let url = format!("http://{}:{}/FUZZ", target, port);
    let pace = ffuf_pacing_args(&Pacing::current(50));
    let args = with_extra(vec!["-u", &url, "-w", wordlist, "-fc", "404", "-timeout", "3"], &pace);
    run_tool("ffuf", &args, docker, timeout).await
}

/// Wrapper: run Gobuster directory scan
pub async fn run_gobuster(target: &str, port: u16, wordlist: &str, docker: Option<&DockerManager>, timeout: u64) -> ToolResult {
    let url = format!("http://{}:{}", target, port);
    let pace = gobuster_pacing_args(&Pacing::current(30));
    let args = with_extra(vec!["dir", "-u", &url, "-w", wordlist, "-x", "php,txt,html,asp,aspx,jsp,do,js", "-s", "200,204,301,302,307,401,403"], &pace);
    run_tool("gobuster", &args, docker, timeout).await
}

/// Wrapper: run Hydra for credential brute-forcing
pub async fn run_hydra(target: &str, service: &str, port: u16, user: &str, passlist: &str, docker: Option<&DockerManager>, timeout: u64) -> ToolResult {
    let port_str = port.to_string();
    let url = format!("{}://{}", service, target);
    let pace = hydra_pacing_args(&Pacing::current(4));
    // -I: do not read or write a restore file (the container root is read-only).
    let args = with_extra(vec!["-l", user, "-P", passlist, "-s", &port_str, "-I", "-o", "/dev/stdout"], &pace)
        .into_iter().chain(std::iter::once(url.as_str())).collect::<Vec<_>>();
    run_tool("hydra", &args, docker, timeout).await
}

/// Wrapper: run Searchsploit
pub async fn run_searchsploit(query: &str, docker: Option<&DockerManager>, timeout: u64) -> ToolResult {
    // One argv element per search term (the old shell form split on spaces).
    let args: Vec<&str> = query.split_whitespace().collect();
    run_tool("searchsploit", &args, docker, timeout).await
}

/// Wrapper: run Enum4linux
pub async fn run_enum4linux(target: &str, docker: Option<&DockerManager>, timeout: u64) -> ToolResult {
    let args = vec!["-a", target];
    run_tool("enum4linux-ng", &args, docker, timeout).await
}

/// Wrapper: run Smbmap
pub async fn run_smbmap(target: &str, docker: Option<&DockerManager>, timeout: u64) -> ToolResult {
    let args = vec!["-H", target];
    run_tool("smbmap", &args, docker, timeout).await
}

/// Wrapper: run Sslscan for TLS certificate analysis
pub async fn run_sslscan(target: &str, port: u16, docker: Option<&DockerManager>, timeout: u64) -> ToolResult {
    let hostport = format!("{}:{}", target, port);
    let args = vec!["--no-colour", hostport.as_str()];
    run_tool("sslscan", &args, docker, timeout).await
}

/// Wrapper: run Ldapsearch
pub async fn run_ldapsearch(target: &str, base_dn: &str, docker: Option<&DockerManager>, timeout: u64) -> ToolResult {
    let ldap_url = format!("ldap://{}", target);
    let args = vec!["-x", "-H", ldap_url.as_str(), "-b", base_dn];
    run_tool("ldapsearch", &args, docker, timeout).await
}

/// Check if a system binary is available
pub fn is_tool_available(binary: &str) -> bool {
    which::which(binary).is_ok()
}

#[cfg(test)]
mod pacing_arg_tests {
    use super::*;
    use std::time::Duration;

    fn limited() -> Pacing { Pacing::from_parts(Some(Duration::from_millis(500)), 50) }

    #[test]
    fn nmap_gets_rate_delay_and_t3() {
        let a = nmap_pacing_args(&limited());
        assert!(a.contains(&"-T3".to_string()) && a.contains(&"-sT".to_string()));
        assert!(a.contains(&"--unprivileged".to_string()));
        assert!(a.windows(2).any(|w| w == ["--max-rate", "2"]));
        assert!(a.windows(2).any(|w| w == ["--scan-delay", "500ms"]));
        assert!(!a.iter().any(|x| x == "-T4" || x == "-T5"));
    }

    #[test]
    fn ffuf_gobuster_nikto_hydra_get_their_limits() {
        let p = limited();
        assert_eq!(ffuf_pacing_args(&p), ["-t", "2", "-rate", "2"]);
        assert_eq!(gobuster_pacing_args(&p), ["-t", "2", "--delay", "1000ms"]);
        assert_eq!(nikto_pacing_args(&p), ["-Pause", "0.500"]);
        assert_eq!(hydra_pacing_args(&p), ["-t", "2", "-W", "1"]);
    }

    #[test]
    fn unlimited_keeps_defaults_without_rate_flags() {
        let p = Pacing::from_parts(None, 30);
        assert_eq!(ffuf_pacing_args(&p), ["-t", "30"]);
        assert!(nikto_pacing_args(&p).is_empty());
        assert_eq!(gobuster_pacing_args(&p), ["-t", "30"]);
    }

    #[test]
    fn nikto_never_runs_dos_exec_sqli_unless_the_manifest_allows() {
        let t = nikto_tuning(false);
        for bad in ['6', '8', '9'] {
            assert!(!t.contains(bad), "tuning {} present in {}", bad, t);
        }
        assert!(nikto_tuning(true).contains('6'));
    }
}
