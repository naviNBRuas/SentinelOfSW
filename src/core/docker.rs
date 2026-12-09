#![allow(dead_code)]

use anyhow::{Context, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::process::Command;
use tokio::sync::Mutex;


/// Base image, pinned by digest (the multi-arch index of kalilinux/kali-rolling
/// as of 2026-12-09). A moving tag would change what runs against a program
/// between two scans; bump the digest deliberately.
pub const DEFAULT_IMAGE: &str =
    "kalilinux/kali-rolling@sha256:007d88a0c53beea522372fcb259cf07e2134e1fbeb10ac5dcfdaf2b56a3ee8cd";

/// Require an image reference pinned by sha256 digest.
/// Upper bound in seconds for one `apt-get install` group in the setup container.
const INSTALL_GROUP_TIMEOUT_SECS: u64 = 1200;

pub fn validate_image(image: &str) -> Result<()> {
    let ok_chars = !image.is_empty()
        && !image.starts_with('-')
        && image.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '@'));
    let pinned = image.split_once("@sha256:")
        .map(|(_, d)| d.len() == 64 && d.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or(false);
    if !ok_chars || !pinned {
        anyhow::bail!("Docker image {:?} must be pinned by digest (repo@sha256:<64 hex>)", image);
    }
    Ok(())
}

pub static DOCKER_MANAGER: OnceLock<Option<Arc<DockerManager>>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq)]
pub enum DockerStatus {
    Unavailable,
    Pulling,
    Ready { container_id: String, image: String },
    Failed { error: String },
}

pub struct DockerManager {
    pub status: Arc<Mutex<DockerStatus>>,
    pub image: String,
    container_name: String,
    network: String,
    should_stop: Arc<AtomicBool>,
}

impl DockerManager {
    pub fn new(image: Option<&str>) -> Self {
        let image = image.unwrap_or(DEFAULT_IMAGE).to_string();
        let container_name = format!("sentinel-env-{}", std::process::id());
        Self {
            status: Arc::new(Mutex::new(DockerStatus::Unavailable)),
            image,
            container_name,
            network: "bridge".to_string(),
            should_stop: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Use `network` for the tool container (`bridge`, `host`, or a named
    /// Docker network). Only names of [A-Za-z0-9_.-] are accepted.
    pub fn with_network(mut self, network: &str) -> Result<Self> {
        if network.is_empty() || network.starts_with('-')
            || !network.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-') {
            anyhow::bail!("invalid Docker network name {:?}", network);
        }
        // The host network would give the tool container the host's loopback,
        // LAN and tailnet; it is never allowed.
        if network.eq_ignore_ascii_case("host") {
            anyhow::bail!("--docker-network host is not allowed: it exposes the host's loopback, LAN and tailnet to the tool container");
        }
        self.network = network.to_string();
        Ok(self)
    }

    /// Image with the tools baked in (built once from the pinned base).
    pub fn tools_image(&self) -> String {
        let digest = self.image.split_once("@sha256:").map(|(_, d)| d).unwrap_or("custom");
        format!("sentinel-tools:{}", &digest[..digest.len().min(12)])
    }

    /// `docker run` arguments for the tool container that talks to targets:
    /// unprivileged user, no capabilities (nmap runs as a connect scan, so it
    /// needs no NET_RAW), read-only root filesystem with a small tmpfs, no new
    /// privileges, pid and memory limits.
    pub fn run_args(&self) -> Vec<String> {
        vec![
            "run".into(), "-d".into(),
            "--name".into(), self.container_name.clone(),
            "--network".into(), self.network.clone(),
            "--user".into(), "65534:65534".into(),
            "--cap-drop".into(), "ALL".into(),
            "--read-only".into(),
            "--tmpfs".into(), "/tmp:rw,noexec,nosuid,nodev,size=256m".into(),
            "--workdir".into(), "/tmp".into(),
            "--env".into(), "HOME=/tmp".into(),
            "--security-opt".into(), "no-new-privileges".into(),
            "--pids-limit".into(), "512".into(),
            "--memory".into(), "2g".into(),
            "--label".into(), "org.sentinel.role=tool-sandbox".into(),
            self.tools_image(),
            "sleep".into(), "infinity".into(),
        ]
    }

    /// `docker run` arguments for the one-off setup container that installs
    /// the tools into the image. It runs the pinned base as root with only the
    /// capabilities apt needs, and never touches a target.
    pub fn setup_run_args(&self) -> Vec<String> {
        vec![
            "run".into(), "-d".into(),
            "--name".into(), self.setup_name(),
            "--network".into(), "bridge".into(),
            "--cap-drop".into(), "ALL".into(),
            "--cap-add".into(), "CHOWN".into(), "--cap-add".into(), "DAC_OVERRIDE".into(),
            "--cap-add".into(), "FOWNER".into(), "--cap-add".into(), "SETUID".into(),
            "--cap-add".into(), "SETGID".into(), "--cap-add".into(), "KILL".into(),
            "--security-opt".into(), "no-new-privileges".into(),
            "--pids-limit".into(), "512".into(),
            "--memory".into(), "2g".into(),
            "--label".into(), "org.sentinel.role=tool-setup".into(),
            self.image.clone(),
            "sleep".into(), "infinity".into(),
        ]
    }

    fn setup_name(&self) -> String { format!("{}-setup", self.container_name) }

    pub async fn is_available() -> bool {
        if let Ok(output) = Command::new("docker").arg("info").output().await {
            return output.status.success();
        }
        false
    }

    pub async fn initialize(&self, send: impl Fn(&str)) -> Result<()> {
        if !Self::is_available().await {
            let mut status = self.status.lock().await;
            *status = DockerStatus::Failed {
                error: "Docker is not available or not running".into(),
            };
            return Err(anyhow::anyhow!("Docker is not available"));
        }

        send("[Docker] Docker is available. Preparing container...");

        // Tools are installed once into a derived image from the pinned base
        // (a root, writable setup container that never touches a target), so
        // the container that does talk to targets can be unprivileged and
        // read-only.
        let mut run_image = self.tools_image();
        if !Self::image_present(&run_image).await {
            if !Self::image_present(&self.image).await {
                let mut status = self.status.lock().await;
                *status = DockerStatus::Pulling;
                drop(status);

                send(&format!("[Docker] Pulling image: {} (this may take a while)...", self.image));

                let pull_status = Command::new("docker")
                    .args(["pull", &self.image])
                    .status()
                    .await
                    .context("Failed to pull Docker image")?;

                if !pull_status.success() {
                    let mut status = self.status.lock().await;
                    *status = DockerStatus::Failed {
                        error: format!("Failed to pull image: {}", self.image),
                    };
                    return Err(anyhow::anyhow!("Failed to pull Docker image"));
                }

                send("[Docker] Image pulled successfully.");
            }

            let setup = self.setup_name();
            let _ = Command::new("docker").args(["rm", "-f", &setup]).output().await;
            let out = Command::new("docker").args(self.setup_run_args()).output().await
                .context("Failed to start the Docker setup container")?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).to_string();
                let mut status = self.status.lock().await;
                *status = DockerStatus::Failed { error: format!("Failed to start setup container: {}", stderr) };
                return Err(anyhow::anyhow!("Failed to start setup container: {}", stderr));
            }
            send("[Docker] Installing pentesting tools into a local image (one time)...");
            let installed = self.install_tools(&setup, &send).await;
            let committed = installed
                && Command::new("docker").args(["commit", &setup, &run_image]).output().await
                    .map(|o| o.status.success()).unwrap_or(false);
            let _ = Command::new("docker").args(["rm", "-f", &setup]).output().await;
            if !committed {
                send("[Docker] Tools could not be baked into an image; running the bare pinned image (built-in scanners will be used).");
                run_image = self.image.clone();
            }
        }

        // Remove any stale container with same name
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container_name])
            .output().await;

        // Start the tool container. It is a sandbox for tools that parse
        // target-controlled data, so it gets no host access: not privileged,
        // no capabilities, non-root, read-only root, no host PID namespace, no
        // host filesystem, no Docker socket (any of those would turn a tool
        // exploit into more than the container). Network is the default bridge
        // unless the operator picks a named one (`--docker-network`); the host
        // network is refused.
        send(&format!("[Docker] Starting container (network: {})...", self.network));

        let mut run_args = self.run_args();
        let n = run_args.len();
        run_args[n - 3] = run_image;
        let output = Command::new("docker")
            .args(&run_args)
            .output()
            .await
            .context("Failed to start Docker container")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let mut status = self.status.lock().await;
            *status = DockerStatus::Failed {
                error: format!("Failed to start container: {}", stderr),
            };
            return Err(anyhow::anyhow!("Failed to start container: {}", stderr));
        }

        let container_id = String::from_utf8_lossy(&output.stdout).trim().to_string();
        send(&format!("[Docker] Container started: {}", &container_id[..12.min(container_id.len())]));

        let mut status = self.status.lock().await;
        *status = DockerStatus::Ready {
            container_id: container_id.clone(),
            image: self.image.clone(),
        };
        drop(status);

        send("[Docker] Environment ready.");
        Ok(())
    }

    async fn image_present(image: &str) -> bool {
        let output = Command::new("docker")
            .args(["images", "-q", image])
            .output().await;
        match output {
            Ok(o) => !String::from_utf8_lossy(&o.stdout).trim().is_empty(),
            Err(_) => false,
        }
    }

    /// Install the tool set into container `name`; true if at least one core tool is present.
    async fn install_tools(&self, name: &str, send: &impl Fn(&str)) -> bool {
        // Fix apt sources to use archive.kali.org which is more reliable
        let setup = r#"
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/kali.sources 2>/dev/null
mkdir -p /etc/apt
cat > /etc/apt/sources.list << 'EOF'
deb http://http.kali.org/kali kali-rolling main non-free contrib
deb-src http://http.kali.org/kali kali-rolling main non-free contrib
EOF
timeout 300 apt-get update -qq 2>&1 | tail -3
exit ${PIPESTATUS[0]}
"#;

        send("[Docker] Configuring Kali repositories...");
        let update_out = Command::new("docker")
            .args(["exec", name, "bash", "-c", setup])
            .output().await;
        let update_ok = update_out.as_ref().map(|o| o.status.success()).unwrap_or(false);

        if !update_ok {
            if update_out.as_ref().map(|o| o.status.code() == Some(124)).unwrap_or(false) {
                send("[Docker] apt-get update timed out after 300 s.");
            }
            send("[Docker] Kali repos unreachable — tools cannot be installed.");
            send("[Docker] Continuing with built-in scanners as fallback.");
            send("[Docker] Full tool support requires internet/VPN access.");
            return false;
        }

        send("[Docker] Installing pentesting tools (this may take 2-3 minutes)...");

        // Groups of packages — each group tries to install, failing gracefully
        let tool_groups = vec![
            "nmap ffuf gobuster nikto hydra exploitdb dirbuster sshpass",
            "enum4linux-ng smbclient smbmap ldap-utils dnsutils wordlists dirb",
            "dnsrecon theharvester curl wget sslscan whois netcat-openbsd",
        ];
        for group in &tool_groups {
            let cmd = format!(
                "DEBIAN_FRONTEND=noninteractive timeout {} apt-get install -y --no-install-recommends {} 2>&1 | tail -3; exit ${{PIPESTATUS[0]}}",
                INSTALL_GROUP_TIMEOUT_SECS, group
            );
            let result = Command::new("docker")
                .args(["exec", name, "bash", "-c", &cmd])
                .output().await;
            if let Ok(output) = result {
                if output.status.code() == Some(124) {
                    send(&format!("[Docker] apt-get install timed out after {} s for: {}", INSTALL_GROUP_TIMEOUT_SECS, group));
                } else if !output.status.success() {
                    send(&format!("[Docker] apt-get install failed for: {}", group));
                }
                let out = String::from_utf8_lossy(&output.stdout);
                let tail: Vec<&str> = out.lines().rev().take(2).collect::<Vec<_>>().into_iter().rev().collect();
                for line in tail {
                    let t = line.trim();
                    if !t.is_empty() {
                        send(t);
                    }
                }
            }
        }

        let mut installed_ok = false;
        // Verify key tools
        let verify = Command::new("docker")
            .args(["exec", name, "bash", "-c",
                "for t in nmap ffuf gobuster nikto hydra enum4linux-ng dnsrecon searchsploit smbclient smbmap sslscan whois; do command -v \"$t\" >/dev/null 2>&1 && echo \"$t: ok\" || echo \"$t: MISSING\"; done"])
            .output().await;
        if let Ok(vout) = verify {
            let installed = String::from_utf8_lossy(&vout.stdout);
            let ok_count = installed.lines().filter(|l| l.ends_with(": ok")).count();
            installed_ok = ok_count > 0;
            let missing: Vec<&str> = installed.lines().filter(|l| l.ends_with(": MISSING")).collect();
            if ok_count > 0 {
                send(&format!("[Docker] {}/11 core tools installed.", ok_count));
            }
            if !missing.is_empty() {
                let names: Vec<&str> = missing.iter().map(|l| l.split(':').next().unwrap_or("?")).collect();
                if ok_count == 0 {
                    send("[Docker] Kali repos unreachable — tools not installed.");
                    send("[Docker] Sentinel will use built-in scanners as fallback.");
                    send("[Docker] For full Docker support, ensure internet/VPN access.");
                } else {
                    send(&format!("[Docker] Partial install. Missing: {}", names.join(", ")));
                }
            }
        }
        installed_ok
    }

    pub async fn exec(&self, tool: &str, args: &[&str]) -> Result<(String, String)> {
        let container = {
            let status = self.status.lock().await;
            match &*status {
                DockerStatus::Ready { container_id, .. } => container_id.clone(),
                _ => return Err(anyhow::anyhow!("Docker container not ready")),
            }
        };

        let argv = exec_argv(&container, None, tool, args);
        let output = Command::new("docker")
            .args(&argv)
            .output()
            .await
            .context(format!("Failed to execute {} in Docker container", tool))?;

        // Callers parse stdout; the old shell form merged stderr into it.
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        let mut stdout = String::from_utf8_lossy(&output.stdout).to_string();
        stdout.push_str(&stderr);

        Ok((stdout, stderr))
    }

    pub async fn exec_with_timeout(&self, tool: &str, args: &[&str], timeout_secs: u64) -> Result<(String, String)> {
        let container = {
            let status = self.status.lock().await;
            match &*status {
                DockerStatus::Ready { container_id, .. } => container_id.clone(),
                _ => return Err(anyhow::anyhow!("Docker container not ready")),
            }
        };

        let argv = exec_argv(&container, Some(timeout_secs), tool, args);
        let output = Command::new("docker")
            .args(&argv)
            .output()
            .await
            .context(format!("Failed to execute {} in Docker container", tool))?;

        // Callers parse stdout; the old shell form merged stderr into it.
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        let mut stdout = String::from_utf8_lossy(&output.stdout).to_string();
        stdout.push_str(&stderr);

        Ok((stdout, stderr))
    }

    pub async fn cleanup(&self) -> Result<()> {
        self.should_stop.store(true, Ordering::Relaxed);
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container_name])
            .output().await;
        let mut status = self.status.lock().await;
        *status = DockerStatus::Unavailable;
        Ok(())
    }

    pub fn builder() -> DockerBuilder {
        DockerBuilder::new()
    }
}

impl Drop for DockerManager {
    fn drop(&mut self) {
        if !self.should_stop.load(Ordering::Relaxed) {
            self.should_stop.store(true, Ordering::Relaxed);
            let name = self.container_name.clone();
            // Only a manager that started a container has anything to remove;
            // outside a Tokio runtime fall back to a blocking call instead of
            // panicking in tokio::spawn.
            match tokio::runtime::Handle::try_current() {
                Ok(h) => {
                    h.spawn(async move {
                        let _ = Command::new("docker").args(["rm", "-f", &name]).output().await;
                    });
                }
                Err(_) => {
                    let _ = std::process::Command::new("docker").args(["rm", "-f", &name])
                        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
                }
            }
        }
    }
}

pub struct DockerBuilder {
    image: Option<String>,
}

pub fn set_docker_global(mgr: Option<Arc<DockerManager>>) {
    let _ = DOCKER_MANAGER.set(mgr);
}

pub fn global_docker() -> Option<&'static Arc<DockerManager>> {
    DOCKER_MANAGER.get().and_then(|o| o.as_ref())
}

impl DockerBuilder {
    pub fn new() -> Self {
        Self { image: None }
    }

    pub fn image(mut self, image: &str) -> Self {
        self.image = Some(image.to_string());
        self
    }

    pub async fn build(self) -> Result<DockerManager> {
        if let Some(i) = self.image.as_deref() {
            validate_image(i)?;
        }
        let mgr = DockerManager::new(self.image.as_deref());
        // Just validate docker exists
        if !DockerManager::is_available().await {
            return Err(anyhow::anyhow!("Docker is not available"));
        }
        Ok(mgr)
    }
}

/// `docker exec` argv for one tool run. Arguments are passed as separate argv
/// elements, never through a shell, so a target or a value parsed from target
/// output cannot inject commands into the container.
pub fn exec_argv(container: &str, timeout_secs: Option<u64>, tool: &str, args: &[&str]) -> Vec<String> {
    let mut argv: Vec<String> = vec!["exec".into(), container.to_string()];
    if let Some(t) = timeout_secs {
        argv.push("timeout".into());
        argv.push(t.to_string());
    }
    argv.push(tool.to_string());
    argv.extend(args.iter().map(|a| a.to_string()));
    argv
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quiet(m: DockerManager) -> DockerManager {
        m.should_stop.store(true, Ordering::Relaxed);
        m
    }

    #[test]
    fn container_has_no_host_access() {
        let m = quiet(DockerManager::new(None));
        let args = m.run_args();
        let joined = args.join(" ");
        for banned in ["--privileged", "--pid=host", "docker.sock", "/:/mnt/host", "--network host", "--cap-add"] {
            assert!(!joined.contains(banned), "run args contain {}: {}", banned, joined);
        }
        assert!(joined.contains("no-new-privileges"));
        assert!(joined.contains("--network bridge"));
    }

    #[test]
    fn tool_container_is_unprivileged_read_only_and_capless() {
        let m = quiet(DockerManager::new(None));
        let a = m.run_args();
        let pair = |k: &str, v: &str| a.windows(2).any(|w| w[0] == k && w[1] == v);
        assert!(pair("--user", "65534:65534"));
        assert!(pair("--cap-drop", "ALL"));
        assert!(a.iter().any(|x| x == "--read-only"));
        assert!(a.iter().any(|x| x.starts_with("/tmp:rw,noexec")));
        // The image that runs against targets is the tools image, not a moving tag.
        assert!(m.tools_image().starts_with("sentinel-tools:"));
        assert!(a.contains(&m.tools_image()));
    }

    #[test]
    fn setup_container_is_the_only_one_with_caps_and_it_is_pinned() {
        let m = quiet(DockerManager::new(None));
        let a = m.setup_run_args();
        assert!(a.contains(&DEFAULT_IMAGE.to_string()));
        assert!(!a.join(" ").contains("--privileged"));
        assert!(a.windows(2).any(|w| w[0] == "--cap-drop" && w[1] == "ALL"));
    }

    #[test]
    fn default_image_is_pinned_and_unpinned_images_are_refused() {
        assert!(validate_image(DEFAULT_IMAGE).is_ok());
        assert!(validate_image("kalilinux/kali-rolling").is_err());
        assert!(validate_image("kalilinux/kali-rolling:latest").is_err());
        assert!(validate_image("x@sha256:abc").is_err());
        assert!(validate_image("--privileged@sha256:0000000000000000000000000000000000000000000000000000000000000000").is_err());
        assert!(validate_image("a b@sha256:0000000000000000000000000000000000000000000000000000000000000000").is_err());
    }

    #[test]
    fn network_names_are_validated() {
        let mk = || quiet(DockerManager::new(None));
        assert!(mk().with_network("sentinel-lab").is_ok());
        assert!(mk().with_network("bridge").is_ok());
        assert!(mk().with_network("host").is_err());
        assert!(mk().with_network("HOST").is_err());
        assert!(mk().with_network("--privileged").is_err());
        assert!(mk().with_network("a b").is_err());
    }

    #[test]
    fn exec_argv_never_uses_a_shell() {
        let argv = exec_argv("c1", Some(30), "nmap", &["-p", "80", "a.com;id"]);
        assert_eq!(argv, vec!["exec", "c1", "timeout", "30", "nmap", "-p", "80", "a.com;id"]);
        assert!(!argv.iter().any(|a| a == "bash" || a == "sh" || a == "-c"));
    }
}
