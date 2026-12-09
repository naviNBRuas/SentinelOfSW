# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/) —
pre-1.0, so the minor version (`0.x.0`) carries new functionality and the
patch version (`0.0.x`) carries fixes, per [CONTRIBUTING.md](CONTRIBUTING.md).

## [Unreleased]

### Added
- `--scope FILE` engagement scope manifest: out-of-scope targets are refused before any probe (exit 3), modules default to a safe set, and credential checks need `credential_testing: true` (docs/WORKSPACE.md).
- `--workspace DIR` / `--run-id`: each run is written to `<DIR>/runs/<run-id>/` (report.json, scope.json, reports/).
- `--modules LIST` and `--docker-network NAME`.
- JSON output carries `sentinel_version`, `program_id`, `scope_snapshot_id`, `run_dir`.

### Fixed
- `--rate-limit` and `--threads` were parsed but never applied; they now pace and cap every module that opens connections.
- Finding ids collided when one module produced two findings in the same second.
- Hydra brute force ran in the default (Beginner) mode; it now runs only in `--ctf` / `--full`.
- Dropping the Docker manager outside a Tokio runtime panicked.
- Web enumeration reported every wordlist path on catch-all / SPA servers (176 findings on OWASP Juice Shop, 11 after); a soft-404 baseline now filters look-alike responses.
- The HTTP default-credential check counted any non-401 answer as a login (admin:admin "Critical" on DVWA's form login); it now needs a Basic challenge first.
- Port-only CVE guesses (Apache 2.4.49 traversal on Apache 2.4.25, an IIS CVE on Apache) are reported as Info "Unverified CVE lead" and no longer build a CVE attack path.
- Magento detection matched "image/x-icon".

### Security
- The Docker tool container no longer runs `--privileged`, with `--pid=host`, the host filesystem or the Docker socket mounted; it uses the bridge network by default.
- Tools in the container run through `docker exec` argv, not `bash -c` with joined arguments (command injection).
- Targets are validated (host name, IP, http(s) URL or IPv4 CIDR up to /16); option-looking or shell-metacharacter targets are refused.
- DNS zone-transfer attempts only go to nameservers that are in scope when a manifest is loaded.

## [0.1.0] — 2026

Initial public release.

### Added

- Nine scanner modules: port scanner (async TCP, banner grabbing, OS
  detection), DNS recon (subdomains, SRV/CAA/DNSSEC), web enumeration
  (directory brute-force, tech detection, security headers, WebSocket,
  TLS), SMB enumeration (null session, share TreeConnect, signing checks),
  credential checker (default creds, SMTP/POP3/IMAP auth, Hydra), exploit
  hunter (per-port CVE matching), privilege escalation strategy, OSINT
  recon (crt.sh, DNS records, WHOIS), and network discovery (ping,
  traceroute).
- Seven workflow modes: Beginner, Professional, CTF, Quick, Stealth,
  ReconOnly, and Full.
- Adaptive orchestration engine — a deterministic, fully-auditable trigger
  system that reacts to in-scan discoveries (credential reuse validation,
  secret-harvest → credential-pool chaining) and schedules bounded
  follow-up work.
- Cross-module attack-path correlation engine with confidence-weighted
  scoring.
- Educational layer: every finding carries "What", "Why", "How",
  "Mitigation", and "References".
- Report generation in Markdown, HTML, JSON, YAML, and plain-text summary.
- Interactive Ratatui TUI and a headless CLI mode for automation/CI.
- Optional Docker-backed tool execution against a Kali Linux container
  (12+ industry-standard tools), with graceful fallback to built-in
  scanners when unreachable.
- OpenVPN/WireGuard session management via `--vpn`.
- SQLite-backed session history (`--history`, `--history-id`).
- `settings.toml` configuration for ports, timeouts, concurrency,
  wordlists, and proxy settings.

[Unreleased]: https://github.com/naviNBRuas/SentinelOfSW/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/naviNBRuas/SentinelOfSW/releases/tag/v0.1.0
