# Engagement workspace and scope manifest

Sentinel can run as the engine of an authorized engagement: a bug-bounty
program, an internal assessment, a lab. The engagement owner (a person, or a
tool such as The Company's `tc-bounty`) gives Sentinel two things:

- a **scope manifest** (`--scope FILE`) that says which hosts may be touched and
  which modules may run, and
- a **workspace** (`--workspace DIR`) where each run's results are written.

Sentinel enforces the manifest itself. The engagement owner should still check
scope before it starts Sentinel. The manifest is defense in depth, not a
replacement for that check.

## Scope manifest

```json
{
  "program_id": "hackerone:example",
  "snapshot_id": "sha256:3f1c...",
  "in_scope": [
    {"kind": "domain",   "value": "app.example.com"},
    {"kind": "wildcard", "value": "*.api.example.com"},
    {"kind": "cidr",     "value": "203.0.113.0/24"},
    {"kind": "ip",       "value": "198.51.100.7"}
  ],
  "out_of_scope": [
    {"kind": "domain", "value": "admin.api.example.com"}
  ],
  "modules": ["recon", "port_scan", "web"],
  "credential_testing": false,
  "rate_limit_ms": 200,
  "max_concurrency": 10
}
```

Rules:

- Every target host has to match an `in_scope` rule and must not match an
  `out_of_scope` rule. Exclusions always win. A wildcard covers subdomains but
  not the apex. A CIDR target is expanded, and every address is checked. A URL
  target keeps its port and path: only that service is tested, under that path.
- Out of scope means the run is refused before any packet is sent (exit code
  3). If the manifest is invalid or has no `in_scope` rules, the run is refused
  too (exit code 2).
- If `modules` is empty, Sentinel runs only the safe default: `recon`,
  `port_scan` and `web`. Credential checks (`creds`), plus the adaptive
  credential-reuse and secret-harvest chains, run only when `modules` lists
  `creds` **and** `credential_testing` is `true`.
- A DNS zone-transfer attempt (`recon`) goes only to nameservers that are
  themselves in scope.
- `rate_limit_ms` and `--rate-limit` set the minimum gap between probes, and the
  larger value wins. `max_concurrency` and `--threads` cap concurrency, and the
  smaller value wins.
- The limits also reach the external tools in `--docker` mode: nmap gets
  `-T3 --max-rate --scan-delay`, ffuf `-t -rate`, gobuster `-t --delay`, nikto
  `-Pause`, hydra `-t -W`. `--threads` can only lower a module's default.
- nikto runs tuning classes 1-5 and 7 only. Set `"nikto_intrusive": true` in the
  manifest to add 6 (denial of service), 8 (command execution) and 9 (SQL
  injection).
- A host that resolves to a loopback, private, link-local, CGNAT/tailnet
  (100.64/10) or metadata (169.254.169.254) address is refused (exit code 3)
  unless an `ip` or `cidr` in-scope rule lists that address. The check runs on
  the seed target and again before every module, so a DNS answer that changes
  later is caught. Names such as `127.1` or `2130706433` are rejected. Without
  a manifest, `--allow-internal-targets` allows names that resolve internally
  (lab use); IP literals typed on the command line are always allowed.
- Run output is owner-only (directories 0700, files 0600) and an existing run
  id is never overwritten.
- `--modules a,b` narrows the module set further. It can never widen what the
  manifest allows.

Without `--scope`, Sentinel behaves as before (interactive and lab use). The
operator is then responsible for being authorized to test the target.

## Workspace layout

```
<workspace>/
  runs/<run-id>/            written by Sentinel (one directory per run)
    report.json             the --json document (also printed to stdout)
    scope.json              the manifest the run enforced
    reports/                Markdown / HTML / YAML / text reports
  programs/<provider>/<program>/          written by the engagement owner
    program.json            program metadata
    scope/<snapshot-id>.json              immutable scope snapshots (manifest format)
  findings/<finding-id>.json              normalized findings (engagement owner)
  evidence/<sha256>                       content-addressed evidence (engagement owner)
  feedback/<run-id>.json                  per-module outcome stats, input for Sentinel improvements
```

Sentinel only ever writes under `runs/`. The other directories are a shared
contract: `tc-bounty` keeps its programs, scope snapshots, findings, evidence
and improvement feedback there, so a run can be audited end to end from one
directory tree.

`--run-id` defaults to a UTC timestamp. It may contain only `[A-Za-z0-9_.-]`
and must not start with a dot.

## JSON additions

Along with the existing fields, the `--json` document now carries
`sentinel_version`, `program_id`, `scope_snapshot_id` and `run_dir`. These
fields are additive, so existing consumers keep working. Finding ids are unique
within a process, because two findings from one module in the same second used
to collide.

## Example

```bash
sentinel --headless --json --quick \
  --scope ws/programs/lab/juice/scope/s1.json \
  --workspace ws --run-id 20261208-juice-1 \
  --rate-limit 50 127.0.0.1
```
