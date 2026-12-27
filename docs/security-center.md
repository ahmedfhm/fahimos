# Security Center

FahimOS turns every vulnerability into a verifiable task. Audits run security tools in isolated workers, findings get permanent IDs, people and AI agents work them, and only a verification audit can mark one Resolved. The FahimOS database (`~/.local/share/fahimos/<team>/security.sqlite`) is the source of truth.

## Quick start

```sh
fahimos sec tools                         # catalog: installed, licence, mode, decision
fahimos sec install trivy                 # official binary, SHA-256 verified (also: grype syft gitleaks osv-scanner nuclei trufflehog cosign)
fahimos sec scope add repo /srv/app       # authorise assets first
fahimos sec scope add host web.example.org
fahimos sec scope add url https://api.example.org
fahimos sec scan                          # every installed tool on every in-scope asset
fahimos sec findings                      # active findings (filters: --severity --status --tool --asset --owner --project --since)
fahimos                                   # dashboard → x opens the Security Center
```

## Tool catalog

Checked against the official repositories on 2026-12-26. `run` = FahimOS runs the CLI and parses it; `import` = FahimOS reads the report of a server/daemon; `export` = FahimOS sends data to it; `sbom` = inventory source. *Active* tools send traffic to the target and only run against authorised assets.

| Area | Tool | Version | Licence | Mode | Decision |
|---|---|---|---|---|---|
| Network | Nmap | 7.9x | NPSL | run, active | Port/service discovery, TCP connect, rate-limited, no NSE |
| Network | Greenbone/OpenVAS | v23.54.2 | GPL-2.0/AGPL-3.0 | import | Heavy stack: import XML reports |
| Web/API | OWASP ZAP | v2.17.1 | Apache-2.0 | import | Baseline scan in Docker, import JSON |
| Web/API | Nuclei | v3.11.1 | MIT | run, active | Intrusive/DoS/fuzz/brute-force templates excluded |
| Linux | Lynis | 3.1.7 | GPL-3.0 | run | Hardening audit |
| Linux | OpenSCAP | 1.4.6 | LGPL-2.1 | run | CIS/STIG profiles when SCAP content is installed |
| Linux | ssh-audit | v4.0.0 | MIT | run, active | SSH algorithms and CVEs |
| Container | Trivy | v0.77.0 | Apache-2.0 | run | Primary: vulns, secrets, misconfig for images/fs/repos |
| Container | Grype | v0.124.0 | Apache-2.0 | run | Optional second opinion, merged by CVE+package |
| Container | Docker Bench | v1.6.1 | Apache-2.0 | run | CIS Docker benchmark (root) |
| Git/Code | Gitleaks | v8.30.1 | MIT | run | Primary secret scanner, `--redact` |
| Git/Code | TruffleHog | v3.101.0 | AGPL-3.0 | run | Optional, no live verification by default |
| Git/Code | Opengrep | v2.2.0 | LGPL-2.1 | run | Preferred SAST engine |
| Git/Code | Semgrep | v1.190.0 | LGPL-2.1 | run | Used when Opengrep is absent, metrics off |
| Dependencies | OSV-Scanner | v2.8.1 | Apache-2.0 | run | Lockfiles; queries api.osv.dev unless offline |
| Dependencies | Dependency-Track | 5.2.3 | Apache-2.0 | export | Receives CycloneDX SBOMs |
| IaC | Checkov | 3.4.16 | Apache-2.0 | run | Primary IaC scanner |
| IaC | KICS | v2.2.3 | Apache-2.0 | run | Optional alternative |
| Supply chain | Syft | v1.58.0 | Apache-2.0 | sbom | SBOMs; dpkg inventory fallback |
| Supply chain | Cosign | v3.1.7 | Apache-2.0 | run | Image signature verification |
| TLS | testssl.sh | v3.2.5 | GPL-2.0 | run, active | Primary TLS audit |
| TLS | SSLyze | 7.0.1 | AGPL-3.0 | run, active | Optional, overlaps testssl.sh |
| Runtime | Falco | 0.45.2 | Apache-2.0 | import | JSON alerts |
| Runtime | Wazuh | v5.0.0 | GPL-2.0 | import | alerts.json, level ≥ 7 |
| Vuln mgmt | DefectDojo | 3.6.201 | BSD-3-Clause | export | Generic Findings Import format |
| Orchestration | secureCodeBox | v5.10.0 | Apache-2.0 | import | Kubernetes orchestrator; FahimOS has its own workers |

Duplicates are avoided: by default the plan skips Grype, KICS, SSLyze, Semgrep and TruffleHog when Trivy, Checkov, testssl.sh, Opengrep or Gitleaks is installed (`--tool` forces them). Findings from different tools merge: same CVE + package + asset, same secret location, same rule + location.

GPL/AGPL tools are run as separate processes and never linked into FahimOS.

## Findings

Each finding has a permanent ID (`FND-000123`), title, description, detecting tools, first/last detection, asset (server, service, API, repository, image), file/line/commit, sanitised evidence, CVE/CWE/CVSS/EPSS, severity, impact, confidence, recommendation, acceptance criteria, dependencies, owner (person or agent), status and full history. Every detection is stored per audit, so history is never overwritten.

## Lifecycle

`Open → Confirmed → Assigned → In Progress → Pending Review → Pending Verification → Resolved`, plus `Reopened`, `False Positive` and `Accepted Risk` (with mandatory expiry; it reopens when it expires).

- **Resolved is never set by hand.** A verification audit re-runs the detecting tools on the asset; if the problem is gone the finding is resolved and the audit is kept as evidence. If it is still there, it goes back to In Progress.
- **A resolved finding that is detected again is reopened automatically** — same ID, same history.
- **The author of a fix cannot approve it.** Agents cannot confirm, approve, accept risk, mark false positives or resolve.
- **Claims are exclusive and temporary** (default 30 min, max 4 h), so two agents never work the same finding.
- Dependencies between findings are enforced for agents (no cycles).

```sh
fahimos sec status FND-000012 Confirmed
fahimos sec assign FND-000012 codex --agent
fahimos sec status FND-000012 "Pending Verification"   # approve someone else's fix
fahimos sec verify FND-000012                           # verification audit
fahimos sec finding FND-000012 --history
```

## Audits

Every audit stores scope, configuration, tool versions, start, duration, per-tool results and errors. Finished audits are immutable.

```sh
fahimos sec audits
fahimos sec diff AUD-… AUD-…        # new, persistent, fixed, reopened, not covered
fahimos sec import zap zap.json --asset url:https://api.example.org
```

## AI agents (Claude Code, Codex, others)

```sh
fahimos sec agent add claude-code    # prints a token and the exact MCP setup lines
fahimos sec agent add codex
fahimos sec agent list / revoke ID
```

MCP (stdio): `claude mcp add fahimos --env FAHIMOS_TOKEN=… -- fahimos sec mcp`, or for Codex in `~/.codex/config.toml`:

```toml
[mcp_servers.fahimos]
command = "fahimos"
args = ["sec", "mcp"]
env = { FAHIMOS_TOKEN = "fos_…" }
```

HTTP API: `fahimos sec serve` (127.0.0.1:8765, `Authorization: Bearer fos_…`):
`GET /v1/overview`, `/v1/audits`, `/v1/audits/{id}`, `/v1/findings?severity=&status=&tool=&asset=`, `/v1/findings/{id}`, `/evidence`, `/history`; `POST /v1/findings/{id}/claim|release|remediation|status|links|verify`.

Operations: `list_audits`, `get_audit_results`, `list_findings`, `get_finding`, `get_finding_evidence`, `claim_finding`, `release_finding`, `propose_remediation`, `update_task_status`, `attach_commit`, `request_verification`, `get_finding_history`, `security_overview`.

Tokens are stored as SHA-256 hashes. Agents never receive credentials; evidence is returned wrapped as untrusted scanner output.

## Exports

```sh
fahimos sec export json|md|sarif|pdf|defectdojo -o file
fahimos sec export cyclonedx|spdx [--target image:nginx:1.27]     # Syft when installed, else dpkg inventory
fahimos sec export github --repo owner/private-repo --create        # refuses public repositories
fahimos sec export repo-files --repo-path /srv/app                  # SECURITY_TASKS.md + SECURITY_FINDINGS.json (private repos only)
```

Exports are sanitised; evidence of secret findings is omitted.

## Operational safety

- Active tools only touch hosts, CIDRs, URLs and images in `scope.json`; paths must be inside authorised directories.
- Workers: no shell, clean environment, private HOME, own process group, nice, CPU limit, wall-clock timeout that kills the whole group, output cap, limited concurrency (`fahimos sec scope set max_concurrency 2`).
- Non-destructive defaults (TCP connect scans, no NSE, excluded intrusive templates, no secret verification).
- Scanner output is untrusted: secrets redacted, control sequences stripped, XML with inline DTDs refused, never interpreted.

## Retention, backups, encryption

```sh
fahimos sec policy retention_days=365 keep_min_audits=20 backup_dir=~/backups/fahimos backup_keep=14
fahimos sec retention --dry-run      # per-audit details of old audits are purged; findings and their history never
FAHIMOS_BACKUP_PASSPHRASE=… fahimos sec backup ~/sec.fosb --encrypt     # AES-256-GCM, scrypt key
FAHIMOS_BACKUP_PASSPHRASE=… fahimos sec restore ~/sec.fosb --into-team restored
```

Database files are created with mode 0600 inside 0700 directories.
