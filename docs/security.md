# Security model

## What FAHIMOS OS reads

- Files: `/etc/os-release`, `/etc/passwd`, `/etc/group`, `/etc/shadow` (only as root), `/etc/ssh/sshd_config` and its includes, `/etc/pam.d/sshd`, `/etc/ufw/ufw.conf`, apt/update-notifier status, `/etc/letsencrypt/live/*/cert.pem`, cron and systemd unit names containing "backup", users' `~/.ssh/authorized_keys` (counted and typed, never copied).
- Kernel state: `/proc` (CPU, memory, load, network, disks, listening sockets, sysctls) and `/sys` (AppArmor, block devices).
- Docker: `GET /version`, `/containers/json`, `/containers/<id>/json` on the local socket.

The built-in checks read local state and store results locally. The separate Security Center can run the tools selected for an authorised scope.

## What it stores

Results, evidence summaries and checklist ticks in SQLite under `~/.local/share/fahimos` (mode 0700), and reports in `~/fahimos-reports`. Reports can contain hostnames, container names and open ports: treat them as internal documents.

## Web panel

`fahimos web` listens on 127.0.0.1 only. The pairing code is single-use and expires after two minutes. Browser writes require the right Host and Origin, an HttpOnly cookie, a CSRF token and the expected record version. Do not expose it as a public service; use an SSH tunnel.

## Limits

Checks observe configuration; they do not prove that a system is secure or compliant. Unreadable evidence is reported separately. An operator can verify privileged checks independently.

## Reading audit results

The TCP check reports socket bindings visible in the current network namespace. A port can appear in more than one group. WireGuard addresses are matched to kernel WireGuard devices. Other private addresses, including unrecognised tunnels, are labelled private. Firewall rules, NAT, other namespaces and provider ingress policy determine actual reachability.

SSH findings describe the global configuration. Match blocks, the PAM stack and per-key user verification require operator review. The dashboard does not infer a person's MFA status. The package check dates the cached update-notifier result, separates security updates from optional ESM advertisements and reports a missing security breakdown explicitly.

A stopped container with a nonzero exit code remains a failure, even with no restart policy. Inspect its finish time, Docker's OOM flag and its application logs. A clean stop without an always-restart policy is left for review. A backup tool or unit on disk is evidence of configuration only.

### Weekly host audit

On hosts using Lynis, schedule `lynis audit system --quick` weekly under your existing scheduler. The built-in check reads the completion timestamp in `/var/log/lynis-report.dat`. Grant the audit user read access only if appropriate. To track individual findings, import the completed report with `fahimos sec import lynis /var/log/lynis-report.dat --asset local:HOSTNAME` using the host's actual name. A recent report confirms that the audit ran. Its findings require separate review. Rootkit tools are optional inventory.

### Restore and upload evidence

An operator-controlled restore job can atomically write `/var/lib/fahimos/evidence/restore-test.json` after an isolated restoration and integrity check. On hosts serving uploads, the application's integration test can write `upload-scan.json` in the same directory after testing that scanning completes before publication and that a rejected upload stays inaccessible. Produce one result covering the relevant paths on this host. Record failures as well as successes. Example format:

```json
{"ok": true, "checkedAt": "2026-01-15T07:30:00Z"}
```

Restrict write access to the trusted producer and grant the auditor read access. FAHIMOS reports the producer's result and timestamp. Missing evidence is skipped, a failed test is a finding, and a successful result becomes stale after 35 complete days for restores or 7 complete days for uploads. ClamAV installation alone cannot satisfy the upload check.

### Certificates served by a reverse proxy

From the network vantage point you want to monitor, run the following for each domain you operate. The directory must already exist and be writable by the collector. Keep the saved files readable by the local auditor.

```sh
fahimos observe-tls donate.example.org --output /var/lib/fahimos/evidence/tls
```

Schedule this explicit command daily or more frequently. It connects to port 443, verifies the default CA chain and hostname using SNI, and atomically records the result even when validation or connection fails. The regular offline audit reads those observations and checks the 21-day renewal window. A successful observation older than 24 hours is marked stale. A domain requires at least one observation to appear. Local certificate files are also checked when available.

### Finding history

The Security Center requires an explicit pass for the same built-in rule and target before verifying a fix. Skipped checks, missing containers and retired rules remain available for human review. A new built-in observation can raise or lower the finding's severity unless an operator explicitly set it. New sightings retain the severity recorded at the time. For older databases, existing sightings inherit the severity available at migration; previously completed audit summaries are preserved.

New built-in Markdown and JSON reports are written with owner-only permissions. Existing exports can contain identifying host details. Use synthetic examples in public issues or pull requests.

For a user-managed installation without a system evidence directory, create `~/.local/share/fahimos/evidence/` (or `$FAHIMOS_HOME/evidence/`). The same result filenames and `tls/` layout apply. A weekly audit may also place `lynis-report.dat` there when the system report is absent. Results from a user-managed installation describe that user’s observations.

## Local malware checks

Select X Center → Malware → Run malware audit, or run `fahimos check malware --json`. The normal full check stays local and reads configuration. The separate malware profile invokes these optional system binaries sequentially with a ten-minute limit per engine.

| Engine | Scope | How to read the result |
|---|---|---|
| Rootkit Hunter | Host files and indicators using the installed policy | Review warnings with the administrator. Changes can be legitimate package updates. |
| chkrootkit | Host rootkit indicators | Any diagnostic output in quiet mode requires review. |
| ClamAV | Recursive scan of /tmp and /var/tmp, with symlink traversal disabled | A detection requires investigation. Read errors or missing signatures can prevent coverage. |

On Debian or Ubuntu an administrator can install the optional engines with `apt install rkhunter chkrootkit clamav`. Review the distribution defaults, signature freshness and scheduled jobs. Use a trusted root-owned installation for the two privileged host checks. FAHIMOS runs the installed tools with the current user's permissions. It never requests a password, removes files, accepts a baseline or updates scanner databases. Engines can write their own logs and temporary data. The audit stores summary outcomes. Inspect detailed warnings locally with the relevant engine.

An unavailable engine is skipped. A scan of temporary files covers a different scope from the upload workflow test. Esc cancels an active dashboard scan. Each run has its own entry in History with a Markdown and JSON report.

### Optional daily monitoring

On Debian or Ubuntu with systemd, review a trusted, administrator-controlled checkout and run from its root

```sh
sudo sh packaging/install-malware.sh
```

This installs the distribution engines and FreshClam, copies a standalone collector to /usr/local/lib/fahimos-malware and starts a scan now and daily at 02:45 UTC. Check distribution jobs for overlap. Initial signature downloads can take time. After signatures are ready, repeat with `sudo systemctl start fahimos-malware.service`. Check scheduling with `systemctl list-timers fahimos-malware.timer`. Rerun the installer to update the collector. Disable future scans with `sudo systemctl disable --now fahimos-malware.timer`.

Full, System and X Center read only the latest per-engine status and UTC time in /var/lib/fahimos-malware. These summaries are readable by local users. Missing results are skipped, invalid records are errors and results age out after 36 hours. A stale detection remains a failure. Review the engine locally for details. Coverage is periodic and ClamAV covers temporary files only.
