# Security model

## What FAHIMOS OS reads

- Files: `/etc/os-release`, `/etc/passwd`, `/etc/group`, `/etc/shadow` (only as root), `/etc/ssh/sshd_config` and its includes, `/etc/pam.d/sshd`, `/etc/ufw/ufw.conf`, apt/update-notifier status, `/etc/letsencrypt/live/*/cert.pem`, cron and systemd unit names containing "backup", users' `~/.ssh/authorized_keys` (counted and typed, never copied).
- Kernel state: `/proc` (CPU, memory, load, network, disks, listening sockets, sysctls) and `/sys` (AppArmor, block devices).
- Docker: `GET /version`, `/containers/json`, `/containers/<id>/json` on the local socket.

It never writes to the system, never starts other programs, never opens network connections and has no telemetry.

## What it stores

Results, evidence summaries and checklist ticks in SQLite under `~/.local/share/fahimos` (mode 0700), and reports in `~/fahimos-reports`. Reports can contain hostnames, container names and open ports: treat them as internal documents.

## Web panel

`fahimos web` listens on 127.0.0.1 only. The pairing code is single-use and expires after two minutes. Browser writes require the right Host and Origin, an HttpOnly cookie, a CSRF token and the expected record version. Do not expose it as a public service; use an SSH tunnel.

## Limits

Checks observe configuration; they do not prove that a system is secure or compliant. "Reachable from outside" means listening on all interfaces, not tested from the internet. Run with `sudo` for the checks that need root.
