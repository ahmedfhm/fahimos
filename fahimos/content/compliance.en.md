# FAHIMOS compliance manual

## Scope and outcomes

Record host, time, version, profile, permissions and owner. Keep the Markdown and JSON reports private. Repeat with the same scope after remediation.

**Full check** includes system, updates, accounts, SSH, network, hardening, certificates, backups, logging and Docker. System groups system, updates, hardening, backups and logging. Access groups accounts and SSH. Network includes certificates. Docker and Malware have separate profiles. The dashboard allows 60 seconds per built-in stage and 600 per malware engine.

**PASS** satisfies the observed rule. **WARN** asks for review. **FAIL** indicates an adverse condition. **ERROR** means collection or execution failed. **SKIP** indicates missing coverage, insufficient permissions or manual verification. Some unavailable sources, such as individual kernel parameters, may be omitted. Compare coverage with the expected inventory.

These operational thresholds describe FAHIMOS. Formal compliance requires an agreed scope, applicable requirements and accountable review.

## System and live graphs

**Inventory.** /etc/os-release identifies the OS. One-minute load from /proc/loadavg divided by CPU count warns above 2. Uptime comes from /proc/uptime.

**Memory and disk.** Rounded usage warns at 85% and fails at 95%. Memory uses 1 − MemAvailable/MemTotal. Disk uses 1 − available blocks/total blocks. One mount per device is checked for ext3, ext4, XFS, Btrfs, ZFS and F2FS. Inaccessible mounts can be omitted.

**Reboot and clock.** /var/run/reboot-required triggers a warning. A missing /run/systemd/timesync/synchronized marker leaves clock sync unverified.

**Live graphs.** The two display thresholds are CPU 50/85%, RAM 70/90%, disk 85/95% and load per CPU 0.7/1.5. Combined traffic changes from quiet to active at 1 MB/s and very busy at 50 MB/s. RAM at 75% can show a notice on the dashboard while passing the audit.

## Updates

**Ubuntu.** /var/lib/update-notifier/updates-available is a cached estimate. Recognised security updates fail, other pending packages warn. A zero total warns if the cache is future-dated or older than seven days. Unknown formats can be skipped. A missing security breakdown leaves the count unknown. Additional ESM offers are excluded.

**Automatic updates.** A missing /etc/apt/apt.conf.d/20auto-upgrades or missing Unattended-Upgrade "1" text warns. Verify recent job results separately.

**Versions & Patches**, where available, separately rates security patches high, regular updates low, package lists older than seven days and pending newer kernels medium. Image and tool updates are low. Remote results depend on registry access.

## Accounts and SSH

**Accounts.** /etc/passwd supplies login shell inventory and UID 0 accounts. Extra UID 0 accounts fail. More than three distinct sudo, wheel or admin members in /etc/group warn. Empty password fields in /etc/shadow fail. Unreadable shadow data is skipped.

**SSH.** The parser reads global sshd settings, expands Include and uses first values. Match sections require independent review. PermitRootLogin yes or PermitEmptyPasswords yes fail. PasswordAuthentication yes, X11Forwarding yes, MaxAuthTries above 4 or missing AllowUsers and AllowGroups warn. Port is inventory.

**MFA.** Each AuthenticationMethods alternative must pair publickey with password or keyboard-interactive to reach manual verification. Otherwise a warning appears. Verify effective per-user rules, PAM and security key user verification.

**Keys.** Readable authorized_keys entries for root and /home are counted. DSA or RSA lines shorter than 300 characters warn heuristically. Check actual key type and length. No readable entries means skipped coverage.

## Network and firewall

**TCP.** LISTEN entries come from /proc/net/tcp and tcp6. Ports other than 22, 80 and 443 warn on wildcard or specific-address bindings. Private, loopback and recognised WireGuard bindings are listed separately. One port can belong to multiple groups.

**Exposure.** Check active firewall, NAT, Docker publishing and provider policies. Internet reachability and UDP remain untested.

**Firewall.** ENABLED=yes in ufw.conf passes the configuration check. Disabled UFW fails. When the file is absent, nftables.conf or missing firewall configuration prompts review. A Fail2ban socket passes the presence check. Verify loaded rules and service coverage separately.

## Kernel and logging

**Expected /proc/sys values.** kernel.randomize_va_space = 2, net.ipv4.tcp_syncookies = 1, fs.protected_hardlinks = 1, fs.protected_symlinks = 1, kernel.dmesg_restrict = 1 and net.ipv4.conf.all.accept_redirects = 0. Nonzero values are expected for kernel.yama.ptrace_scope, kernel.unprivileged_bpf_disabled and kernel.kptr_restrict. Readable deviations warn. Review workload compatibility before changing settings.

**AppArmor.** A Y in /sys/module/apparmor/parameters/enabled passes. Disabled warns and missing evidence is skipped. Check which profiles enforce policy.

**Logging.** Missing auditd PID file in /run or /var/run and missing /var/log/journal warn. Check the process, audit rules, retention and event retrieval.

**Lynis.** The report_datetime_end value in lynis-report.dat warns after seven days. Missing report or end time is skipped. Review the report findings separately.

## TLS certificates

**Local files.** Up to 30 cert.pem files under /etc/letsencrypt/live are checked against UTC using notAfter. Expiry fails, fewer than 21 whole days warns and 21 or more passes. Unreadable certificates produce errors.

**Served certificate.** observe-tls explicitly contacts port 443 with SNI and validates the certificate chain and hostname. The audit reads saved evidence/tls observations. Invalid certificates fail and connection failures produce errors. The same 21-day threshold applies. A successful observation older than 24 hours warns.

Check expected domains against the inventory. Missing first observations may leave domains out of the report. Verify renewal and the certificate served after renewal.

## Backups and uploads

**Jobs.** The check looks for backup entries in crontab, cron.d, cron.daily, cron.weekly and /etc/systemd/system. A missing job warns even when a tool is installed. Verify actual backup date, destination and result.

**Restore.** restore-test.json reports an isolated test. Failure fails the check. Success aged 36 whole days or more warns. Record scope, snapshot, target and actual duration, integrity and the next test.

**Uploads.** upload-scan.json uses the same format, warning from eight whole days. Test that rejected files remain inaccessible before publication. ClamAV installation alone leaves this pending.

Evidence is limited to 4096 bytes with a boolean ok and timezone-aware checkedAt. Future dates and malformed records produce errors. Missing evidence is skipped. The system directory is /var/lib/fahimos/evidence with a fallback to the user's FAHIMOS evidence folder.

## Docker

**Coverage.** Version, all containers and individual inspections use the local Docker socket. Missing socket or permission means skipped coverage. API and inspection failures produce errors.

**State.** Restarting, dead, OOMKilled, nonzero exit and unhealthy fail. Starting health checks and a clean stop under policy always warn. Other clean stops await review. A process can pass without a health check. Verify application readiness separately.

**Configuration.** More than three restarts since creation, privileged mode and wildcard publishing outside ports 80 and 443 warn. Check logs and expected lifecycle before restarting.

## Malware

**Rootkit Hunter and chkrootkit.** The separate Malware profile uses administrator privileges and installed system engines. Diagnostic warnings need review against original tool output before confirming an incident.

**ClamAV.** Recursive scope covers /tmp and /var/tmp without following symlinks or crossing filesystems. Exit 1 indicates a detection and fails. Other nonzero codes produce errors. Review signature freshness, exclusions and permissions.

Each engine has 600 seconds. Missing tools and insufficient rootkit privileges leave the check skipped. Reports store summary outcomes. The full profile lists optional rootkit tools as inventory only.

Full, System and X Center read daily engine results. Missing records show SKIP and invalid records show ERROR. After 36 hours PASS and SKIP become WARN. Detections remain FAIL. On Debian or Ubuntu with systemd an administrator can run `sudo sh packaging/install-malware.sh` from a verified checkout to scan now and daily at 02:45 UTC.

## Findings and review

**Security Center.** Built-in FAIL maps to high, WARN to medium and ERROR to low. PASS and SKIP create no new findings. External engines supply their own severity. Compare tool, version, asset and coverage before comparing findings.

**Verification.** Document the owner, action, evidence and date. A separate reviewer approves verification. An integrated finding awaiting verification requires a pass on the same rule, target and asset to close. Skips leave verification pending. Record rationale and expiry for accepted risks.

**Checklists.** FAHIMOS uses the worst result per title in the newest completed run containing it among the last 20 runs. A pass can tick an item automatically. Manual decisions take precedence. Completion percentages measure ticked items.

## Compliance controls

**Observed.** INV-01 records OS metadata, NET-01 counts IPv4 TCP listeners, IAM-01 counts UID zero and LOG-01 checks the journal directory. Operators review these observations.

**Technical review.** UPD-01 needs package inventory and dates. NET-02 needs effective rules and exceptions. IAM-02 needs MFA evidence per login path. BK-01 needs a recent backup. BC-01 needs a timed integrity-tested restoration. A recovery exceeding the recorded target cannot pass the exercise.

**Organisational review.** IR-01 covers incident contacts and workflow. PR-01 covers processors and data handling. SCP-01 covers entity and service applicability.

Press N in Controls to see each task's reference. The ISO 27001, BSI, GDPR, NIS2 and BSIG mappings are editorial guidance. Record framework edition, scope, exclusions and approval for formal assessment.
