# Checklist workbook

[Operator guide](README.md) · [Compliance manual](../fahimos/content/compliance.en.md) · [Checklist source](../fahimos/content/checklists.json)

Use **F3** in FAHIMOS to save progress locally. To work offline with a team, copy the relevant section into a private issue or Markdown file. GitHub checkboxes and the terminal keep separate records.

| Checklist | Items | Linked to a server check | Human review only |
|---|---:|---:|---:|
| [Full security checklist](#list-security) | 57 | 30 | 27 |
| [Linux server basics](#list-linux) | 12 | 12 | 0 |
| [Backup and recovery](#list-backup) | 9 | 0 | 9 |
| [GDPR and DSGVO](#list-gdpr) | 11 | 0 | 11 |
| [NIS2](#list-nis2) | 14 | 0 | 14 |
| [ISO/IEC 27001 essentials](#list-iso27001) | 18 | 0 | 18 |
| [Incident response](#list-incident) | 8 | 0 | 8 |
| [Accounts and access](#list-access) | 9 | 3 | 6 |
| **Total** | **138** | **45** | **93** |

## How to record a review

1. Record the host or service, scope, date, reviewer and audit report ID.
2. Open **Checklists**. Use **Tab** to switch panels and the arrow keys to select a list or item. The detail pane explains the purpose, suggested steps and reference.
3. A label in `code` after an item below gives the exact linked check title. A pass can cover only part of the task. For example, a list of login accounts cannot prove who uses each account.
4. Use **Space** on an item to save a manual decision. When a control does not apply, document the reason separately. Keep unresolved items open and assign a follow-up date.

### How automatic marks work

FAHIMOS searches the 20 most recent runs in the workspace. For each linked title it uses the newest completed run containing that title. If several targets share the title in that run, the worst result wins in this order **FAIL → ERROR → WARN → SKIP → PASS**. Only PASS automatically checks a box.

A manual tick or untick takes precedence across later runs. Toggling again saves another manual decision. Always read **Server check** in the detail pane when reviewing exceptions. Different lists can share a check title while retaining separate manual decisions.

These eight worksheets reproduce the application labels. The references help organise a review. Confirm applicable obligations and deadlines separately. Completion percentages measure checklist progress only.

<a id="list-security"></a>

## Full security checklist

Start with the services that grant access to this server. Work through each section with its owner. Keep a separate list of external accounts, such as DNS and hosting, that the server cannot inspect.

**Evidence to keep** — A dated inventory of services, the matching audit report and an owner for every unresolved item.

*BSI IT-Grundschutz · ISO/IEC 27001 · NIS2*


### 2FA

- [ ] SSH asks for a second factor · `SSH two-factor (2FA)`
- [ ] Hosting / cloud panel has 2FA
- [ ] Domain registrar and DNS have 2FA
- [ ] GitHub / Git hosting has 2FA
- [ ] Admin e-mail accounts have 2FA
- [ ] Admin web panels have 2FA
- [ ] Password manager has 2FA
- [ ] Recovery codes stored safely

### SSH & Termius

- [ ] Login with SSH keys only · `Password login`
- [ ] No direct root login · `Root login`
- [ ] Only named users may use SSH · `SSH restricted to named users`
- [ ] Few login attempts per connection · `Login attempts per connection`
- [ ] No X11 forwarding · `X11 forwarding`
- [ ] Modern key types (ed25519) · `Authorised SSH keys`
- [ ] Every authorised key has a known owner
- [ ] Termius account protected with 2FA
- [ ] Termius app locked with PIN or biometrics
- [ ] Keys in Termius have a passphrase or are hardware keys
- [ ] Host fingerprints checked on first connect
- [ ] Old devices removed from Termius
- [ ] Shared vaults only for shared servers

### Server

- [ ] Only one all-powerful account · `Accounts with UID 0`
- [ ] Few administrators · `Administrators`
- [ ] No accounts without a password · `Empty passwords`
- [ ] AppArmor switched on · `AppArmor`
- [ ] Kernel protections on · `Memory address randomisation (ASLR)`
- [ ] Host configuration audited this week · `Last host configuration audit`
- [ ] Clock synchronised · `Time synchronisation`
- [ ] Enough free disk space · `Disk usage`

### Network

- [ ] Firewall on · `Firewall`
- [ ] Only needed ports open · `Open ports`
- [ ] Brute-force protection · `Brute-force protection`
- [ ] SYN flood protection · `SYN flood protection`
- [ ] Containers not published on all interfaces · `Port published on all interfaces`
- [ ] Admin access through VPN or allow-list

### Updates

- [ ] Security updates installed · `Pending updates`
- [ ] Automatic security updates · `Automatic security updates`
- [ ] Rebooted after kernel updates · `Reboot required`
- [ ] Docker images rebuilt regularly

### Logs & monitoring

- [ ] Logs survive a reboot · `Persistent logs`
- [ ] Security audit log (auditd) · `Security audit log (auditd)`
- [ ] Someone gets alerted
- [ ] Logs copied off the server

### Backups

- [ ] Backup job configuration found · `Backup job found`
- [ ] One copy offline or immutable
- [ ] Restore test is current · `Restore tested`

### Web & certificates

- [ ] Local certificate files have at least 21 days remaining · `Certificate expiry`
- [ ] HTTPS only, HSTS on
- [ ] Security headers set

### Docker

- [ ] All containers healthy · `Container status`
- [ ] No privileged containers · `Privileged container`
- [ ] Docker socket mounted only where needed
- [ ] Secrets not in images or compose files

### People

- [ ] Leavers lose access the same day
- [ ] Yearly security awareness
- [ ] Incident plan and contacts ready
- [ ] Quarterly access review

[Back to checklists](#checklist-workbook)

<a id="list-linux"></a>

## Linux server basics

Run **Full check** first. For ports, compare each listening address with the intended service inventory. Check whether each service should be reachable locally, through a VPN or publicly.

**Evidence to keep** — An annotated list of expected services and any unexplained differences from the previous audit.

*BSI IT-Grundschutz SYS.1.1 / SYS.1.3*

- [ ] Firewall is switched on · `Firewall`
- [ ] Only the needed ports are open · `Open ports`
- [ ] SSH uses keys, not passwords · `Password login`
- [ ] Root cannot log in over SSH · `Root login`
- [ ] Brute-force protection is running · `Brute-force protection`
- [ ] Security updates are installed · `Pending updates`
- [ ] Automatic security updates are on · `Automatic security updates`
- [ ] Rebooted after kernel updates · `Reboot required`
- [ ] Only one all-powerful account · `Accounts with UID 0`
- [ ] Logs are kept after a reboot · `Persistent logs`
- [ ] The clock is synchronised · `Time synchronisation`
- [ ] There is free disk space · `Disk usage`

[Back to checklists](#checklist-workbook)

<a id="list-backup"></a>

## Backup and recovery

Pick one service and recover it in an isolated environment. Check the restored data and measure elapsed time. Compare the recovery point and recovery time with your agreed targets.

**Evidence to keep** — A restore log with the backup ID, integrity result, measured times and the person who verified the application.

*BSI CON.3 · ISO/IEC 27001 A.8.13 · GDPR Art. 32(1)(c)*

- [ ] A written backup plan exists
- [ ] Backups run automatically
- [ ] 3-2-1: three copies, two media, one off-site
- [ ] One copy cannot be changed by the server
- [ ] Backups are encrypted
- [ ] Someone is told when a backup fails
- [ ] A restore was tested in the last 12 months
- [ ] Recovery targets are agreed
- [ ] Restore steps are written down

[Back to checklists](#checklist-workbook)

<a id="list-gdpr"></a>

## GDPR and DSGVO

Follow one category of personal data from collection through deletion. Identify who handles it and where copies go. Ask the privacy owner to confirm which requirements apply.

**Evidence to keep** — A processing record with links to the applicable policies, contracts and decisions. Keep personal data out of this worksheet.

*Regulation (EU) 2016/679*

- [ ] Record of processing activities
- [ ] Legal basis for every processing
- [ ] Privacy notice is published
- [ ] Contracts with processors (AVV/DPA)
- [ ] Technical and organisational measures documented
- [ ] Data breach procedure (72 hours)
- [ ] Process for access and deletion requests
- [ ] Data protection officer checked
- [ ] Impact assessment for high-risk processing
- [ ] Deletion concept
- [ ] Transfers outside the EU checked

[Back to checklists](#checklist-workbook)

<a id="list-nis2"></a>

## NIS2

Have the responsible team establish scope and jurisdiction first. Confirm applicable reporting deadlines with that team before using the incident plan.

**Evidence to keep** — A dated scope decision, named contacts and a record of the last exercise.

*Directive (EU) 2022/2555 · BSIG*

- [ ] Applicability determined
- [ ] Registered with the authority if required
- [ ] Management approves and oversees security
- [ ] Risk analysis and security policies
- [ ] Incident handling
- [ ] Business continuity and backups
- [ ] Supply-chain security
- [ ] Secure acquisition, development and vulnerability handling
- [ ] Effectiveness of the measures is assessed
- [ ] Cyber hygiene and training
- [ ] Cryptography and encryption
- [ ] HR security, access control and asset management
- [ ] Multi-factor authentication
- [ ] Reporting: 24 h warning, 72 h notification, 1 month final report

[Back to checklists](#checklist-workbook)

<a id="list-iso27001"></a>

## ISO/IEC 27001 essentials

Define the boundaries of the information security management system. Map each applicable item to a risk, its owner and evidence of how the control operates.

**Evidence to keep** — An approved scope, a risk treatment plan and references to the current Statement of Applicability.

*ISO/IEC 27001:2022 (DIN EN ISO/IEC 27001:2024)*

- [ ] ISMS scope defined
- [ ] Information security policy
- [ ] Roles and responsibilities assigned
- [ ] Risk assessment done
- [ ] Risk treatment plan and Statement of Applicability
- [ ] Security objectives set
- [ ] Competence and awareness
- [ ] Documented information controlled
- [ ] Asset inventory
- [ ] Access control
- [ ] Supplier security
- [ ] Incident management
- [ ] Backups
- [ ] Logging and monitoring
- [ ] Technical vulnerability management
- [ ] Internal audit
- [ ] Management review
- [ ] Nonconformities and corrective actions

[Back to checklists](#checklist-workbook)

<a id="list-incident"></a>

## Incident response

Walk through a fictional outage with the on-call team. Ask who declares the incident, who contacts affected parties and who can authorise recovery.

**Evidence to keep** — An exercise timeline, a list of decisions and follow-up tasks with due dates.

*BSI DER.2.1 · ISO/IEC 27001 A.5.24–A.5.28*

- [ ] Emergency contact list
- [ ] Severity levels defined
- [ ] Problems are detected
- [ ] First steps written down
- [ ] Reporting deadlines known
- [ ] Communication prepared
- [ ] Recovery and lessons learned
- [ ] Practised once a year

[Back to checklists](#checklist-workbook)

<a id="list-access"></a>

## Accounts and access

Compare the roster of authorised people with actual accounts, keys and group memberships. Review service accounts separately and identify their owners.

**Evidence to keep** — A dated access review with approvals and evidence that obsolete grants were removed.

*BSI ORP.4 · ISO/IEC 27001 A.5.15–A.5.18 · NIS2 Art. 21(2)(i)(j)*

- [ ] Personal accounts, no shared logins · `Accounts that can log in`
- [ ] Least privilege · `Administrators`
- [ ] MFA for admins and remote access
- [ ] No account without a password · `Empty passwords`
- [ ] Leavers lose access the same day
- [ ] Joiner / mover process
- [ ] Admin rights reviewed every quarter
- [ ] Password manager in use
- [ ] SSH keys are known and owned

[Back to checklists](#checklist-workbook)
