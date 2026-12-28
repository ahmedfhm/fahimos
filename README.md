# FAHIM<sub>OS</sub>

[![Tests](https://github.com/ahmedfhm/fahimos/actions/workflows/check.yml/badge.svg)](https://github.com/ahmedfhm/fahimos/actions/workflows/check.yml) · [Latest release](https://github.com/ahmedfhm/fahimos/releases/latest) · [MIT licence](LICENSE)

**Monitor a Linux server, audit its configuration and track follow-up work from the terminal.**

FAHIMOS shows live resource use and runs local checks for common configuration problems. Each result identifies the target and the evidence behind the verdict. Use the eight checklists to track work that also needs human review, from access approvals to disaster recovery exercises.

[First audit](docs/README.md#first-audit) · [138 checklist items](docs/checklists.md) · [Compliance manual](fahimos/content/compliance.en.md) · [CLI handbook](docs/handbook.md) · [Security Center](docs/security-center.md)

![Dashboard](docs/img/dashboard.png)

## Install

On Linux x86_64 or ARM64, paste one line in Bash or Zsh. The installer checks the downloaded binary, installs the `fahimos` command and opens the dashboard on an interactive terminal.

```sh
curl -fsSL https://github.com/ahmedfhm/fahimos/releases/latest/download/install.sh | sh && export PATH="$HOME/.local/bin:$PATH"
```

Reopen with `fahimos`. The current shell picks up the shortcut when the dashboard exits. The installer also updates shell startup files when needed. Set `FAHIMOS_NO_START=1` for unattended installs and `FAHIMOS_NO_PATH=1` to manage startup files yourself. [Review the installer](install.sh).

## First run

1. Select **Full check** on the dashboard and press **F2** to start.
2. Review **Problems**, **Check errors** and **Not checked** alongside the passing results. The Markdown and JSON reports are saved under `~/fahimos-reports/`.
3. Press **Esc**, then **F3** and select **Linux server basics**. Open an item to see its purpose, suggested steps and linked server check.

See the [operator guide](docs/README.md) for all six profiles, a worked example and troubleshooting.

## Interface language

Click **EN** or **DE** in the top-right corner or press **F7**. The terminal remembers your choice in the local preferences. Start directly in German with `fahimos --lang de` or switch back with `fahimos --lang en`. Audit identifiers, stored evidence and exported reports retain their original format.

## Explore the terminal

Use the top navigation with the mouse or press **X** for Security Center, **L** for checklists, **M** for the operator manual and **S** to run the selected profile. The animated progress view follows the actual check stages. Launch with `FAHIMOS_REDUCED_MOTION=1 fahimos` for a still view.

![Malware controls](docs/img/malware.png)

**X Center → Malware** shows engine availability and the latest completed scan. The optional engines come from your operating system. See [local malware checks](docs/security.md#local-malware-checks) for permissions and coverage.

<details>
<summary>Other ways to install</summary>

**Manual download**

```sh
curl -fLO https://github.com/ahmedfhm/fahimos/releases/latest/download/fahimos-linux-x86_64
curl -fLO https://github.com/ahmedfhm/fahimos/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
mkdir -p ~/.local/bin
install -m 755 fahimos-linux-x86_64 ~/.local/bin/fahimos
```

**From source** (Python 3.10+)

```sh
pipx install git+https://github.com/ahmedfhm/fahimos
```

**Uninstall:** `rm ~/.local/bin/fahimos` and, to delete your data, `rm -r ~/.local/share/fahimos ~/fahimos-reports`.
</details>

## What you get

| | |
|---|---|
| **Live dashboard** | Processor, memory, internet traffic (↓ in / ↑ out) and disk, updated every second, each with a plain verdict such as *Calm — the processor has plenty of room*. |
| **Start audit** | One button runs every read-only check: updates, accounts, SSH (incl. 2FA and key types), firewall and open ports, brute-force protection, kernel hardening, AppArmor, auditd, certificates, backups, logging and Docker containers. |
| **Results** | Grouped into Problems, Check errors, Notices, Not checked and Passed, each with evidence and a next step. A Markdown + JSON report is written to `~/fahimos-reports`. |
| **Checklists** | 138 items in 8 lists: a full security checklist (2FA, SSH & Termius, server, network, updates, logs, backups, web, Docker, people), Linux basics, backup & recovery, GDPR/DSGVO, NIS2, ISO 27001, incident response, accounts & access. 45 items link to a server check. The remaining 93 require human review. |
| **History & controls** | Every run is kept, and the BSI / ISO / GDPR / NIS2 controls it can observe are updated. |
| **Security Center** | Manage findings, verify fixes and export reports. The catalogue distinguishes tools you can run from integrations that import or export data. Agent integrations support MCP and HTTP. Press `x` or run `fahimos sec`. [Details](docs/security-center.md) |

![Results](docs/img/results.png)

## Checklist workbook

| Review | Items | Review | Items |
|---|---:|---|---:|
| [Full security](docs/checklists.md#list-security) | 57 | [NIS2](docs/checklists.md#list-nis2) | 14 |
| [Linux server basics](docs/checklists.md#list-linux) | 12 | [ISO/IEC 27001](docs/checklists.md#list-iso27001) | 18 |
| [Backup and recovery](docs/checklists.md#list-backup) | 9 | [Incident response](docs/checklists.md#list-incident) | 8 |
| [GDPR and DSGVO](docs/checklists.md#list-gdpr) | 11 | [Accounts and access](docs/checklists.md#list-access) | 9 |

The [workbook](docs/checklists.md) includes all eight lists, examples of evidence to retain and the rules for automatic marks. Progress in the terminal stays in your local workspace.

![Checklists](docs/img/checklists.png)

## Using it

| Key | Where | What |
|---|---|---|
| F1–F6 | Main sections | Dashboard, Start audit, Checklists, X Center, Manuals, Controls |
| `s` | Dashboard | Start audit |
| `x` | Dashboard | Security Center (findings, audits, agents, reports) |
| `l` | Dashboard | Checklists (`Space` ticks an item, `Tab` switches panel) |
| `c` / `m` | Dashboard | Compliance controls / manual |
| `e` | Results | Export the report again |
| `Esc` | Anywhere | Back / cancel a running check |
| `q` | Anywhere | Quit |

Privileged host checks require an administrator using a trusted, root-owned installation.

Without a terminal UI:

```sh
fahimos check full          # or: system, access, network, docker, malware
fahimos check full --json   # machine-readable
```

## Is it safe to run on production?

The built-in server check reads local configuration, socket bindings and Docker state. It keeps results on the machine. Optional integrations add dated evidence for weekly host audits, restore tests, upload scanning and the certificates actually served by your proxy. The Security Center runs tools against its configured scope. See the [security model and setup examples](docs/security.md).

## Compliance manual

Open **Manuals → Compliance manual** or **X Center → Compliance** to review the rules offline. Use the arrows to change chapters and F7 to switch between English and German. The manual covers the live indicators, audit thresholds, evidence sources, skipped checks and all twelve review controls.

[Read the compliance manual](fahimos/content/compliance.en.md)

## Documentation

Start with the [operator guide](docs/README.md) or go directly to the [checklist workbook](docs/checklists.md).

- [Security Center](docs/security-center.md) — tools, findings lifecycle, agents (MCP / API), exports, retention
- [Handbook](docs/handbook.md) — commands, data locations, agents (Codex / Claude Code skills), building
- [Security model](docs/security.md)
- [Sources and licences](docs/third-party.md)

Checklists and references help you review a system. They are not legal advice and not a certification.

## Licence

MIT — see [LICENSE](LICENSE). The BSI Grundschutz++ selection in `fahimos/content/bsi.json` is CC BY-SA 4.0 ([details](docs/third-party.md)).
