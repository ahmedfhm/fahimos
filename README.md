# FAHIM<sub>OS</sub>

**Server health, security checks and compliance checklists — in your terminal.**

FAHIMOS OS shows how a Linux server is doing right now, finds common security problems with one button, and walks you through the checklists behind BSI IT-Grundschutz, ISO/IEC 27001, NIS2 and GDPR. It is written for people who are not security experts: every result comes with a plain sentence and a next step.

![Dashboard](docs/img/dashboard.png)

## Install

On Linux x86_64 or ARM64, paste one line in Bash or Zsh. The installer checks the downloaded binary, installs the `fahimos` command and opens the dashboard on an interactive terminal.

```sh
curl -fsSL https://github.com/ahmedfhm/fahimos/releases/latest/download/install.sh | sh && export PATH="$HOME/.local/bin:$PATH"
```

Reopen with `fahimos`. The current shell picks up the shortcut when the dashboard exits. The installer also updates shell startup files when needed. Set `FAHIMOS_NO_START=1` for unattended installs and `FAHIMOS_NO_PATH=1` to manage startup files yourself. [Review the installer](install.sh).

## Explore the terminal

Use the top navigation with the mouse or press **X** for Security Center, **L** for checklists, **M** for the operator manual and **S** to run the selected profile. The animated progress view follows the actual check stages. Launch with `FAHIMOS_REDUCED_MOTION=1 fahimos` for a still view.

![Malware controls](docs/img/malware.png)

**X Center → Malware** shows engine availability, scheduled results and the latest manual scan. The optional engines come from your operating system. See [local malware checks](docs/security.md#local-malware-checks) for permissions and coverage.

<details>
<summary>Other ways to install</summary>

**Manual download**

```sh
curl -fLO https://github.com/ahmedfhm/fahimos/releases/latest/download/fahimos-linux-x86_64
curl -fLO https://github.com/ahmedfhm/fahimos/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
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
| **Checklists** | 138 items in 8 lists: a full security checklist (2FA, SSH & Termius, server, network, updates, logs, backups, web, Docker, people), Linux basics, backup & recovery, GDPR/DSGVO, NIS2, ISO 27001, incident response, accounts & access. Items the server check can verify tick themselves. |
| **History & controls** | Every run is kept, and the BSI / ISO / GDPR / NIS2 controls it can observe are updated. |
| **Security Center** | Continuous auditing and vulnerability management: 26 security tools (Trivy, Gitleaks, OSV-Scanner, Nuclei, Nmap, Lynis, Checkov…) behind isolated adapters, findings with permanent IDs and a verified lifecycle, MCP + HTTP API for Claude Code and Codex, SARIF/CycloneDX/SPDX/PDF exports. Press `x` or run `fahimos sec`. [Details](docs/security-center.md) |

![Results](docs/img/results.png)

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

Open **Manuals → Compliance manual** or **X Center → Compliance** to review the rules offline. Use the arrows to change chapters and ES / EN to switch languages. The manual covers the live indicators, audit thresholds, evidence sources, skipped checks and all twelve review controls.

[English manual](fahimos/content/compliance.en.md) · [Manual en español](fahimos/content/compliance.es.md)

## Documentation

- [Security Center](docs/security-center.md) — tools, findings lifecycle, agents (MCP / API), exports, retention
- [Handbook](docs/handbook.md) — commands, data locations, agents (Codex / Claude Code skills), building
- [Security model](docs/security.md)
- [Sources and licences](docs/third-party.md)

Checklists and references help you review a system. They are not legal advice and not a certification.

## Licence

MIT — see [LICENSE](LICENSE). The BSI Grundschutz++ selection in `fahimos/content/bsi.json` is CC BY-SA 4.0 ([details](docs/third-party.md)).
