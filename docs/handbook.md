# Handbook

[Operator guide](README.md) · [Checklist workbook](checklists.md) · [Compliance manual](../fahimos/content/compliance.en.md)

## Commands

| Command | What it does |
|---|---|
| `fahimos` | Dashboard (terminal UI) |
| `fahimos check [full\|system\|access\|network\|docker\|malware] [--json]` | Run checks without the UI and write a report |
| `fahimos status` / `fahimos checklist` | Compliance controls of the current review (JSON) |
| `fahimos history` | All reviews |
| `fahimos export --output file.zip` | Compliance dossier: PDF, Markdown, HTML, JSON and checksums |
| `fahimos web --open` | Local web panel on 127.0.0.1 with a one-time pairing code |
| `fahimos demo --team demo` | Fictional sample review in the `demo` workspace |
| `fahimos refs [--query BSI]` / `fahimos explain BC-01` | References and guidance |
| `fahimos backup --output work.sqlite` | Copy of the compliance database. Preserve runs and reports separately |
| `fahimos import-lynis report.dat` | Import test IDs from an existing Lynis report |
| `fahimos doctor` / `fahimos --version` | Environment and version |

`--team NAME` selects a workspace (lowercase letters, digits and dashes). The last workspace and language you used are remembered. Exit code 0 means success, 2 an invalid request.

### Checklists and controls

Use **F3** for the eight operational checklists. The `fahimos checklist` command returns compliance review data. **F6** opens the review controls. Use the [workbook](checklists.md) for the item titles and automatic matching rules.

## Where data lives

| Path | Contents |
|---|---|
| `~/.local/share/fahimos/<team>/runs.sqlite` | Check runs, findings, checklist ticks |
| `~/.local/share/fahimos/<team>/work.sqlite` | Compliance review, controls, history |
| `~/.local/share/fahimos/prefs.json` | Last workspace and language |
| `~/fahimos-reports/` | Markdown and JSON reports |

Set `FAHIMOS_HOME` to use another data directory. Files are created with private permissions.

## Agents: Codex and Claude Code

FAHIMOS ships nine skills (resume, plan, evidence, check, progress, normen, remediation, report, handoff) for both assistants.

```sh
fahimos skills list
fahimos skills install --target both --project . --dry-run   # preview
fahimos skills install --target both --project .             # writes .agents/skills and .claude/skills
fahimos skills uninstall --target both --project .           # removes only FAHIMOS files
```

Agents use the same CLI and JSON contract as people (`status`, `changes --since-revision`, `tasks next`, `tasks update --if-version … --reason …`). Version checks prevent two agents from overwriting each other. Accepting scope, exceptions and risk stays with a person.

## Restoration records

Backups are only proven by a restore. Copy [examples/restoration.json](../examples/restoration.json), fill in backup used, isolated environment, target and measured times, integrity, decision and next review, then:

```sh
fahimos restoration record.json --audit ID --if-version V
```

## Building from source

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e . pytest pyinstaller
python -m pytest -q
sh packaging/build-linux.sh          # single binary in dist/fahimos
```

Release binaries are built on Debian 11 (glibc 2.31) so they run on Ubuntu 20.04+, Debian 11+ and similar.
