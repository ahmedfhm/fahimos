# FAHIMOS operator guide

[Install](../README.md#install) · [Checklists](checklists.md) · [Compliance manual](../fahimos/content/compliance.en.md) · [Command reference](handbook.md) · [Security Center](security-center.md)

Use this guide to run a first audit, decide which results need attention and keep a record of what changed. The built-in checks read local state. Optional scanners, the web panel and agent integrations have separate setup and permissions.

## First audit

1. Open a terminal on the Linux host and run `fahimos --version` and `fahimos doctor`. Record the host, user and version with the review. Start as an ordinary user.
2. Run `fahimos`. On **Dashboard**, select **Full check** and press **F2**. The progress view follows the stages of the selected profile. **Esc** cancels a running audit.
3. In **Results**, inspect the target and evidence for each problem. Review errors and skipped checks before interpreting the totals. Press **E** to export again or **Esc** to return.
4. Open **F3 → Linux server basics**. Select an item and compare its server check with the report. Record any work that needs a person in the [checklist workbook](checklists.md).
5. After an approved change, run the same profile with the same permissions. Keep both reports and identify the specific targets that improved.

For a first look at the compliance workflow with fictional data, run `fahimos demo --team demo` and use the command printed in the `open` field. Return to your usual workspace with `fahimos --team default` if you use the default team.

## Choose a profile

| Dashboard profile | Terminal command | What it covers |
|---|---|---|
| Full check | `fahimos check full` | All ten built-in stages across the four profiles below |
| System & updates | `fahimos check system` | Resource use, updates, hardening, backups and logging |
| Accounts & SSH | `fahimos check access` | Local accounts, administrators, SSH policy and key indicators |
| Network & firewall | `fahimos check network` | Listening sockets, firewall indicators and certificate evidence |
| Docker services | `fahimos check docker` | Container health, restarts, privileges and published ports |
| Malware & rootkits | `fahimos check malware` | Separate, explicit execution of available local engines |

**Full check** leaves the malware engines idle. Under **F4 → Malware**, check which engines are available before running the separate profile. Rootkit Hunter and chkrootkit require administrator privileges for host inspection. ClamAV scans `/tmp` and `/var/tmp`. Each engine has a ten-minute limit. See [engine scope and permissions](security.md#local-malware-checks).

## Interpret a report

| Result | Meaning | Follow-up |
|---|---|---|
| FAIL | The check observed a problem | Inspect the target, assign an owner and retest after the change |
| ERROR | Collection or execution failed | Investigate the source, permissions or tool and repeat |
| WARN | A threshold or indicator needs review | Compare with the intended configuration and record a decision |
| SKIP | The check could not establish coverage | Identify the missing evidence or document why it falls outside scope |
| PASS | The observed target met this rule | Keep the result with its timestamp and scope |

### Example review of disk usage

Suppose a report shows **Disk usage** at 92% for `/var` and 63% for `/`. The first mount triggers WARN at the 85% threshold. FAIL starts at 95%. The linked checklist item stays open because one target needs attention.

Identify what grew, agree on a retention or capacity change and run `fahimos check system` again. If both mounts now pass, the linked item can update automatically. If the mount disappeared from the report, confirm why before closing the review. A saved manual decision takes precedence over automatic marks.

See the [compliance manual](../fahimos/content/compliance.en.md) for all twelve chapters, including thresholds, evidence sources and controls.

## Keep the right record

| Record | Where to find it | What it answers |
|---|---|---|
| Audit report | `~/fahimos-reports/` | What did each check observe at that time? |
| Checklist progress | **F3** in the current workspace | Which tasks have been reviewed or matched to a passing check? |
| Security finding | **F4 → Findings** | Who owns the issue and what verification is pending? |
| Compliance review | **F6** or `fahimos status` | Which review controls have supporting evidence? |

Keep raw reports private. They can identify hosts, accounts, ports and containers. Share a redacted excerpt when opening a public issue.

### Read results in automation

```sh
fahimos check full --json | python3 -c '
import json, sys
data = json.load(sys.stdin)
print(data["run"], data["summary"])
print(data["report"])
'
```

The command prints the run ID, counts by status and Markdown report path. The CLI JSON includes individual observations under `checks`. The saved JSON file places the summary under `run.summary`. Inspect the status counts when deciding whether to alert. A command can complete successfully with failed checks.

## Common questions

**Why is my restore test missing?** A backup job and a verified recovery are separate observations. Review the [restore evidence format](security.md#restore-and-upload-evidence) and confirm that the auditor can read the latest result.

**Why is a certificate missing?** Local certificate files and the endpoint served by a proxy can differ. The offline audit needs a [saved TLS observation](security.md#certificates-served-by-a-reverse-proxy) for each served domain.

**Why did a checkbox stay ticked after a warning?** Inspect the item’s linked status and any manual decision. The [matching rules](checklists.md#how-automatic-marks-work) explain how FAHIMOS combines runs and targets.

**Where are my earlier results?** Confirm the user, workspace and `FAHIMOS_HOME`. See [data locations](handbook.md#where-data-lives) before changing any paths.

## Further reading

- [Handbook](handbook.md) covers commands, workspaces, the local web panel, backups, agent skills and source builds.
- [Security Center](security-center.md) covers the tool catalogue, authorised scope, finding lifecycle, agents, exports and retention.
- [Security model](security.md) describes the files FAHIMOS reads, local storage, access limits and external evidence.
- [Sources and licences](third-party.md) identifies third-party content and its terms.
