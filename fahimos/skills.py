from pathlib import Path
COMMANDS={"resume":"status","plan":"checklist","evidence":"checklist","check":"diff","progress":"tasks next","normen":"refs","remediation":"explain BC-01","report":"export --output report.md","handoff":"handoff"}
def manage(a):
    if a.action=="list":return list(COMMANDS)
    if a.action not in ("install","uninstall") or not a.project:raise ValueError("Expected install/uninstall --project DIR")
    base=Path(a.project).resolve(strict=True)
    ops=[]
    for target in (["codex","claude"] if a.target=="both" else [a.target]):
        for key,cmd in COMMANDS.items():
            name="fahimos-"+key
            p=base/(".agents" if target=="codex" else ".claude")/"skills"/name/"SKILL.md"
            if p.resolve()!=p:raise ValueError("Symlink in target")
            data=f"""---
name: {name}
description: Use FAHIMOS {key} in an authorised local workspace.
---
Read the current scope first. Use this skill only for the selected audit.
Run `fahimos {cmd} --team TEAM --lang en` with the authorised team.
Report missing evidence and version conflicts to the operator. Do not query
SQLite directly, approve exceptions, disclose raw logs, or alter host settings.
An archived audit is read-only. Request a human decision when scope changes.
"""
            if p.exists() and p.read_text()!=data:raise ValueError("Modified skill: "+str(p))
            ops.append((p,data))
    if not a.dry_run:
        for p,data in ops:
            if a.action=="uninstall":p.unlink(missing_ok=True)
            else:
                p.parent.mkdir(parents=True,exist_ok=True)
                p.write_text(data)
    return [str(p.relative_to(base)) for p,_ in ops]
