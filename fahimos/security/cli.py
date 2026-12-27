"""`fahimos sec …` — Security Center command line."""
import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from . import lifecycle as L


def emit(data):
    print(json.dumps(data, ensure_ascii=False, indent=2, default=str))


def folder_for(team):
    from ..store import Workspace
    return Workspace(team).path


def parser():
    p = argparse.ArgumentParser(prog="fahimos sec", description="FahimOS Security Center: continuous auditing, findings and AI-assisted remediation")
    p.add_argument("--team")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("tools", help="tool catalog: licence, version, installed, decision"); s.add_argument("--json", action="store_true")
    s = sub.add_parser("install", help="download and verify an official tool binary"); s.add_argument("tool")
    s = sub.add_parser("scope", help="authorised assets and limits")
    s.add_argument("action", nargs="?", default="show", choices=["show", "add", "remove", "set"])
    s.add_argument("kind", nargs="?"); s.add_argument("value", nargs="?")
    s = sub.add_parser("scan", help="run an audit (all installed tools on all in-scope assets by default)")
    s.add_argument("--tool", action="append"); s.add_argument("--target", action="append"); s.add_argument("--json", action="store_true")
    s = sub.add_parser("verify", help="re-run detecting tools for findings (default: pending requests)"); s.add_argument("finding", nargs="*")
    s = sub.add_parser("import", help="import a report"); s.add_argument("tool"); s.add_argument("file"); s.add_argument("--asset", required=True)
    s = sub.add_parser("audits"); s.add_argument("--json", action="store_true"); s.add_argument("--limit", type=int, default=30)
    s = sub.add_parser("audit"); s.add_argument("id")
    s = sub.add_parser("diff"); s.add_argument("older"); s.add_argument("newer")
    s = sub.add_parser("findings")
    for k in ("status", "severity", "tool", "asset", "owner", "project", "category", "since", "until", "text"):
        s.add_argument("--" + k)
    s.add_argument("--all", action="store_true", help="include closed findings"); s.add_argument("--json", action="store_true")
    s = sub.add_parser("finding"); s.add_argument("id"); s.add_argument("--history", action="store_true"); s.add_argument("--evidence", action="store_true")
    s = sub.add_parser("status", help="change status as a person"); s.add_argument("id"); s.add_argument("status", choices=L.STATES)
    s.add_argument("--reason", default=""); s.add_argument("--expires"); s.add_argument("--version", type=int)
    s = sub.add_parser("assign"); s.add_argument("id"); s.add_argument("owner"); s.add_argument("--agent", action="store_true")
    s = sub.add_parser("edit"); s.add_argument("id"); s.add_argument("fields", nargs="+", help="field=value"); s.add_argument("--version", type=int)
    s = sub.add_parser("depend"); s.add_argument("id"); s.add_argument("on")
    s = sub.add_parser("export", help="json, md, sarif, pdf, github, cyclonedx, spdx, defectdojo, repo-files")
    s.add_argument("format", choices=["json", "md", "sarif", "pdf", "github", "cyclonedx", "spdx", "defectdojo", "repo-files"])
    s.add_argument("--output", "-o"); s.add_argument("--repo", help="owner/name for GitHub issues"); s.add_argument("--create", action="store_true")
    s.add_argument("--repo-path", help="local private repository for SECURITY_TASKS.md / SECURITY_FINDINGS.json")
    s.add_argument("--allow-unverified", action="store_true"); s.add_argument("--target", help="SBOM subject (default: this host)")
    for k in ("status", "severity", "tool", "asset", "project"):
        s.add_argument("--" + k)
    s.add_argument("--all", action="store_true")
    s = sub.add_parser("agent", help="tokens for Claude Code, Codex and other agents")
    s.add_argument("action", choices=["add", "list", "revoke"]); s.add_argument("name", nargs="?"); s.add_argument("--human", action="store_true")
    sub.add_parser("mcp", help="MCP server on stdio (token in FAHIMOS_TOKEN)")
    s = sub.add_parser("serve", help="authenticated HTTP API on 127.0.0.1"); s.add_argument("--port", type=int, default=8765)
    s = sub.add_parser("policy"); s.add_argument("settings", nargs="*", help="key=value")
    s = sub.add_parser("retention"); s.add_argument("--dry-run", action="store_true")
    s = sub.add_parser("backup"); s.add_argument("output"); s.add_argument("--encrypt", action="store_true")
    s = sub.add_parser("restore"); s.add_argument("file"); s.add_argument("--into-team", required=True)
    sub.add_parser("overview")
    return p


def main(argv):
    a = parser().parse_args(argv)
    from ..cli import prefs
    team = a.team or os.getenv("FAHIMOS_TEAM") or prefs().get("team") or "default"
    folder = folder_for(team)
    from .store import SecurityStore, Conflict, Forbidden
    store = SecurityStore(folder)
    me = getpass.getuser()
    try:
        return run(a, store, folder, me) or 0
    except (ValueError, KeyError, PermissionError, Conflict, Forbidden, FileNotFoundError, FileExistsError, RuntimeError) as exc:
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}), file=sys.stderr)
        return 2


def run(a, store, folder, me):
    from . import runner as R
    from . import exports as X
    from . import policy as P
    if a.cmd == "tools":
        det = R.detect()
        if a.json:
            return emit(det)
        for sec in ("Network", "API", "Infrastructure", "Git", "Reports"):
            print(f"\n{sec}")
            for name, d in det.items():
                if d["section"] == sec:
                    mark = "●" if d["installed"] else "○"
                    print(f"  {mark} {name:<17} {d['mode']:<7} {d['latest']:<14} {d['licence'][:34]:<34} {'active' if d['active'] else ''}")
        print("\n● installed  ○ not installed · details: fahimos sec tools --json")
        return
    if a.cmd == "install":
        return emit(R.install_tool(a.tool))
    if a.cmd == "scope":
        scope = R.load_scope(folder)
        keys = {"host": "hosts", "url": "urls", "path": "paths", "repo": "repos", "image": "images"}
        if a.action in ("add", "remove"):
            if a.kind not in keys or not a.value:
                raise ValueError("Usage: scope add|remove host|url|path|repo|image VALUE")
            val = str(Path(a.value).resolve()) if a.kind in ("path", "repo") else a.value
            lst = scope[keys[a.kind]]
            if a.action == "add" and val not in lst:
                lst.append(val)
            if a.action == "remove" and val in lst:
                lst.remove(val)
            R.save_scope(folder, scope)
        elif a.action == "set":
            if a.kind not in ("max_concurrency", "timeout_s", "cpu_seconds", "nice", "rate_limit", "max_output_mb"):
                raise ValueError("set max_concurrency|timeout_s|cpu_seconds|nice|rate_limit|max_output_mb VALUE")
            scope[a.kind] = int(a.value)
            R.save_scope(folder, scope)
        return emit(R.load_scope(folder))
    if a.cmd == "scan":
        plan = None
        if a.target:
            det = R.detect()
            tools = a.tool or [n for n, d in det.items() if d["installed"] and d["runnable"]]
            plan = [(t, tg) for t in tools for tg in a.target if tg.split(":", 1)[0] in det.get(t, {}).get("targets", []) or (t == "fahimos" and tg.startswith("local:"))]
        res = R.run_audit(store, folder, plan=plan, tools=a.tool, requested_by=me,
                          progress=None if a.json else lambda d, n, r: print(f"[{d}/{n}] {r['tool']:<12} {r['target'][:50]:<50} {r['status']:<8} {len(r['findings'])} findings {r['error'][:80]}", file=sys.stderr))
        return emit(res if a.json else {k: res[k] for k in ("id", "status", "duration", "summary", "tools", "errors")})
    if a.cmd == "verify":
        res = R.verify(store, folder, a.finding or None, requested_by=me)
        return emit(res or {"message": "Nothing to verify"})
    if a.cmd == "import":
        return emit(R.import_report(store, a.tool, a.file, a.asset, requested_by=me))
    if a.cmd == "audits":
        rows = store.list_audits(a.limit)
        if a.json:
            return emit(rows)
        for r in rows:
            print(f"{r['id']}  {r['kind']:<12} {r['status']:<11} {r['started'][:19]}  {(r['duration'] or 0):6.1f}s  "
                  f"seen {r['summary'].get('findings_seen', 0):<4} new {r['summary'].get('new', 0):<4} errors {len(r['errors'] or [])}")
        return
    if a.cmd == "audit":
        return emit(store.audit_results(a.id))
    if a.cmd == "diff":
        return emit(store.diff(a.older, a.newer))
    if a.cmd == "findings":
        rows = store.find(status=a.status, severity=a.severity, tool=a.tool, asset=a.asset, owner=a.owner, project=a.project,
                          category=a.category, since=a.since, until=a.until, text=a.text, active_only=not a.all and not a.status)
        if a.json:
            return emit(rows)
        for f in rows:
            print(f"{f['id']}  {f['severity']:<8} {f['status']:<20} {f['tool']:<12} {f['title'][:60]:<60} {f['asset'][:30]}")
        print(f"{len(rows)} findings", file=sys.stderr)
        return
    if a.cmd == "finding":
        if a.history:
            return emit(store.history(a.id))
        if a.evidence:
            return emit(store.evidence(a.id))
        return emit(store.get(a.id))
    if a.cmd == "status":
        return emit(store.transition(a.id, a.status, me, "human", a.reason, a.version, a.expires))
    if a.cmd == "assign":
        return emit(store.assign(a.id, a.owner, "agent" if a.agent else "human", me))
    if a.cmd == "edit":
        fields = dict(x.split("=", 1) for x in a.fields)
        return emit(store.update_fields(a.id, fields, me, "human", a.version))
    if a.cmd == "depend":
        return emit(store.add_dependency(a.id, a.on, me))
    if a.cmd == "export":
        flt = dict(status=a.status, severity=a.severity, tool=a.tool, asset=a.asset, project=a.project,
                   active_only=not a.all and not a.status)
        findings = X.findings_for_export(store, **flt)
        out = Path(a.output).expanduser() if a.output else None

        def write(data, default):
            path = out or Path(default)
            path.write_text(data if isinstance(data, str) else json.dumps(data, ensure_ascii=False, indent=1, default=str))
            os.chmod(path, 0o600)
            return emit({"written": str(path), "findings": len(findings)})
        if a.format == "json":
            return write(X.to_json(store, findings), "security-findings.json")
        if a.format == "md":
            return write(X.to_markdown(store, findings), "security-findings.md")
        if a.format == "sarif":
            return write(X.to_sarif(findings), "security-findings.sarif")
        if a.format == "defectdojo":
            return write(X.to_defectdojo(findings), "defectdojo-findings.json")
        if a.format == "pdf":
            return emit({"written": X.to_pdf(store, findings, out or Path("security-findings.pdf")), "findings": len(findings)})
        if a.format == "github":
            issues = X.github_issues(store, findings, a.repo, a.create, me)
            return emit(issues if a.create else {"dry_run": True, "issues": issues, "hint": "add --repo owner/name --create (private repos only)"})
        if a.format in ("cyclonedx", "spdx"):
            subject = a.target or R.local_target()
            comps, source = X.inventory(subject)
            vul = [f for f in findings if f["asset"] == subject] if a.format == "cyclonedx" else []
            data = X.to_cyclonedx(comps, vul, subject) if a.format == "cyclonedx" else X.to_spdx(comps, subject)
            path = out or Path(f"sbom.{a.format}.json")
            path.write_text(json.dumps(data, indent=1))
            return emit({"written": str(path), "components": len(comps), "inventory": source})
        if a.format == "repo-files":
            if not a.repo_path:
                raise ValueError("--repo-path is required")
            return emit({"written": X.write_repo_files(store, findings, a.repo_path, a.allow_unverified)})
    if a.cmd == "agent":
        if a.action == "add":
            if not a.name:
                raise ValueError("Name the agent, e.g. claude-code or codex")
            tid, raw = store.create_token(a.name, "human" if a.human else "agent")
            exe = sys.argv[0] if os.path.isabs(sys.argv[0]) else (os.popen("command -v fahimos").read().strip() or "fahimos")
            print(f"Token for {a.name} (shown once, store it safely):\n\n  {raw}\n")
            print("Claude Code:\n  claude mcp add fahimos --env FAHIMOS_TOKEN=" + raw + f" -- {exe} sec mcp\n")
            print("Codex (~/.codex/config.toml):\n  [mcp_servers.fahimos]\n  command = \"" + exe + "\"\n  args = [\"sec\", \"mcp\"]\n"
                  f"  env = {{ FAHIMOS_TOKEN = \"{raw}\" }}\n")
            print(f"HTTP API:\n  {exe} sec serve   then   curl -H 'Authorization: Bearer {raw[:8]}…' http://127.0.0.1:8765/v1/findings")
            return
        if a.action == "list":
            return emit(store.tokens())
        if a.action == "revoke":
            store.revoke_token(a.name)
            return emit(store.tokens())
    if a.cmd == "mcp":
        from .agents import serve_mcp
        return serve_mcp(store, folder, os.environ.get("FAHIMOS_TOKEN", ""))
    if a.cmd == "serve":
        from .agents import make_api
        srv = make_api(store, folder, port=a.port)
        print(f"FahimOS Security API on http://127.0.0.1:{srv.server_port} (bearer token required) · Ctrl+C stops", file=sys.stderr)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        return
    if a.cmd == "policy":
        if a.settings:
            return emit(P.set_policy(store, **dict(x.split("=", 1) for x in a.settings)))
        return emit(P.policy(store))
    if a.cmd == "retention":
        return emit(P.apply_retention(store, a.dry_run))
    if a.cmd == "backup":
        pw = os.environ.get("FAHIMOS_BACKUP_PASSPHRASE") if a.encrypt else None
        if a.encrypt and not pw:
            raise ValueError("Set FAHIMOS_BACKUP_PASSPHRASE to encrypt")
        return emit(P.backup(store, a.output, pw))
    if a.cmd == "restore":
        return emit({"restored": P.restore(a.file, folder_for(a.into_team), os.environ.get("FAHIMOS_BACKUP_PASSPHRASE"))})
    if a.cmd == "overview":
        return emit(store.stats())
