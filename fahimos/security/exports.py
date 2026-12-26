"""Exports. The FahimOS database stays the source of truth; every export is a sanitised copy."""
import datetime as dt
import json
import re
import subprocess
import uuid
from pathlib import Path

from . import lifecycle as L
from .sanitize import clean

SEV_SARIF = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "none"}
SEV_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def _now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def _evidence(f):
    return "[omitted: secret finding]" if f.get("category") == "secret" else clean(f.get("evidence", ""), 1500)


def findings_for_export(store, **filters):
    filters.setdefault("limit", 10000)
    return [store.get(f["id"]) for f in store.find(**filters)]


# ------------------------------------------------------------------ JSON / MD
def to_json(store, findings):
    keep = ("id", "title", "description", "tool", "tools", "category", "asset_type", "asset", "project", "file", "line",
            "commit_sha", "package", "package_version", "cve", "cwe", "cvss", "epss", "severity", "impact", "confidence",
            "recommendation", "acceptance", "owner", "owner_kind", "status", "first_seen", "last_seen", "first_audit",
            "last_audit", "depends_on", "links", "verifications", "refs")
    return {"format": "fahimos-security-findings/1", "generated": _now(), "source_of_truth": "FahimOS Security Center",
            "notice": "Sanitised export. Evidence of secret findings is omitted.",
            "overview": store.stats(),
            "findings": [{**{k: f.get(k) for k in keep}, "evidence": _evidence(f)} for f in findings]}


def to_markdown(store, findings, title="FahimOS Security Findings"):
    st = store.stats()
    lines = [f"# {title}", "", f"Generated {_now()} from the FahimOS Security Center (source of truth).", "",
             "| Severity | Active |", "|---|---|"]
    for s in L.SEVERITIES:
        lines.append(f"| {s} | {st['active_by_severity'].get(s, 0)} |")
    lines.append("")
    for sev in L.SEVERITIES:
        group = [f for f in findings if f["severity"] == sev]
        if not group:
            continue
        lines += [f"## {sev.title()} ({len(group)})", ""]
        for f in group:
            loc = f"{f['file']}:{f['line']}" if f.get("file") else f["asset"]
            ids = " · ".join(x for x in (f.get("cve"), f.get("cwe"), f"CVSS {f['cvss']}" if f.get("cvss") else "") if x)
            lines += [f"### {f['id']} · {f['title']}", "",
                      f"- **Status:** {f['status']}" + (f" · owner {f['owner']}" if f.get("owner") else ""),
                      f"- **Where:** {f['asset']} · {loc}", f"- **Tools:** {', '.join(f.get('tools') or [f['tool']])}"]
            if ids:
                lines.append(f"- **IDs:** {ids}")
            lines += [f"- **Seen:** {f['first_seen'][:10]} → {f['last_seen'][:10]}",
                      f"- **Fix:** {clean(f.get('recommendation', ''), 600)}",
                      f"- **Done when:** {clean(f.get('acceptance', ''), 400)}"]
            if f.get("depends_on"):
                lines.append(f"- **Depends on:** {', '.join(f['depends_on'])}")
            lines.append("")
    return "\n".join(lines)


def to_tasks_markdown(findings):
    lines = ["# SECURITY_TASKS", "", "Generated from the FahimOS Security Center. Do not edit by hand: the FahimOS database is the source of truth.",
             "Agents: use the FahimOS MCP tools (claim_finding, propose_remediation, attach_commit, request_verification).", ""]
    for f in findings:
        if f["status"] not in L.ACTIVE:
            continue
        box = "x" if f["status"] in (L.PENDING_REVIEW, L.PENDING_VERIFICATION) else " "
        loc = f" — `{f['file']}:{f['line']}`" if f.get("file") else ""
        lines.append(f"- [{box}] **{f['id']}** [{f['severity']}] {f['title']}{loc} · _{f['status']}_")
        lines.append(f"  - Fix: {clean(f.get('recommendation', ''), 300)}")
        lines.append(f"  - Done when: {clean(f.get('acceptance', ''), 300)}")
        if f.get("depends_on"):
            lines.append(f"  - Blocked by: {', '.join(f['depends_on'])}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------- SARIF
def to_sarif(findings):
    rules, results = {}, []
    for f in findings:
        rid = f.get("rule") or f["id"]
        rules.setdefault(rid, {"id": rid, "name": re.sub(r"\W+", "", f["title"].title())[:60] or rid,
                               "shortDescription": {"text": clean(f["title"], 200)},
                               "help": {"text": clean(f.get("recommendation", ""), 2000)},
                               "properties": {"security-severity": str(f["cvss"]) if f.get("cvss") else SEV_SCORE[f["severity"]],
                                              "tags": ["security"] + ([f"external/cwe/{f['cwe'].lower()}"] if f.get("cwe") else [])}})
        res = {"ruleId": rid, "level": SEV_SARIF[f["severity"]], "message": {"text": f"{f['id']}: {clean(f['title'], 300)} ({f['status']})"},
               "partialFingerprints": {"fahimosFinding": f["id"]},
               "properties": {"fahimos_id": f["id"], "status": f["status"], "cve": f.get("cve") or None, "tool": f["tool"]}}
        if f.get("file"):
            loc = {"physicalLocation": {"artifactLocation": {"uri": f["file"]}}}
            if f.get("line"):
                loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
            res["locations"] = [loc]
        results.append(res)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "FahimOS Security Center", "informationUri": "https://github.com/ahmedfhm/fahimos",
                                          "version": __import__("fahimos").__version__, "rules": list(rules.values())}},
                      "results": results}]}


# ------------------------------------------------------------------------ PDF
def to_pdf(store, findings, path):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape
    st = getSampleStyleSheet()
    doc = SimpleDocTemplate(str(path), pagesize=A4, title="FahimOS Security Findings", author="FahimOS")
    stats = store.stats()
    story = [Paragraph("FahimOS Security Findings", st["Title"]), Paragraph(escape(f"Generated {_now()}"), st["Normal"]), Spacer(1, 8),
             Table([["Severity", "Active"]] + [[s, str(stats["active_by_severity"].get(s, 0))] for s in L.SEVERITIES],
                   style=TableStyle([("GRID", (0, 0), (-1, -1), .25, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0d346b")),
                                     ("TEXTCOLOR", (0, 0), (-1, 0), colors.white)])), Spacer(1, 12)]
    for f in findings:
        story.append(Paragraph(escape(f"{f['id']} · [{f['severity']}] {f['title']}"), st["Heading3"]))
        for label, val in (("Status", f["status"]), ("Where", f"{f['asset']} {f.get('file') or ''}{':' + str(f['line']) if f.get('line') else ''}"),
                           ("IDs", " ".join(x for x in (f.get("cve"), f.get("cwe")) if x)), ("Fix", f.get("recommendation", "")),
                           ("Done when", f.get("acceptance", "")), ("Evidence", _evidence(f))):
            if val:
                story.append(Paragraph(f"<b>{label}:</b> {escape(clean(str(val), 1200))}", st["Normal"]))
        story.append(Spacer(1, 6))
    doc.build(story)
    return str(path)


# ----------------------------------------------------------- GitHub Issues
def repo_visibility(repo):
    r = subprocess.run(["gh", "repo", "view", repo, "--json", "visibility,isPrivate"], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"Cannot read {repo} with gh: {clean(r.stderr, 300)}")
    return json.loads(r.stdout)


def require_private(repo):
    info = repo_visibility(repo)
    if not info.get("isPrivate"):
        raise PermissionError(f"{repo} is {info.get('visibility', 'public').lower()}; security findings are only exported to private repositories")


def github_issues(store, findings, repo=None, create=False, actor="operator"):
    issues = []
    for f in findings:
        if f["status"] not in L.ACTIVE or any(l["kind"] == "issue" for l in f.get("links") or []):
            continue
        body = "\n".join([f"**FahimOS finding {f['id']}** · severity **{f['severity']}** · status {f['status']}", "",
                          clean(f.get("description", ""), 2000), "", f"- Where: `{f['asset']}` {('`' + f['file'] + ':' + str(f.get('line') or '') + '`') if f.get('file') else ''}",
                          f"- Tools: {', '.join(f.get('tools') or [f['tool']])}"] +
                         ([f"- IDs: {' '.join(x for x in (f.get('cve'), f.get('cwe')) if x)}"] if f.get("cve") or f.get("cwe") else []) +
                         ["", "### Fix", clean(f.get("recommendation", ""), 2000), "", "### Acceptance criteria", clean(f.get("acceptance", ""), 1000),
                          "", "_Managed in FahimOS: close the finding there, verification closes it here._"])
        issues.append({"finding": f["id"], "title": f"[{f['id']}] {clean(f['title'], 200)}", "body": body,
                       "labels": ["security", f"severity:{f['severity']}"]})
    if create:
        if not repo:
            raise ValueError("--repo owner/name is required to create issues")
        require_private(repo)
        for i in issues:
            r = subprocess.run(["gh", "issue", "create", "-R", repo, "--title", i["title"], "--body", i["body"]],
                               capture_output=True, text=True, timeout=120)
            if r.returncode != 0:
                i["error"] = clean(r.stderr, 300)
                continue
            i["url"] = r.stdout.strip().splitlines()[-1]
            store.attach(i["finding"], actor, "human", "issue", i["url"].rsplit("/", 1)[-1], i["url"])
    return issues


# --------------------------------------------------------------------- SBOM
def dpkg_inventory(status_file="/var/lib/dpkg/status"):
    pkgs, cur = [], {}
    try:
        text = Path(status_file).read_text(errors="replace")
    except OSError:
        return []
    for line in text.splitlines() + [""]:
        if not line.strip():
            if cur.get("Package") and "installed" in cur.get("Status", ""):
                pkgs.append({"name": cur["Package"], "version": cur.get("Version", ""), "arch": cur.get("Architecture", ""),
                             "type": "deb", "license": ""})
            cur = {}
        elif ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            cur[k] = v.strip()
    return pkgs


def _distro():
    try:
        info = dict(l.split("=", 1) for l in Path("/etc/os-release").read_text().splitlines() if "=" in l)
        return info.get("ID", "debian").strip('"'), info.get("VERSION_ID", "").strip('"')
    except OSError:
        return "debian", ""


def purl(p):
    if p["type"] == "deb":
        distro, ver = _distro()
        return f"pkg:deb/{distro}/{p['name']}@{p['version']}?arch={p['arch']}" + (f"&distro={distro}-{ver}" if ver else "")
    return p.get("purl", "")


def inventory(target=None):
    """Components of a target: Syft when installed (any path/image), else the host's dpkg database."""
    from .runner import run_isolated, which
    if target and not target.startswith("local:") and which("syft"):
        kind, value = target.split(":", 1)
        src = value if kind == "image" else f"dir:{value}"
        code, out, err = run_isolated([which("syft"), src, "-o", "cyclonedx-json", "-q"], timeout=900)
        if code == 0:
            data = json.loads(out)
            return [{"name": c.get("name"), "version": c.get("version", ""), "type": c.get("type", "library"),
                     "purl": c.get("purl", ""), "license": ""} for c in data.get("components") or []], "syft"
    return dpkg_inventory(), "dpkg"


def to_cyclonedx(components, findings, subject):
    comps, refs = [], {}
    for c in components:
        ref = purl(c) or f"{c['name']}@{c['version']}"
        refs[(c["name"], c["version"])] = ref
        item = {"type": "library" if c.get("type") in ("deb", "library", None) else c["type"], "bom-ref": ref,
                "name": c["name"], "version": c["version"]}
        if purl(c):
            item["purl"] = purl(c)
        comps.append(item)
    vulns = []
    for f in findings:
        if not f.get("cve"):
            continue
        v = {"bom-ref": f["id"], "id": f["cve"], "source": {"name": f["tool"]},
             "ratings": [{"severity": f["severity"], **({"score": f["cvss"], "method": "CVSSv31"} if f.get("cvss") else {})}],
             "description": clean(f.get("title", ""), 500), "recommendation": clean(f.get("recommendation", ""), 500),
             "analysis": {"state": {"False Positive": "false_positive", "Accepted Risk": "exploitable", "Resolved": "resolved"}.get(f["status"], "in_triage")}}
        ref = refs.get((f.get("package"), f.get("package_version")))
        if ref:
            v["affects"] = [{"ref": ref}]
        if f.get("cwe"):
            try:
                v["cwes"] = [int(f["cwe"].split("-")[1])]
            except (IndexError, ValueError):
                pass
        vulns.append(v)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": _now(), "tools": {"components": [{"type": "application", "name": "FahimOS Security Center",
                                                                       "version": __import__("fahimos").__version__}]},
                         "component": {"type": "operating-system" if subject.startswith("local:") else "application", "name": subject}},
            "components": comps, "vulnerabilities": vulns}


def to_spdx(components, subject):
    doc_ns = f"https://fahimos.local/spdx/{uuid.uuid4()}"
    pkgs = []
    for i, c in enumerate(components):
        p = {"SPDXID": f"SPDXRef-Package-{i}", "name": c["name"], "versionInfo": c["version"] or "NOASSERTION",
             "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "licenseConcluded": "NOASSERTION",
             "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION"}
        if purl(c):
            p["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl(c)}]
        pkgs.append(p)
    return {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"fahimos-sbom-{subject}", "documentNamespace": doc_ns,
            "creationInfo": {"created": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                             "creators": [f"Tool: FahimOS-{__import__('fahimos').__version__}"]},
            "packages": pkgs,
            "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": p["SPDXID"]} for p in pkgs]}


# --------------------------------------------------------------- DefectDojo
def to_defectdojo(findings):
    sev = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
    return {"findings": [{"title": clean(f["title"], 500), "description": clean(f.get("description") or f["title"], 4000),
                          "severity": sev[f["severity"]], "mitigation": clean(f.get("recommendation", ""), 2000),
                          "date": f["first_seen"][:10], "cve": f.get("cve") or None,
                          "cwe": int(f["cwe"].split("-")[1]) if f.get("cwe") and f["cwe"].split("-")[-1].isdigit() else None,
                          "cvssv3_score": f.get("cvss"), "file_path": f.get("file") or None, "line": f.get("line"),
                          "component_name": f.get("package") or None, "component_version": f.get("package_version") or None,
                          "unique_id_from_tool": f["id"], "vuln_id_from_tool": f.get("rule") or None,
                          "active": f["status"] in L.ACTIVE, "verified": f["status"] not in (L.OPEN, L.REOPENED),
                          "false_p": f["status"] == L.FALSE_POSITIVE, "risk_accepted": f["status"] == L.ACCEPTED_RISK,
                          "is_mitigated": f["status"] == L.RESOLVED} for f in findings]}


# ---------------------------------------------------- repository task files
def git_remote_repo(path):
    r = subprocess.run(["git", "-C", str(path), "remote", "get-url", "origin"], capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        return None
    m = re.search(r"github\.com[:/]+([^/]+/[^/.]+?)(\.git)?$", r.stdout.strip())
    return m.group(1) if m else None


def write_repo_files(store, findings, repo_path, allow_unverified=False):
    """SECURITY_TASKS.md and SECURITY_FINDINGS.json for an authorised private repository."""
    repo_path = Path(repo_path)
    if not (repo_path / ".git").exists():
        raise ValueError(f"{repo_path} is not a git repository")
    remote = git_remote_repo(repo_path)
    if remote:
        require_private(remote)
    elif not allow_unverified:
        raise PermissionError("Cannot verify the repository is private (no GitHub origin). Pass --allow-unverified if it is.")
    (repo_path / "SECURITY_TASKS.md").write_text(to_tasks_markdown(findings))
    (repo_path / "SECURITY_FINDINGS.json").write_text(json.dumps(to_json(store, findings), ensure_ascii=False, indent=1, default=str))
    return [str(repo_path / "SECURITY_TASKS.md"), str(repo_path / "SECURITY_FINDINGS.json")]
