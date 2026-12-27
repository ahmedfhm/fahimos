"""Adapters: build a safe command line for a tool and turn its output into normalised findings.

Each adapter is independent. Parsers accept the raw text a tool wrote and never execute or
interpret it; all text is sanitised again when stored.
"""
import json
import math
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from .lifecycle import norm_severity


@dataclass
class Adapter:
    name: str
    category: str
    build: Optional[Callable] = None          # (target, outdir, cfg) -> (argv, outfile|None)
    parse: Callable = None                    # (text, target) -> [finding]
    ok_codes: tuple = (0,)
    input_kind: str = "stdout"                # stdout | file
    extra: dict = field(default_factory=dict)


def F(tool, asset, title, **kw):
    d = {"tool": tool, "asset": asset, "title": title}
    d.update(kw)
    return d


def _json(text):
    text = (text or "").strip()
    return json.loads(text) if text else {}


def _jsonl(text):
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def _xml(text):
    # defusedxml is not available everywhere; ElementTree in Python ≥3.7.1 does not resolve
    # external entities, and we refuse DOCTYPEs outright to avoid entity expansion.
    if re.search(r"<!DOCTYPE[^>]*\[|<!ENTITY", text or "", re.I):
        raise ValueError("XML with inline DTD/entities refused")
    return ET.fromstring(text)


def _cwe(value):
    if not value:
        return ""
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    m = re.search(r"(\d+)", str(value))
    return f"CWE-{int(m.group(1))}" if m else ""


def _first_cve(*values):
    for v in values:
        for item in (v if isinstance(v, (list, tuple)) else [v]):
            if isinstance(item, str) and item.upper().startswith("CVE-"):
                return item.upper()
    return ""


def _cvss_from_vector(vector):
    """Best-effort base score from a CVSS 3.x vector (used when only a vector is published)."""
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
             "UI": {"N": .85, "R": .62}, "C": {"H": .56, "L": .22, "N": 0}, "I": {"H": .56, "L": .22, "N": 0},
             "A": {"H": .56, "L": .22, "N": 0}}
        changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        iss = 1 - (1 - W["C"][m["C"]]) * (1 - W["I"][m["I"]]) * (1 - W["A"][m["A"]])
        impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * pr * W["UI"][m["UI"]]
        if impact <= 0:
            return 0.0
        raw = min(1.08 * (impact + expl), 10) if changed else min(impact + expl, 10)
        i = round(raw * 100000)                       # CVSS 3.1 Roundup
        return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0
    except (KeyError, ValueError, IndexError):
        return None


# ===================================================================== builtin
def check_rule(check):
    return f"{check['category']}:{check['title']}:{check['target']}"


def parse_fahimos(checks, target):
    """Built-in checks (fahimos.checks) → findings. Only problems, notices and errors become findings."""
    sev = {"fail": "high", "warn": "medium", "error": "low"}
    out = []
    for c in checks:
        if c["status"] not in sev:
            continue
        out.append(F("fahimos", target, c["title"], rule=check_rule(c),
                     category="infrastructure" if c["category"] != "docker" else "container",
                     description=f"{c['title']} on {c['target']}", evidence=c["evidence"],
                     severity=sev[c["status"]], confidence="high" if c["status"] != "error" else "low",
                     recommendation=c.get("remediation") or "Review the configuration.",
                     key="fahimos:" + check_rule(c)))
    return out


# ======================================================================= trivy
def build_trivy(target, outdir, cfg):
    kind, value = target.split(":", 1)
    sub = {"image": "image", "repo": "fs", "path": "fs"}[kind]
    scanners = cfg.get("trivy_scanners", "vuln,secret,misconfig" if sub == "fs" else "vuln,secret")
    return (["trivy", sub, "--quiet", "--format", "json", "--scanners", scanners, "--timeout", "15m", value], None)


def parse_trivy(text, target):
    data = _json(text)
    out = []
    for res in data.get("Results") or []:
        tgt = res.get("Target", "")
        for v in res.get("Vulnerabilities") or []:
            cvss = None
            for src in (v.get("CVSS") or {}).values():
                cvss = src.get("V3Score") or src.get("V40Score") or cvss
            vid = v.get("VulnerabilityID", "")
            out.append(F("trivy", target, v.get("Title") or f"{vid} in {v.get('PkgName')}", rule=vid,
                         category="dependency", description=v.get("Description", ""), file=tgt,
                         package=v.get("PkgName", ""), package_version=v.get("InstalledVersion", ""),
                         cve=_first_cve(vid, v.get("VendorIDs")), cwe=_cwe(v.get("CweIDs")), cvss=cvss,
                         severity=v.get("Severity"), confidence="high",
                         recommendation=f"Upgrade {v.get('PkgName')} to {v['FixedVersion']}" if v.get("FixedVersion") else "No fixed version yet; mitigate or accept the risk.",
                         evidence=f"{v.get('PkgName')} {v.get('InstalledVersion')} in {tgt}",
                         references=[v.get("PrimaryURL")] if v.get("PrimaryURL") else []))
        for s in res.get("Secrets") or []:
            out.append(F("trivy", target, s.get("Title") or s.get("RuleID"), rule=s.get("RuleID", ""), category="secret",
                         file=tgt, line=s.get("StartLine"), severity=s.get("Severity"), confidence="medium",
                         description=f"Possible {s.get('Category', '')} secret", evidence=s.get("Match", ""),
                         cwe="CWE-798", recommendation="Revoke and rotate the secret, then remove it from the repository history."))
        for m in res.get("Misconfigurations") or []:
            if m.get("Status") not in (None, "FAIL"):
                continue
            out.append(F("trivy", target, m.get("Title") or m.get("ID"), rule=m.get("AVDID") or m.get("ID", ""),
                         category="iac", file=tgt, line=(m.get("CauseMetadata") or {}).get("StartLine"),
                         severity=m.get("Severity"), description=m.get("Description", ""), evidence=m.get("Message", ""),
                         recommendation=m.get("Resolution", ""), references=[m.get("PrimaryURL")] if m.get("PrimaryURL") else []))
    return out


# ======================================================================= grype
def build_grype(target, outdir, cfg):
    kind, value = target.split(":", 1)
    src = value if kind == "image" else f"dir:{value}"
    return (["grype", src, "-o", "json", "-q"], None)


def parse_grype(text, target):
    out = []
    for m in _json(text).get("matches") or []:
        v, a = m.get("vulnerability") or {}, m.get("artifact") or {}
        related = m.get("relatedVulnerabilities") or []
        cve = _first_cve(v.get("id"), [r.get("id") for r in related])
        cvss = None
        for c in (v.get("cvss") or []) + [c for r in related for c in (r.get("cvss") or [])]:
            cvss = (c.get("metrics") or {}).get("baseScore") or cvss
        fix = (v.get("fix") or {}).get("versions") or []
        loc = ((a.get("locations") or [{}])[0]).get("path", "")
        out.append(F("grype", target, f"{cve or v.get('id')} in {a.get('name')}", rule=v.get("id", ""), category="dependency",
                     description=v.get("description", ""), package=a.get("name", ""), package_version=a.get("version", ""),
                     file=loc, cve=cve, cvss=cvss, severity=v.get("severity"), confidence="high",
                     recommendation=f"Upgrade {a.get('name')} to {fix[0]}" if fix else "No fixed version yet.",
                     evidence=f"{a.get('name')} {a.get('version')} ({a.get('type')}) at {loc}",
                     references=(v.get("urls") or [])[:5]))
    return out


# ==================================================================== gitleaks
def build_gitleaks(target, outdir, cfg):
    kind, value = target.split(":", 1)
    out = str(Path(outdir) / "gitleaks.json")
    mode = "git" if kind == "repo" and (Path(value) / ".git").exists() else "dir"
    return (["gitleaks", mode, value, "--redact", "--no-banner", "--exit-code", "0", "--report-format", "json",
             "--report-path", out], out)


def parse_gitleaks(text, target):
    out = []
    for r in _json(text) or []:
        out.append(F("gitleaks", target, r.get("Description") or r.get("RuleID"), rule=r.get("RuleID", ""), category="secret",
                     file=r.get("File", ""), line=r.get("StartLine"), commit=r.get("Commit", ""), severity="high",
                     confidence="medium", cwe="CWE-798", description=f"Secret matching rule {r.get('RuleID')}",
                     evidence=f"{r.get('File')}:{r.get('StartLine')} {r.get('Match', '')}".replace(r.get("Secret") or "\0", "[REDACTED]"),
                     recommendation="Revoke and rotate the secret, then purge it from history (git filter-repo) and add it to .gitleaksignore only if it is a false positive."))
    return out


# ================================================================== trufflehog
def build_trufflehog(target, outdir, cfg):
    kind, value = target.split(":", 1)
    verify = [] if cfg.get("trufflehog_verify") else ["--no-verification"]
    if kind == "repo" and (Path(value) / ".git").exists():
        return (["trufflehog", "git", f"file://{value}", "--json", "--no-update", *verify], None)
    return (["trufflehog", "filesystem", value, "--json", "--no-update", *verify], None)


def parse_trufflehog(text, target):
    out = []
    for r in _jsonl(text):
        data = (r.get("SourceMetadata") or {}).get("Data") or {}
        meta = data.get("Git") or data.get("Filesystem") or {}
        verified = r.get("Verified")
        out.append(F("trufflehog", target, f"{r.get('DetectorName', 'Secret')} secret", rule=str(r.get("DetectorName", "")),
                     category="secret", file=meta.get("file", ""), line=meta.get("line"), commit=meta.get("commit", ""),
                     severity="critical" if verified else "high", confidence="high" if verified else "medium", cwe="CWE-798",
                     description=f"{r.get('DetectorName')} credential ({'verified live' if verified else 'not verified'})",
                     evidence=f"{meta.get('file', '')}:{meta.get('line', '')} {r.get('Redacted', '')}",
                     recommendation="Revoke and rotate the credential, then purge it from history."))
    return out


# =========================================================== semgrep/opengrep
def build_semgrep(binary):
    def build(target, outdir, cfg):
        value = target.split(":", 1)[1]
        argv = [binary, "scan", "--json", "--quiet", "--config", cfg.get("semgrep_config", "auto"), value]
        if binary == "semgrep":
            argv.insert(2, "--metrics=off")
        return (argv, None)
    return build


def parse_semgrep(tool):
    def parse(text, target):
        out = []
        for r in _json(text).get("results") or []:
            ex = r.get("extra") or {}
            md = ex.get("metadata") or {}
            out.append(F(tool, target, md.get("shortlink") and ex.get("message", "")[:120] or r.get("check_id", "").split(".")[-1],
                         rule=r.get("check_id", ""), category="code", file=r.get("path", ""), line=(r.get("start") or {}).get("line"),
                         description=ex.get("message", ""), severity=ex.get("severity"), cwe=_cwe(md.get("cwe")),
                         confidence=(md.get("confidence") or "medium").lower(), evidence=ex.get("lines", "")[:500],
                         recommendation=ex.get("fix") or "Apply the fix described by the rule.", references=(md.get("references") or [])[:5],
                         key=f"sast:{r.get('check_id')}:{r.get('path')}:{(ex.get('lines') or '').strip()[:200]}"))
        return out
    return parse


# ================================================================ osv-scanner
def build_osv(target, outdir, cfg):
    value = target.split(":", 1)[1]
    argv = ["osv-scanner", "scan", "source", "-r", value, "--format", "json"]
    if cfg.get("osv_offline"):
        argv += ["--offline-vulnerabilities", "--download-offline-databases"]
    return (argv, None)


def parse_osv(text, target):
    out = []
    for res in _json(text).get("results") or []:
        src = (res.get("source") or {}).get("path", "")
        for p in res.get("packages") or []:
            pkg = p.get("package") or {}
            groups = {tuple(g.get("ids") or []): g for g in p.get("groups") or []}
            for v in p.get("vulnerabilities") or []:
                cve = _first_cve(v.get("id"), v.get("aliases"))
                score = None
                for g, info in groups.items():
                    if v.get("id") in g and info.get("max_severity"):
                        try:
                            score = float(info["max_severity"])
                        except ValueError:
                            pass
                if score is None:
                    for s in v.get("severity") or []:
                        if str(s.get("type", "")).startswith("CVSS_V3"):
                            score = _cvss_from_vector(s.get("score", ""))
                dbs = v.get("database_specific") or {}
                out.append(F("osv-scanner", target, f"{cve or v.get('id')} in {pkg.get('name')}", rule=v.get("id", ""),
                             category="dependency", description=v.get("summary") or v.get("details", "")[:1000],
                             package=pkg.get("name", ""), package_version=pkg.get("version", ""), file=src, cve=cve,
                             cwe=_cwe(dbs.get("cwe_ids")), cvss=score, severity=dbs.get("severity") or None, confidence="high",
                             recommendation=f"Upgrade {pkg.get('name')} ({pkg.get('ecosystem')}) to a fixed version.",
                             evidence=f"{pkg.get('name')} {pkg.get('version')} in {src}",
                             references=[r.get("url") for r in (v.get("references") or [])[:5] if r.get("url")]))
    return out


# ===================================================================== checkov
def build_checkov(target, outdir, cfg):
    value = target.split(":", 1)[1]
    return (["checkov", "-d", value, "-o", "json", "--quiet", "--compact", "--skip-download"], None)


def parse_checkov(text, target):
    data = _json(text)
    blocks = data if isinstance(data, list) else [data]
    out = []
    for b in blocks:
        for c in ((b.get("results") or {}).get("failed_checks") or []):
            rng = c.get("file_line_range") or [None]
            out.append(F("checkov", target, c.get("check_name") or c.get("check_id"), rule=c.get("check_id", ""), category="iac",
                         file=c.get("file_path", ""), line=rng[0], severity=c.get("severity") or "medium",
                         description=f"{c.get('check_name')} ({b.get('check_type', '')})", evidence=f"resource {c.get('resource', '')}",
                         recommendation=f"See {c['guideline']}" if c.get("guideline") else "Fix the resource configuration.",
                         references=[c["guideline"]] if c.get("guideline") else []))
    return out


# ======================================================================== kics
def build_kics(target, outdir, cfg):
    value = target.split(":", 1)[1]
    return (["kics", "scan", "-p", value, "-o", str(outdir), "--report-formats", "json", "--disable-telemetry",
             "--no-progress", "--ignore-on-exit", "results"], str(Path(outdir) / "results.json"))


def parse_kics(text, target):
    out = []
    for q in _json(text).get("queries") or []:
        for f in q.get("files") or []:
            out.append(F("kics", target, q.get("query_name", ""), rule=q.get("query_id", ""), category="iac",
                         file=f.get("file_name", ""), line=f.get("line"), severity=q.get("severity"), cwe=_cwe(q.get("cwe")),
                         description=q.get("description", ""),
                         evidence=f"expected {f.get('expected_value', '')}; actual {f.get('actual_value', '')}",
                         recommendation=f.get("expected_value") or "Fix the resource configuration.",
                         references=[q["query_url"]] if q.get("query_url") else []))
    return out


# ======================================================================== nmap
def build_nmap(target, outdir, cfg):
    host = target.split(":", 1)[1]
    ports = cfg.get("nmap_ports", "--top-ports=1000")
    return (["nmap", "-sT", "-Pn", "-sV", "--version-light", ports, "-T3", "--max-rate", str(cfg.get("rate_limit", 100)),
             "--max-retries", "2", "--host-timeout", "15m", "-oX", "-", host], None)


def parse_nmap(text, target):
    root = _xml(text)
    expected = {"22", "80", "443"}
    out = []
    for h in root.iter("host"):
        addr = (h.find("address").get("addr") if h.find("address") is not None else "")
        for p in h.iter("port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = p.find("service")
            name = svc.get("name", "") if svc is not None else ""
            product = " ".join(x for x in ((svc.get("product") if svc is not None else ""), (svc.get("version") if svc is not None else "")) if x)
            pid = p.get("portid")
            out.append(F("nmap", target, f"Open port {pid}/{p.get('protocol')} ({name or 'unknown'})", rule=f"open-port:{p.get('protocol')}/{pid}",
                         category="network", asset_type="host", severity="info" if pid in expected else "low", confidence="high",
                         description=f"{addr} exposes {pid}/{p.get('protocol')} {name} {product}".strip(),
                         evidence=f"{addr}:{pid} state=open service={name} {product}".strip(),
                         recommendation="Close the port or restrict it with the firewall if it does not need to be public." if pid not in expected else "Expected public port; keep the service patched."))
    return out


# ====================================================================== nuclei
def build_nuclei(target, outdir, cfg):
    url = target.split(":", 1)[1]
    return (["nuclei", "-u", url, "-jsonl", "-silent", "-disable-update-check", "-no-color",
             "-severity", cfg.get("nuclei_severity", "low,medium,high,critical"),
             "-exclude-tags", "dos,fuzz,intrusive,brute-force,bruteforce,default-login",
             "-rate-limit", str(cfg.get("rate_limit", 50)), "-c", "10", "-timeout", "10"], None)


def parse_nuclei(text, target):
    out = []
    for r in _jsonl(text):
        info = r.get("info") or {}
        cls = info.get("classification") or {}
        out.append(F("nuclei", target, info.get("name") or r.get("template-id"), rule=r.get("template-id", ""), category="api",
                     asset_type="api", description=info.get("description", ""), severity=info.get("severity"),
                     cve=_first_cve(cls.get("cve-id")), cwe=_cwe(cls.get("cwe-id")), cvss=cls.get("cvss-score"),
                     epss=cls.get("epss-score"), confidence="medium",
                     evidence=f"{r.get('matched-at', '')} {', '.join(r.get('extracted-results') or [])[:300]}",
                     recommendation=info.get("remediation") or "Review the matched endpoint and apply vendor guidance.",
                     references=(info.get("reference") or [])[:5] if isinstance(info.get("reference"), list) else [],
                     key=f"nuclei:{r.get('template-id')}:{r.get('matched-at') or r.get('host')}:{r.get('matcher-name', '')}"))
    return out


# =================================================================== ssh-audit
def build_sshaudit(target, outdir, cfg):
    return (["ssh-audit", "-j", target.split(":", 1)[1]], None)


def parse_sshaudit(text, target):
    data = _json(text)
    out = []
    for c in data.get("cves") or []:
        out.append(F("ssh-audit", target, f"{c.get('name')} in SSH server", rule=c.get("name", ""), category="network",
                     cve=_first_cve(c.get("name")), cvss=c.get("cvssv2"), description=c.get("description", ""),
                     severity=norm_severity(None, c.get("cvssv2")), confidence="medium",
                     evidence=f"banner {((data.get('banner') or {}).get('raw') or '')}",
                     recommendation="Upgrade the SSH server."))
    for group in ("kex", "key", "enc", "mac"):
        for alg in data.get(group) or []:
            notes = alg.get("notes") or {}
            for level, sev in (("fail", "high"), ("warn", "medium")):
                for note in notes.get(level) or []:
                    out.append(F("ssh-audit", target, f"Weak SSH {group}: {alg.get('algorithm')}", rule=f"{group}:{alg.get('algorithm')}:{level}",
                                 category="network", severity=sev, confidence="high", description=note, evidence=f"{group} {alg.get('algorithm')}: {note}",
                                 recommendation=f"Remove {alg.get('algorithm')} from the sshd {group} configuration."))
    return out


# ==================================================================== testssl
def build_testssl(binary):
    def build(target, outdir, cfg):
        out = str(Path(outdir) / "testssl.json")
        return ([binary, "--jsonfile", out, "--quiet", "--warnings", "off", "--color", "0", "--severity", "LOW",
                 target.split(":", 1)[1]], out)
    return build


def parse_testssl(text, target):
    data = _json(text)
    items = data if isinstance(data, list) else [x for s in data.get("scanResult", []) for k, v in s.items() if isinstance(v, list) for x in v]
    out = []
    for r in items:
        sev = str(r.get("severity", "")).upper()
        if sev not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            continue
        out.append(F("testssl", target, f"TLS: {r.get('id')}", rule=r.get("id", ""), category="tls", severity=sev.lower(),
                     cve=_first_cve(str(r.get("cve", "")).split()), cwe=_cwe(r.get("cwe")), confidence="high",
                     description=r.get("finding", ""), evidence=f"{r.get('ip', '')}:{r.get('port', '')} {r.get('finding', '')}",
                     recommendation="Disable the weak protocol/cipher or fix the certificate as reported."))
    return out


# ===================================================================== sslyze
def build_sslyze(target, outdir, cfg):
    return (["sslyze", "--json_out=-", target.split(":", 1)[1]], None)


def parse_sslyze(text, target):
    out = []
    for s in _json(text).get("server_scan_results") or []:
        host = ((s.get("server_location") or {}).get("hostname")) or target
        res = s.get("scan_result") or {}

        def accepted(key):
            return (((res.get(key) or {}).get("result") or {}).get("accepted_cipher_suites") or [])
        for key, label, sev in (("ssl_2_0_cipher_suites", "SSL 2.0", "high"), ("ssl_3_0_cipher_suites", "SSL 3.0", "high"),
                                ("tls_1_0_cipher_suites", "TLS 1.0", "medium"), ("tls_1_1_cipher_suites", "TLS 1.1", "medium")):
            if accepted(key):
                out.append(F("sslyze", target, f"{label} enabled", rule=key, category="tls", severity=sev, confidence="high",
                             evidence=f"{host}: {len(accepted(key))} {label} cipher suites accepted",
                             recommendation=f"Disable {label} on the server."))
        hb = ((res.get("heartbleed") or {}).get("result") or {})
        if hb.get("is_vulnerable_to_heartbleed"):
            out.append(F("sslyze", target, "Heartbleed", rule="heartbleed", category="tls", severity="critical", cve="CVE-2014-0160",
                         evidence=host, recommendation="Upgrade OpenSSL and rotate keys."))
        cert = ((res.get("certificate_info") or {}).get("result") or {})
        for dep in cert.get("certificate_deployments") or []:
            if dep.get("leaf_certificate_subject_matches_hostname") is False:
                out.append(F("sslyze", target, "Certificate does not match hostname", rule="cert-hostname", category="tls",
                             severity="high", evidence=host, recommendation="Issue a certificate for this hostname."))
            if any(not (p.get("was_validation_successful") or p.get("verified_certificate_chain")) for p in dep.get("path_validation_results") or []):
                out.append(F("sslyze", target, "Certificate chain not trusted", rule="cert-trust", category="tls", severity="high",
                             evidence=host, recommendation="Serve the full chain from a trusted CA."))
    return out


# ====================================================================== lynis
def build_lynis(target, outdir, cfg):
    rep = str(Path(outdir) / "lynis-report.dat")
    return (["lynis", "audit", "system", "--quick", "--no-colors", "--report-file", rep, "--logfile", str(Path(outdir) / "lynis.log")], rep)


def parse_lynis(text, target):
    out = []
    for line in (text or "").splitlines():
        for kind, sev in (("warning[]=", "medium"), ("suggestion[]=", "low")):
            if line.startswith(kind):
                parts = (line[len(kind):].split("|") + ["", "", "", ""])[:4]
                test, msg, details, solution = parts
                out.append(F("lynis", target, msg or test, rule=test, category="infrastructure", severity=sev, confidence="medium",
                             description=f"Lynis {kind[:-3]} {test}", evidence=" ".join(x for x in (details, msg) if x and x != "-"),
                             recommendation=solution if solution and solution != "-" else f"See https://cisofy.com/lynis/controls/{test}/",
                             references=[f"https://cisofy.com/lynis/controls/{test}/"]))
    return out


# ==================================================================== openscap
def build_openscap(target, outdir, cfg):
    ds, profile = cfg.get("openscap_datastream"), cfg.get("openscap_profile")
    if not ds or not profile:
        raise ValueError("Set openscap_datastream and openscap_profile in the scan config")
    res = str(Path(outdir) / "oscap-results.xml")
    return (["oscap", "xccdf", "eval", "--profile", profile, "--results", res, ds], res)


def parse_openscap(text, target):
    root = _xml(text)
    ns = re.match(r"\{.*\}", root.tag)
    ns = ns.group(0) if ns else ""
    rules = {}
    for r in root.iter(f"{ns}Rule"):
        t = r.find(f"{ns}title")
        d = r.find(f"{ns}description")
        rules[r.get("id")] = ((t.text or "") if t is not None else r.get("id"), "".join(d.itertext())[:1500] if d is not None else "", r.get("severity"))
    out = []
    for rr in root.iter(f"{ns}rule-result"):
        res = rr.find(f"{ns}result")
        if res is None or res.text not in ("fail", "error"):
            continue
        title, desc, sev = rules.get(rr.get("idref"), (rr.get("idref"), "", rr.get("severity")))
        out.append(F("openscap", target, title, rule=rr.get("idref", ""), category="infrastructure", severity=rr.get("severity") or sev,
                     confidence="high", description=desc, evidence=f"{rr.get('idref')}: {res.text}",
                     recommendation="Apply the remediation for this rule from the SCAP guide."))
    return out


# ================================================================ docker-bench
def build_dockerbench(target, outdir, cfg):
    log = str(Path(outdir) / "docker-bench")
    return (["docker-bench-security.sh", "-l", log, "-b"], log + ".json")


def parse_dockerbench(text, target):
    out = []
    for sec in _json(text).get("tests") or []:
        for r in sec.get("results") or []:
            if r.get("result") != "WARN":
                continue
            out.append(F("docker-bench", target, r.get("desc", ""), rule=f"cis-docker:{r.get('id')}", category="container",
                         severity="medium", confidence="high", description=f"CIS Docker {r.get('id')} — {sec.get('desc', '')}",
                         evidence=(r.get("details") or "") + (" " + ", ".join(r.get("items") or []) if r.get("items") else ""),
                         recommendation=r.get("remediation") or "See the CIS Docker Benchmark."))
    return out


# ====================================================================== cosign
def build_cosign(target, outdir, cfg):
    image = target.split(":", 1)[1]
    if cfg.get("cosign_key"):
        return (["cosign", "verify", "--key", cfg["cosign_key"], image], None)
    ident, issuer = cfg.get("cosign_identity"), cfg.get("cosign_issuer")
    if not ident or not issuer:
        raise ValueError("Set cosign_key, or cosign_identity and cosign_issuer, in the scan config")
    return (["cosign", "verify", "--certificate-identity-regexp", ident, "--certificate-oidc-issuer", issuer, image], None)


def parse_cosign(text, target, returncode=0):
    if returncode == 0:
        return []
    return [F("cosign", target, "Image signature not verified", rule="cosign-verify", category="supplychain", asset_type="image",
              severity="high", confidence="high", description="cosign could not verify a valid signature for this image.",
              evidence=text[-1000:], recommendation="Sign the image in CI (cosign sign) and deploy only verified images.")]


# ====================================================================== imports
def parse_zap(text, target):
    out = []
    risk = {"0": "info", "1": "low", "2": "medium", "3": "high"}
    conf = {"0": "low", "1": "low", "2": "medium", "3": "high", "4": "high"}
    strip = lambda s: re.sub(r"<[^>]+>", " ", s or "").strip()
    for site in _json(text).get("site") or []:
        for a in site.get("alerts") or []:
            inst = a.get("instances") or []
            if a.get("confidence") == "0":
                continue
            out.append(F("zap", target, a.get("alert") or a.get("name"), rule=f"zap:{a.get('pluginid')}", category="api", asset_type="api",
                         severity=risk.get(str(a.get("riskcode")), "info"), confidence=conf.get(str(a.get("confidence")), "medium"),
                         cwe=_cwe(a.get("cweid")) if str(a.get("cweid", "-1")) not in ("-1", "0") else "",
                         description=strip(a.get("desc")), recommendation=strip(a.get("solution")),
                         evidence="; ".join(f"{i.get('method', '')} {i.get('uri', '')} {i.get('evidence', '')}".strip() for i in inst[:5]),
                         references=re.findall(r"https?://[^\s<\"]+", a.get("reference") or "")[:5],
                         key=f"zap:{a.get('pluginid')}:{site.get('@name')}"))
    return out


def parse_openvas(text, target):
    root = _xml(text)
    out = []
    for r in root.iter("result"):
        nvt = r.find("nvt")
        if nvt is None:
            continue
        sev_score = r.findtext("severity") or nvt.findtext("cvss_base")
        try:
            score = float(sev_score)
        except (TypeError, ValueError):
            score = None
        if score is not None and score <= 0:
            continue
        refs = nvt.find("refs")
        cves = [x.get("id") for x in refs.iter("ref") if x.get("type") == "cve"] if refs is not None else []
        tags = dict(p.split("=", 1) for p in (nvt.findtext("tags") or "").split("|") if "=" in p)
        host = (r.findtext("host") or "").strip()
        out.append(F("openvas", target, nvt.findtext("name") or r.findtext("name"), rule=f"openvas:{nvt.get('oid')}:{r.findtext('port')}",
                     category="network", cve=_first_cve(cves), cvss=score, severity=r.findtext("threat") if score is None else None,
                     confidence="high" if int(r.findtext("qod/value") or 70) >= 70 else "medium",
                     description=tags.get("summary", "") or (r.findtext("description") or "")[:1500],
                     evidence=f"{host} {r.findtext('port')} {(r.findtext('description') or '')[:500]}",
                     recommendation=nvt.findtext("solution") or tags.get("solution", "")))
    return out


def parse_falco(text, target):
    sev = {"emergency": "critical", "alert": "critical", "critical": "critical", "error": "high", "warning": "medium",
           "notice": "low", "informational": "info", "debug": "info"}
    out = []
    for r in _jsonl(text):
        fields = r.get("output_fields") or {}
        where = fields.get("container.name") or fields.get("k8s.pod.name") or r.get("hostname") or ""
        out.append(F("falco", target, r.get("rule", "Falco alert"), rule=f"falco:{r.get('rule')}", category="runtime",
                     severity=sev.get(str(r.get("priority", "")).lower(), "medium"), confidence="medium",
                     description=r.get("output", ""), evidence=f"{r.get('time', '')} {where} {fields.get('proc.cmdline', '')}",
                     recommendation="Investigate the process and container; tune the rule if this is expected behaviour.",
                     key=f"falco:{r.get('rule')}:{where}"))
    return out


def parse_wazuh(text, target, min_level=7):
    out = []
    for r in _jsonl(text):
        rule = r.get("rule") or {}
        level = int(rule.get("level") or 0)
        if level < min_level:
            continue
        agent = (r.get("agent") or {}).get("name", "")
        out.append(F("wazuh", target, rule.get("description", "Wazuh alert"), rule=f"wazuh:{rule.get('id')}", category="runtime",
                     severity="critical" if level >= 14 else "high" if level >= 12 else "medium", confidence="medium",
                     description=f"Rule {rule.get('id')} level {level} on agent {agent}",
                     evidence=(r.get("full_log") or "")[:800], recommendation="Investigate on the Wazuh dashboard.",
                     key=f"wazuh:{rule.get('id')}:{agent}"))
    return out


def parse_securecodebox(text, target):
    out = []
    for r in _json(text) or []:
        out.append(F("securecodebox", target, r.get("name", "Finding"), rule=f"scb:{r.get('category')}:{r.get('name')}",
                     category=str(r.get("category", "other")).lower().replace(" ", "-"), severity=r.get("severity"),
                     description=r.get("description", ""), evidence=f"{r.get('location', '')} {json.dumps(r.get('attributes') or {})[:500]}",
                     recommendation=r.get("mitigation") or "Review the finding.", key=f"scb:{r.get('category')}:{r.get('name')}:{r.get('location')}"))
    return out


def parse_sarif(tool):
    """Generic SARIF 2.1.0 importer (CodeQL, Semgrep, Trivy, … can all write SARIF)."""
    def parse(text, target):
        out = []
        for run in _json(text).get("runs") or []:
            name = ((run.get("tool") or {}).get("driver") or {}).get("name") or tool
            rules = {r.get("id"): r for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []}
            for res in run.get("results") or []:
                rule = rules.get(res.get("ruleId"), {})
                loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
                props = rule.get("properties") or {}
                level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
                score = props.get("security-severity")
                out.append(F(tool, target, (rule.get("shortDescription") or {}).get("text") or res.get("ruleId", ""),
                             rule=res.get("ruleId", ""), category="code", file=(loc.get("artifactLocation") or {}).get("uri", ""),
                             line=(loc.get("region") or {}).get("startLine"), cvss=score, severity=norm_severity(level, score),
                             description=(res.get("message") or {}).get("text", ""), evidence=f"reported by {name}",
                             cwe=_cwe([t for t in props.get("tags", []) if "cwe" in str(t).lower()]),
                             recommendation=(rule.get("help") or {}).get("text", "") or "See the rule documentation."))
        return out
    return parse


ADAPTERS = {
    "trivy": Adapter("trivy", "Infrastructure", build_trivy, parse_trivy),
    "grype": Adapter("grype", "Infrastructure", build_grype, parse_grype),
    "gitleaks": Adapter("gitleaks", "Git", build_gitleaks, parse_gitleaks, input_kind="file"),
    "trufflehog": Adapter("trufflehog", "Git", build_trufflehog, parse_trufflehog, ok_codes=(0, 183)),
    "opengrep": Adapter("opengrep", "Git", build_semgrep("opengrep"), parse_semgrep("opengrep"), ok_codes=(0, 1)),
    "semgrep": Adapter("semgrep", "Git", build_semgrep("semgrep"), parse_semgrep("semgrep"), ok_codes=(0, 1)),
    "osv-scanner": Adapter("osv-scanner", "Git", build_osv, parse_osv, ok_codes=(0, 1, 128)),
    "checkov": Adapter("checkov", "Infrastructure", build_checkov, parse_checkov, ok_codes=(0, 1)),
    "kics": Adapter("kics", "Infrastructure", build_kics, parse_kics, input_kind="file", ok_codes=(0, 20, 30, 40, 50, 60)),
    "nmap": Adapter("nmap", "Network", build_nmap, parse_nmap),
    "nuclei": Adapter("nuclei", "API", build_nuclei, parse_nuclei),
    "ssh-audit": Adapter("ssh-audit", "Network", build_sshaudit, parse_sshaudit, ok_codes=(0, 1, 2, 3)),
    "testssl": Adapter("testssl", "Network", build_testssl("testssl.sh"), parse_testssl, input_kind="file", ok_codes=tuple(range(0, 256))),
    "sslyze": Adapter("sslyze", "Network", build_sslyze, parse_sslyze, ok_codes=(0, 1)),
    "lynis": Adapter("lynis", "Infrastructure", build_lynis, parse_lynis, input_kind="file", ok_codes=(0, 1)),
    "openscap": Adapter("openscap", "Infrastructure", build_openscap, parse_openscap, input_kind="file", ok_codes=(0, 2)),
    "docker-bench": Adapter("docker-bench", "Infrastructure", build_dockerbench, parse_dockerbench, input_kind="file"),
    "cosign": Adapter("cosign", "Infrastructure", build_cosign, parse_cosign, ok_codes=tuple(range(0, 256))),
}
IMPORTERS = {"zap": parse_zap, "openvas": parse_openvas, "falco": parse_falco, "wazuh": parse_wazuh,
             "securecodebox": parse_securecodebox, "sarif": parse_sarif("sarif"),
             **{k: a.parse for k, a in ADAPTERS.items() if k != "cosign"}}
