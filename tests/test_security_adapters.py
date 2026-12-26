import json
import os
import stat
import time
import pytest
from fahimos.security import adapters as A
from fahimos.security import runner as R
from fahimos.security import lifecycle as L
from fahimos.security.store import SecurityStore

TRIVY = {"Results": [{"Target": "package-lock.json", "Vulnerabilities": [
    {"VulnerabilityID": "CVE-2024-1111", "PkgName": "lodash", "InstalledVersion": "4.17.0", "FixedVersion": "4.17.21",
     "Severity": "HIGH", "Title": "Prototype pollution", "CweIDs": ["CWE-1321"], "CVSS": {"nvd": {"V3Score": 7.4}}}],
    "Secrets": [{"RuleID": "aws-access-key-id", "Category": "AWS", "Severity": "CRITICAL", "Title": "AWS Access Key", "StartLine": 3,
                 "Match": "key = AKIAABCDEFGHIJKLMNOP"}],
    "Misconfigurations": [{"ID": "DS002", "AVDID": "AVD-DS-0002", "Title": "Image user should not be root", "Severity": "HIGH",
                           "Status": "FAIL", "Resolution": "Add USER", "CauseMetadata": {"StartLine": 1}}]}]}
GRYPE = {"matches": [{"vulnerability": {"id": "GHSA-xxxx", "severity": "High", "fix": {"versions": ["4.17.21"]}},
                      "relatedVulnerabilities": [{"id": "CVE-2024-1111", "cvss": [{"metrics": {"baseScore": 7.4}}]}],
                      "artifact": {"name": "lodash", "version": "4.17.0", "type": "npm", "locations": [{"path": "/package-lock.json"}]}}]}
GITLEAKS = [{"Description": "AWS Access Key", "StartLine": 3, "File": "config.py", "Commit": "abc123", "RuleID": "aws-access-token",
             "Match": "AKIA[REDACTED]", "Secret": "REDACTED"}]
TRUFFLE = json.dumps({"SourceMetadata": {"Data": {"Git": {"commit": "abc123", "file": "config.py", "line": 3}}},
                      "DetectorName": "AWS", "Verified": False, "Redacted": "AKIA..."})
SEMGREP = {"results": [{"check_id": "python.lang.security.eval", "path": "app.py", "start": {"line": 10},
                        "extra": {"message": "Use of eval", "severity": "ERROR", "lines": "eval(x)",
                                  "metadata": {"cwe": ["CWE-95: Eval Injection"], "confidence": "HIGH"}}}]}
OSV = {"results": [{"source": {"path": "/app/package-lock.json"}, "packages": [{"package": {"name": "lodash", "version": "4.17.0", "ecosystem": "npm"},
       "vulnerabilities": [{"id": "GHSA-xxxx", "aliases": ["CVE-2024-1111"], "summary": "Prototype pollution",
                            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}],
       "groups": [{"ids": ["GHSA-xxxx", "CVE-2024-1111"], "max_severity": "7.4"}]}]}]}
CHECKOV = [{"check_type": "dockerfile", "results": {"failed_checks": [{"check_id": "CKV_DOCKER_3", "check_name": "Ensure a user is created",
            "file_path": "/Dockerfile", "file_line_range": [1, 9], "resource": "Dockerfile.", "guideline": "https://docs.example/ckv3"}]}}]
KICS = {"queries": [{"query_name": "Missing User", "query_id": "q1", "severity": "HIGH", "cwe": "250",
                     "files": [{"file_name": "Dockerfile", "line": 1, "expected_value": "USER set", "actual_value": "none"}]}]}
NMAP = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
<port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/></port>
<port protocol="tcp" portid="25"><state state="closed"/></port></ports></host></nmaprun>"""
NUCLEI = json.dumps({"template-id": "git-config", "info": {"name": "Git config exposure", "severity": "medium",
                    "classification": {"cwe-id": ["cwe-200"], "cvss-score": 5.3}}, "matched-at": "https://x.test/.git/config"})
SSHAUDIT = {"banner": {"raw": "SSH-2.0-OpenSSH_7.4"}, "cves": [{"name": "CVE-2018-15473", "cvssv2": 5.3, "description": "user enum"}],
            "enc": [{"algorithm": "aes128-cbc", "notes": {"warn": ["using weak cipher mode"]}}],
            "kex": [{"algorithm": "diffie-hellman-group1-sha1", "notes": {"fail": ["using broken SHA-1 hash algorithm"]}}]}
TESTSSL = [{"id": "TLS1", "ip": "x/1.2.3.4", "port": "443", "severity": "LOW", "finding": "offered (deprecated)"},
           {"id": "heartbleed", "severity": "OK", "finding": "not vulnerable", "cve": "CVE-2014-0160"},
           {"id": "BEAST", "severity": "MEDIUM", "finding": "VULNERABLE", "cve": "CVE-2011-3389", "cwe": "CWE-20"}]
LYNIS = "warning[]=SSH-7408|Root login allowed|-|Set PermitRootLogin no|\nsuggestion[]=AUTH-9230|Configure password hashing rounds|-|-|\nfoo=bar\n"
OSCAP = """<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2"><Rule id="r1" severity="high"><title>Disable root SSH</title></Rule>
<TestResult><rule-result idref="r1" severity="high"><result>fail</result></rule-result>
<rule-result idref="r2" severity="low"><result>pass</result></rule-result></TestResult></Benchmark>"""
DOCKERBENCH = {"tests": [{"desc": "Host", "results": [{"id": "1.1.1", "desc": "Separate partition", "result": "WARN", "remediation": "Use LVM"},
                                                       {"id": "1.1.2", "desc": "x", "result": "PASS"}]}]}
ZAP = {"site": [{"@name": "https://x.test", "alerts": [{"pluginid": "10038", "alert": "CSP Header Not Set", "riskcode": "2", "confidence": "3",
        "desc": "<p>No CSP</p>", "solution": "<p>Set CSP</p>", "cweid": "693", "instances": [{"uri": "https://x.test/", "method": "GET"}]}]}]}
OPENVAS = """<report><results><result id="1"><name>OpenSSH outdated</name><host>10.0.0.5</host><port>22/tcp</port>
<nvt oid="1.3.6.1"><name>OpenSSH outdated</name><cvss_base>7.5</cvss_base><tags>summary=Old OpenSSH|solution=Update</tags>
<refs><ref type="cve" id="CVE-2023-38408"/></refs></nvt><threat>High</threat><severity>7.5</severity><qod><value>80</value></qod></result>
<result id="2"><nvt oid="x"><name>Log</name></nvt><severity>0.0</severity></result></results></report>"""
FALCO = json.dumps({"rule": "Terminal shell in container", "priority": "Notice", "output": "shell spawned",
                    "output_fields": {"container.name": "web", "proc.cmdline": "bash"}})
WAZUH = "\n".join(json.dumps(x) for x in [{"rule": {"level": 10, "id": "5712", "description": "SSH brute force"}, "agent": {"name": "web1"}},
                                         {"rule": {"level": 3, "id": "1", "description": "noise"}}])
SARIF = {"runs": [{"tool": {"driver": {"name": "CodeQL", "rules": [{"id": "js/xss", "shortDescription": {"text": "XSS"},
         "properties": {"security-severity": "6.1", "tags": ["external/cwe/cwe-079"]}}]}},
         "results": [{"ruleId": "js/xss", "message": {"text": "Reflected XSS"},
                      "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.js"}, "region": {"startLine": 4}}}]}]}]}


def test_every_parser():
    t = "repo:/app"
    tr = A.parse_trivy(json.dumps(TRIVY), t)
    assert {f["category"] for f in tr} == {"dependency", "secret", "iac"}
    assert tr[0]["cve"] == "CVE-2024-1111" and tr[0]["cvss"] == 7.4 and "4.17.21" in tr[0]["recommendation"]
    assert A.parse_grype(json.dumps(GRYPE), t)[0]["cve"] == "CVE-2024-1111"
    assert A.parse_gitleaks(json.dumps(GITLEAKS), t)[0]["commit"] == "abc123"
    assert A.parse_trufflehog(TRUFFLE, t)[0]["line"] == 3
    sg = A.parse_semgrep("opengrep")(json.dumps(SEMGREP), t)[0]
    assert sg["cwe"] == "CWE-95" and sg["line"] == 10 and sg["severity"] == "ERROR"
    osv = A.parse_osv(json.dumps(OSV), t)[0]
    assert osv["cve"] == "CVE-2024-1111" and osv["cvss"] == 7.4
    assert A.parse_checkov(json.dumps(CHECKOV), t)[0]["line"] == 1
    assert A.parse_kics(json.dumps(KICS), t)[0]["cwe"] == "CWE-250"
    nm = A.parse_nmap(NMAP, "host:10.0.0.5")
    assert [f["rule"] for f in nm] == ["open-port:tcp/22", "open-port:tcp/6379"] and nm[1]["severity"] == "low"
    nu = A.parse_nuclei(NUCLEI, "url:https://x.test")[0]
    assert nu["cwe"] == "CWE-200" and nu["cvss"] == 5.3
    sa = A.parse_sshaudit(json.dumps(SSHAUDIT), "host:x")
    assert {f["severity"] for f in sa} >= {"high", "medium"} and any(f["cve"] == "CVE-2018-15473" for f in sa)
    ts = A.parse_testssl(json.dumps(TESTSSL), "host:x:443")
    assert len(ts) == 2 and ts[1]["cve"] == "CVE-2011-3389"
    ly = A.parse_lynis(LYNIS, "local:x")
    assert [f["severity"] for f in ly] == ["medium", "low"] and ly[0]["recommendation"] == "Set PermitRootLogin no"
    assert A.parse_openscap(OSCAP, "local:x")[0]["title"] == "Disable root SSH"
    assert len(A.parse_dockerbench(json.dumps(DOCKERBENCH), "local:x")) == 1
    z = A.parse_zap(json.dumps(ZAP), "url:https://x.test")[0]
    assert z["severity"] == "medium" and z["cwe"] == "CWE-693" and "<p>" not in z["description"]
    ov = A.parse_openvas(OPENVAS, "host:10.0.0.5")
    assert len(ov) == 1 and ov[0]["cve"] == "CVE-2023-38408"
    assert A.parse_falco(FALCO, "local:x")[0]["severity"] == "low"
    assert len(A.parse_wazuh(WAZUH, "local:x")) == 1
    sf = A.parse_sarif("codeql")(json.dumps(SARIF), t)[0]
    assert sf["cwe"] == "CWE-79" and sf["line"] == 4
    with pytest.raises(ValueError):
        A.parse_nmap('<!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>', "host:x")   # entity expansion refused


def test_scope_rules(tmp_path):
    (tmp_path / "app").mkdir()
    scope = {**R.DEFAULT_SCOPE, "hosts": ["10.0.0.0/24", "example.org", "*.corp.test"], "urls": ["https://api.example.org/v1"],
             "repos": [str(tmp_path / "app")], "images": ["nginx"]}
    R.check_scope("nmap", "host:10.0.0.7", scope)
    R.check_scope("nmap", "host:a.corp.test", scope)
    R.check_scope("nuclei", "url:https://api.example.org/v1/users", scope)
    R.check_scope("gitleaks", f"repo:{tmp_path / 'app'}", scope)
    R.check_scope("trivy", "image:nginx:1.27", scope)
    R.check_scope("fahimos", "local:me", scope)
    for tool, target in (("nmap", "host:10.0.1.7"), ("nmap", "host:evil.org"), ("nuclei", "url:https://other.example.com"),
                         ("gitleaks", "repo:/etc"), ("gitleaks", f"repo:{tmp_path / 'app'}/../.."), ("trivy", "image:redis:7"),
                         ("nmap", "url:https://api.example.org"), ("nuclei", "url:file:///etc/passwd")):
        with pytest.raises(R.OutOfScope):
            R.check_scope(tool, target, scope)


def test_isolated_worker_timeout_and_env(tmp_path):
    code, out, _ = R.run_isolated(["/bin/sh", "-c", "echo $HOME; env | wc -l"], timeout=10)
    assert code == 0 and "worker-home" in out
    t0 = time.monotonic()
    with pytest.raises(TimeoutError):
        R.run_isolated(["/bin/sh", "-c", "sleep 30 & sleep 30"], timeout=1)
    assert time.monotonic() - t0 < 5


def fake_tool(tmp_path, monkeypatch, payload):
    monkeypatch.setenv("FAHIMOS_HOME", str(tmp_path / "home"))
    d = R.tools_dir()
    script = d / "trivy"
    script.write_text(f"#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'Version: 0.77.0'; exit 0; fi\ncat {payload}\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)


def test_audit_verification_and_import_end_to_end(tmp_path, monkeypatch):
    app = tmp_path / "app"
    app.mkdir()
    payload = tmp_path / "out.json"
    payload.write_text(json.dumps(TRIVY))
    fake_tool(tmp_path, monkeypatch, payload)
    ws = tmp_path / "ws"
    ws.mkdir()
    R.save_scope(ws, {"repos": [str(app)]})
    s = SecurityStore(ws)
    a = R.run_audit(s, ws, plan=[("trivy", f"repo:{app}"), ("nmap", "host:evil.org")])
    assert a["status"] == "completed" and a["tools"]["trivy"].startswith("Version: 0.77")
    assert any(e["status"] == "skipped" and "nmap" in e["tool"] for e in a["errors"])   # out of scope / missing
    vuln = next(f for f in s.find() if f["cve"] == "CVE-2024-1111")
    s.claim(vuln["id"], "codex", "agent")
    s.transition(vuln["id"], L.IN_PROGRESS, "codex", "agent", reason="upgrade")
    s.attach(vuln["id"], "codex", "agent", "pr", "#12", "https://example/pr/12")
    s.transition(vuln["id"], L.PENDING_REVIEW, "codex", "agent")
    s.transition(vuln["id"], L.PENDING_VERIFICATION, "ahmed", "human")
    payload.write_text(json.dumps({"Results": [{"Target": "package-lock.json", "Vulnerabilities": []}]}))
    v = R.verify(s, ws, [vuln["id"]])
    assert v["kind"] == "verification"
    assert s.get(vuln["id"])["status"] == L.RESOLVED
    imp = tmp_path / "zap.json"
    imp.write_text(json.dumps(ZAP))
    ia = R.import_report(s, "zap", imp, "url:https://x.test")
    assert ia["kind"] == "import" and s.find(tool="zap")


def test_default_plan_skips_duplicates(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "detect", lambda: {
        "fahimos": {"installed": True, "runnable": True, "targets": ["local"]},
        "trivy": {"installed": True, "runnable": True, "targets": ["path", "repo", "image"]},
        "grype": {"installed": True, "runnable": True, "targets": ["path", "repo", "image"]},
        "nmap": {"installed": True, "runnable": True, "targets": ["host"]}})
    scope = {**R.DEFAULT_SCOPE, "repos": ["/app"], "hosts": ["10.0.0.0/24", "web.test"]}
    plan = R.default_plan(scope)
    tools = {p[0] for p in plan}
    assert "grype" not in tools and "trivy" in tools and ("nmap", "host:web.test") in plan
    assert not any(t == "host:10.0.0.0/24" for _, t in plan)          # ranges are not scanned wholesale
    assert "grype" in {p[0] for p in R.default_plan(scope, tools=["grype"])}
