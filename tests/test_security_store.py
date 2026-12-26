import pytest
from fahimos.security import lifecycle as L
from fahimos.security.store import SecurityStore, Conflict, Forbidden
from fahimos.security.sanitize import clean


def vuln(tool="trivy", cve="CVE-2024-0001", pkg="openssl", asset="host:web1", sev="high"):
    return {"tool": tool, "rule": cve, "title": f"{cve} in {pkg}", "category": "dependency", "asset": asset,
            "package": pkg, "package_version": "1.0", "cve": cve, "cvss": 7.5, "severity": sev,
            "evidence": "password=hunter2 found", "recommendation": "Upgrade"}


def scan(s, items, tools=("trivy",), asset="host:web1", kind="scan"):
    a = s.start_audit(kind=kind, scope={"assets": [asset]})
    for t in tools:
        s.record_tool(a, t, asset, version="1.2.3")
    s.ingest(a, items)
    s.finish_audit(a)
    return a


def test_ids_dedupe_and_sanitising(tmp_path):
    s = SecurityStore(tmp_path)
    a1 = scan(s, [vuln(), vuln(tool="grype")], tools=("trivy", "grype"))
    fs = s.find()
    assert len(fs) == 1 and fs[0]["id"] == "FND-000001"          # same CVE+package+asset from two tools
    f = s.get("FND-000001")
    assert set(f["tools"]) == {"trivy", "grype"}
    assert "hunter2" not in f["evidence"] and "[REDACTED]" in f["evidence"]
    a2 = scan(s, [vuln(), vuln(cve="CVE-2024-0002")])
    assert {x["id"] for x in s.find()} == {"FND-000001", "FND-000002"}
    d = s.diff(a1, a2)
    assert d["new"] == ["FND-000002"] and d["persistent"] == ["FND-000001"]
    with pytest.raises(Conflict):                                 # finished audits are immutable
        s.ingest(a1, [vuln()])
    assert len(s.evidence("FND-000001")) == 3                     # one sighting per audit and tool


def test_full_lifecycle_with_verification_and_reopen(tmp_path):
    s = SecurityStore(tmp_path)
    scan(s, [vuln()])
    fid = "FND-000001"
    with pytest.raises(Forbidden):
        s.transition(fid, L.IN_PROGRESS, "claude", "agent", reason="x")      # not claimed
    s.claim(fid, "claude", "agent")
    with pytest.raises(Conflict):
        s.claim(fid, "codex", "agent")                                        # lock held
    s.transition(fid, L.IN_PROGRESS, "claude", "agent", reason="Upgrading openssl")
    with pytest.raises(ValueError):
        s.transition(fid, L.PENDING_REVIEW, "claude", "agent")                # no proposal yet
    s.propose_remediation(fid, "claude", "agent", "Bump openssl to 3.0.15", "apt upgrade openssl")
    s.attach(fid, "claude", "agent", "commit", "abc1234")
    s.transition(fid, L.PENDING_REVIEW, "claude", "agent")
    for target in (L.RESOLVED, L.PENDING_VERIFICATION, L.FALSE_POSITIVE, L.ACCEPTED_RISK):
        with pytest.raises(Forbidden):
            s.transition(fid, target, "claude", "agent", reason="r")          # agents never approve/close
    s.transition(fid, L.PENDING_VERIFICATION, "ahmed", "human")               # human review
    assert s.get(fid)["status"] == L.PENDING_VERIFICATION
    scan(s, [vuln()], kind="verification")                                    # still there
    assert s.get(fid)["status"] == L.IN_PROGRESS
    assert s.get(fid)["verifications"][-1]["result"] == "still_present"
    s.claim(fid, "claude", "agent")
    s.transition(fid, L.PENDING_REVIEW, "claude", "agent")
    s.transition(fid, L.PENDING_VERIFICATION, "ahmed", "human")
    a_fix = scan(s, [], kind="verification")                                  # gone
    f = s.get(fid)
    assert f["status"] == L.RESOLVED and f["resolved_at"] and f["verifications"][-1]["result"] == "fixed"
    assert a_fix in f["verifications"][-1]["evidence"]
    a_back = scan(s, [vuln()])                                                # reappears → same finding reopened
    f = s.get(fid)
    assert f["status"] == L.REOPENED and len(s.find()) == 1
    assert s.diff(a_fix, a_back)["reopened"] == [fid]
    actions = [e["action"] for e in s.history(fid)]
    assert actions[0] == "detected" and "reopened" in actions and "verification" in actions


def test_not_covered_is_not_fixed_and_resolved_never_manual(tmp_path):
    s = SecurityStore(tmp_path)
    a1 = scan(s, [vuln()])
    a2 = scan(s, [], tools=("gitleaks",))                     # trivy did not run → not "fixed"
    d = s.diff(a1, a2)
    assert d["fixed"] == [] and d["not_covered"] == ["FND-000001"]
    with pytest.raises(Forbidden):
        s.transition("FND-000001", L.RESOLVED, "ahmed", "human")


def test_self_approval_blocked_and_risk_expiry(tmp_path):
    s = SecurityStore(tmp_path)
    scan(s, [vuln(), vuln(cve="CVE-2024-0009")])
    s.claim("FND-000001", "ahmed", "human")
    s.transition("FND-000001", L.IN_PROGRESS, "ahmed", "human", reason="fixing")
    s.transition("FND-000001", L.PENDING_REVIEW, "ahmed", "human")
    with pytest.raises(Forbidden):
        s.transition("FND-000001", L.PENDING_VERIFICATION, "ahmed", "human")   # own fix
    s.transition("FND-000001", L.PENDING_VERIFICATION, "maria", "human")
    with pytest.raises(ValueError):
        s.transition("FND-000002", L.ACCEPTED_RISK, "ahmed", "human", reason="legacy")  # needs expiry
    s.transition("FND-000002", L.ACCEPTED_RISK, "ahmed", "human", reason="legacy", risk_expires="2000-01-01")
    assert s.get("FND-000002")["status"] == L.REOPENED or s.find(status=L.REOPENED)
    assert s.find(status=L.REOPENED)[0]["id"] == "FND-000002"


def test_dependencies_versions_and_tokens(tmp_path):
    s = SecurityStore(tmp_path)
    scan(s, [vuln(), vuln(cve="CVE-2024-0003")])
    s.add_dependency("FND-000002", "FND-000001", "ahmed")
    with pytest.raises(ValueError):
        s.add_dependency("FND-000001", "FND-000002", "ahmed")        # cycle
    s.claim("FND-000002", "codex", "agent")
    with pytest.raises(Forbidden):
        s.transition("FND-000002", L.IN_PROGRESS, "codex", "agent", reason="go")   # blocked by dependency
    v = s.get("FND-000001")["version"]
    s.update_fields("FND-000001", {"severity": "critical"}, "ahmed", version=v)
    with pytest.raises(Conflict):
        s.update_fields("FND-000001", {"severity": "low"}, "ahmed", version=v)     # stale version
    with pytest.raises(Forbidden):
        s.update_fields("FND-000001", {"severity": "low"}, "codex", kind="agent")
    tid, raw = s.create_token("claude-code", "agent")
    assert s.check_token(raw)["name"] == "claude-code" and s.check_token("nope") is None
    s.revoke_token(tid)
    assert s.check_token(raw) is None
    assert raw not in (tmp_path / "security.sqlite").read_bytes().decode(errors="ignore")


def test_sanitizer():
    text = "\x1b[31mkey AKIAABCDEFGHIJKLMNOP token=abcd1234 ghp_" + "a" * 36 + " https://u:p@host/x\n-----BEGIN RSA PRIVATE KEY-----\nMIIx\n-----END RSA PRIVATE KEY-----"
    out = clean(text)
    for secret in ("AKIAABCDEFGHIJKLMNOP", "abcd1234", "ghp_aaaa", "u:p@", "MIIx", "\x1b"):
        assert secret not in out


def test_secret_from_two_tools_with_absolute_and_relative_paths(tmp_path):
    s = SecurityStore(tmp_path)
    base = {"category": "secret", "rule": "github-pat", "asset": "path:/srv/app", "line": 1, "title": "token"}
    scan(s, [{**base, "tool": "gitleaks", "file": "/srv/app/config.py"}, {**base, "tool": "trivy", "file": "config.py"}],
         tools=("gitleaks", "trivy"), asset="path:/srv/app")
    assert len(s.find()) == 1 and s.find()[0]["file"] == "config.py"
