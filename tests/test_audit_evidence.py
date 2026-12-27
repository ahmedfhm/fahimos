import datetime as dt
import ipaddress
import json
import os
import ssl
import stat
from contextlib import nullcontext

import pytest

from fahimos import audit_evidence, checks
from fahimos.runs import export
from fahimos.security.adapters import check_rule, parse_fahimos
from fahimos.security.store import SecurityStore


def write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def by_title(root, step):
    return {c["title"]: c for c in checks.run_step(step, root)}


def stamp(days=0):
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat()


def test_listener_scopes(tmp_path, monkeypatch):
    monkeypatch.setattr(checks, "wireguard_addresses", lambda root: {ipaddress.ip_address("10.0.0.1")})
    write(tmp_path, "proc/net/tcp", "header\n0: 0100000A:0C1C remote 0A\n")
    write(tmp_path, "proc/net/tcp6", "header\n0: 00000000000000000000000001000000:0016 remote 0A\n"
          "1: 00000000000000000000000000000000:1F90 remote 0A\n")
    result = by_title(tmp_path, "network")["Open ports"]
    for snippet in ("loopback: 22", "WireGuard: 3100", "all interfaces: 8080", "reachability untested"):
        assert snippet in result["evidence"]
    assert "8080" in result["remediation"] and "3100" not in result["remediation"]


def test_unknown_ssh_factor_and_alternative_login(tmp_path):
    write(tmp_path, "etc/ssh/sshd_config", "AuthenticationMethods publickey,keyboard-interactive publickey\n"
          "PasswordAuthentication no\n")
    write(tmp_path, "etc/pam.d/sshd", "auth optional pam_u2f.so\n")
    c = by_title(tmp_path, "ssh")["SSH two-factor (2FA)"]
    assert c["status"] == "warn" and "PasswordAuthentication: no" in c["evidence"]


def test_package_inventory(tmp_path):
    path = write(tmp_path, "var/lib/update-notifier/updates-available",
                 "112 updates can be applied immediately.\n30 additional security updates can be applied with ESM Apps.\n")
    read = lambda: by_title(tmp_path, "updates")["Pending updates"]
    assert read()["status"] == "warn" and "breakdown not reported" in read()["evidence"]
    path.write_text("1 update can be applied immediately.\n1 of these updates is a standard security update.\n")
    assert read()["status"] == "fail"
    path.write_text("0 updates can be applied immediately.\n")
    os.utime(path, (0, 0))
    assert read()["status"] == "warn"
    path.write_text("Unknown format")
    assert read()["status"] == "skip"


def test_independent_coverage(tmp_path):
    write(tmp_path, "usr/bin/clamscan", "")
    write(tmp_path, "usr/bin/rkhunter", "")
    write(tmp_path, "var/log/lynis-report.dat", "report_datetime_start=2020-01-01 01:00:00\n")
    rows = by_title(tmp_path, "hardening")
    assert rows["Last host configuration audit"]["status"] == "skip"
    assert rows["Upload scanning before publication"]["status"] == "skip"
    assert rows["Optional rootkit tools"]["status"] == "skip"
    end = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    write(tmp_path, "var/log/lynis-report.dat", "report_datetime_end=" + end)
    assert by_title(tmp_path, "hardening")["Last host configuration audit"]["status"] == "pass"


@pytest.mark.parametrize("name,step,title,days", [
    ("upload-scan", "hardening", "Upload scanning before publication", 8),
    ("restore-test", "backups", "Restore tested", 36)])
def test_job_evidence(tmp_path, name, step, title, days):
    for value, expected in [({"ok": True, "checkedAt": stamp()}, "pass"),
                            ({"ok": True, "checkedAt": stamp(days)}, "warn"),
                            ({"ok": False, "checkedAt": stamp()}, "fail"),
                            ({"ok": "yes", "checkedAt": stamp()}, "error"),
                            ({"ok": True, "checkedAt": stamp(-1)}, "error")]:
        write(tmp_path, f"var/lib/fahimos/evidence/{name}.json", json.dumps(value))
        assert by_title(tmp_path, step)[title]["status"] == expected


def test_tls_probe_and_freshness(tmp_path, monkeypatch):
    host = "donate.example.org"
    monkeypatch.setattr("socket.create_connection", lambda addr, timeout: nullcontext(object()))
    class TLS:
        def getpeercert(self):
            return {"notAfter": "Jan 01 00:00:00 2099 GMT"}

        def wrap_socket(self, conn, server_hostname):
            assert server_hostname == host
            return nullcontext(self)

    monkeypatch.setattr("ssl.create_default_context", TLS)
    record = audit_evidence.tls_observation(host)
    for result, at, expected in [("verified", stamp(), "pass"), ("verified", stamp(2), "warn"),
                                 ("invalid", stamp(), "fail"), ("unavailable", stamp(), "error")]:
        record.update(result=result, checkedAt=at)
        write(tmp_path, f"var/lib/fahimos/evidence/tls/{host}.json", json.dumps(record))
        assert by_title(tmp_path, "certificates")["Served certificate expiry"]["status"] == expected

    def invalid(self, conn, server_hostname):
        raise ssl.SSLCertVerificationError()
    monkeypatch.setattr(TLS, "wrap_socket", invalid)
    assert audit_evidence.tls_observation(host)["result"] == "invalid"


def test_container_lifecycle(tmp_path, monkeypatch):
    write(tmp_path, "var/run/docker.sock", "")
    state = {"Status": "exited", "ExitCode": 134, "OOMKilled": False, "FinishedAt": stamp()}
    def docker_get(sock, url):
        if url == "/version":
            return {"Version": "test"}
        if url.startswith("/containers/json?"):
            return [{"Id": "123", "Names": ["/example"]}]
        return {"State": state, "HostConfig": {"RestartPolicy": {"Name": "no"}}}
    monkeypatch.setattr(checks, "docker_get", docker_get)
    read = lambda: by_title(tmp_path, "docker")["Container status"]
    assert read()["status"] == "fail" and "finished" in read()["evidence"]
    state["ExitCode"] = 0
    assert read()["status"] == "skip"
    state.update(Running=True, Restarting=True)
    assert read()["status"] == "fail"


def test_scoped_verification_and_regrading(tmp_path):
    store = SecurityStore(tmp_path)
    asset = "local:test"
    def audit(status):
        aid = store.start_audit()
        check = checks.C("updates", "apt", "Pending updates", status, status)
        findings = parse_fahimos([check], asset)
        store.record_tool(aid, "fahimos", asset, found=len(findings))
        if status == "pass":
            store.record_builtin_passes(aid, asset, [check_rule(check)])
        store.ingest(aid, findings)
        store.finish_audit(aid)
        return aid
    old = audit("fail")
    new = audit("warn")
    fid = store.find()[0]["id"]
    assert store.get(fid)["severity"] == "medium"
    assert store.audit_results(old)["findings"][0]["severity"] == "high"
    assert store.audit(new)["summary"]["by_severity"] == {"medium": 1}
    store.update_fields(fid, {"severity": "critical"}, "operator")
    audit("warn")
    assert store.get(fid)["severity"] == "critical"
    store.transition(fid, "In Progress", "maintainer", reason="Review cache")
    store.transition(fid, "Pending Review", "maintainer")
    store.transition(fid, "Pending Verification", "operator")
    assert store.diff(new, audit("skip"))["not_covered"] == [fid]
    assert store.get(fid)["status"] == "Pending Verification"
    assert store.diff(new, audit("pass"))["fixed"] == [fid]
    assert store.get(fid)["status"] == "Resolved"


def test_private_exports(tmp_path):
    from pathlib import Path
    run = dict(id="fixture", host="web.example.org", started=stamp(), finished=stamp(), profile="full")
    md = Path(export(run, [], tmp_path))
    assert "web.example.org" in md.name
    assert stat.S_IMODE(md.stat().st_mode) == 0o600
    assert stat.S_IMODE(md.with_suffix(".json").stat().st_mode) == 0o600
