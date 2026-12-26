from pathlib import Path
from fahimos.checks import run_step, sshd_settings, listeners


def w(root, rel, body):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body)


def test_ssh_first_value_wins_with_include(tmp_path):
    w(tmp_path, "etc/ssh/sshd_config.d/10.conf", "PasswordAuthentication no\n")
    w(tmp_path, "etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nPermitRootLogin yes\nMatch User x\nPermitRootLogin no\n")
    s = sshd_settings(tmp_path)
    assert s["passwordauthentication"] == "no" and s["permitrootlogin"] == "yes"
    by = {c["title"]: c["status"] for c in run_step("ssh", tmp_path)}
    assert by["Root login"] == "fail" and by["Password login"] == "pass"


def test_accounts_and_ports(tmp_path):
    w(tmp_path, "etc/passwd", "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/:/bin/sh\nwww:x:33:33::/:/usr/sbin/nologin\n")
    w(tmp_path, "etc/group", "sudo:x:27:alice\n")
    by = {c["title"]: c["status"] for c in run_step("accounts", tmp_path)}
    assert by["Accounts with UID 0"] == "fail" and by["Empty passwords"] == "skip"
    w(tmp_path, "proc/net/tcp", "hdr\n 0: 0100007F:1F90 00000000:0000 0A\n 1: 00000000:0016 00000000:0000 0A\n 2: 00000000:0D80 00000000:0000 0A\n")
    assert listeners(tmp_path) == {(8080, "loopback"), (22, "all interfaces"), (3456, "all interfaces")}
    net = {c["title"]: c for c in run_step("network", tmp_path)}
    assert net["Open ports"]["status"] == "warn" and "3456" in net["Open ports"]["remediation"]


def test_missing_sources_never_crash(tmp_path):
    for step in ("system", "updates", "accounts", "ssh", "network", "logging", "docker"):
        assert all(c["status"] in {"fail", "error", "warn", "skip", "pass"} for c in run_step(step, tmp_path))
