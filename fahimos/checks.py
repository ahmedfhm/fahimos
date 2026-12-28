"""Read-only local server checks.

Sources: files under /etc, /proc, /run, /var and GET requests to the local
Docker socket. The optional malware profile invokes local diagnostic tools.
Every check returns category, target, title, status, evidence, remediation.
Status is one of fail, error, warn, skip, pass.
"""
import datetime as dt
import http.client
import json
import os
import re
import socket
from pathlib import Path

from .audit_evidence import bind_scope, job_result, lynis_result, served_certificates, wireguard_addresses

STATUS_ORDER = ["fail", "error", "warn", "skip", "pass"]
STATUS_LABELS = {"fail": "Problems", "error": "Check errors", "warn": "Notices", "skip": "Not checked", "pass": "Passed"}

PROFILES = [
    ("full", "Full check", "All built-in checks"),
    ("system", "System & updates", "Disk, memory, updates, hardening, backups, logs"),
    ("access", "Accounts & SSH", "Admins, passwords, SSH rules, 2FA, keys"),
    ("network", "Network & firewall", "Open ports, firewall, brute force, certificates"),
    ("docker", "Docker services", "Containers, health, restarts, exposed ports"),
    ("malware", "Malware & rootkits", "Optional local engines · up to 10 min each"),
]
PROFILE_STEPS = {
    "full": ["system", "updates", "accounts", "ssh", "network", "hardening", "certificates", "backups", "logging", "docker"],
    "system": ["system", "updates", "hardening", "backups", "logging"],
    "access": ["accounts", "ssh"],
    "network": ["network", "certificates"],
    "docker": ["docker"],
    "malware": ["rkhunter", "chkrootkit", "clamav"],
}
STEP_LABELS = {
    "rkhunter": "Rootkit Hunter", "chkrootkit": "chkrootkit", "clamav": "ClamAV · temporary files",
    "system": "System health", "updates": "Updates", "accounts": "Accounts", "ssh": "SSH",
    "network": "Network & firewall", "logging": "Logging", "docker": "Docker services",
    "hardening": "System hardening", "certificates": "Certificates", "backups": "Backups",
}


def profile_label(pid):
    return next((p[1] for p in PROFILES if p[0] == pid), pid)


def C(category, target, title, status, evidence, remediation=""):
    return {"category": category, "target": target, "title": title, "status": status,
            "evidence": str(evidence)[:2000], "remediation": remediation}


def text(root, rel):
    return (root / rel).read_text(errors="replace")


def size_text(n):
    return f"{n / 2**30:.0f} GiB" if n >= 2**30 else f"{n // 2**20} MiB"


def percent_level(value):
    return "fail" if value >= 95 else "warn" if value >= 85 else "pass"


# ---------------------------------------------------------------- system
def system(root):
    out = []
    try:
        info = dict(l.split("=", 1) for l in text(root, "etc/os-release").splitlines() if "=" in l)
        out.append(C("system", "OS", "Operating system", "pass", info.get("PRETTY_NAME", "unknown").strip('"')))
    except OSError:
        out.append(C("system", "OS", "Operating system", "error", "/etc/os-release not readable"))
    try:
        load1 = float(text(root, "proc/loadavg").split()[0])
        cpus = os.cpu_count() or 1
        days = float(text(root, "proc/uptime").split()[0]) / 86400
        ratio = load1 / cpus
        out.append(C("system", "CPU", "System load", "warn" if ratio > 2 else "pass",
                     f"Load {load1:.2f} on {cpus} CPUs · up {days:.1f} days",
                     "Find the busy processes (top / htop)." if ratio > 2 else ""))
    except (OSError, ValueError, IndexError):
        out.append(C("system", "CPU", "System load", "error", "/proc/loadavg not readable"))
    try:
        mem = {l.split(":")[0]: int(l.split()[1]) for l in text(root, "proc/meminfo").splitlines() if l.split()[1:2]}
        used = round(100 * (1 - mem["MemAvailable"] / mem["MemTotal"]))
        lvl = percent_level(used)
        out.append(C("system", "Memory", "Memory usage", lvl,
                     f"{used}% used of {mem['MemTotal'] // 1024} MiB · warn at 85%, fail at 95%",
                     "" if lvl == "pass" else "Check which services use the memory and set limits."))
    except (OSError, KeyError, ValueError, ZeroDivisionError):
        out.append(C("system", "Memory", "Memory usage", "error", "/proc/meminfo not readable"))
    seen = set()
    try:
        mounts = [l.split() for l in text(root, "proc/mounts").splitlines()]
    except OSError:
        mounts = [["/", "/", "ext4"]]
    for dev, mount, fstype, *_ in mounts:
        if fstype not in {"ext4", "ext3", "xfs", "btrfs", "zfs", "f2fs"} or dev in seen:
            continue
        seen.add(dev)
        try:
            st = os.statvfs(mount if root == Path("/") else root / mount.lstrip("/"))
        except OSError:
            continue
        if not st.f_blocks:
            continue
        used = round(100 * (1 - st.f_bavail / st.f_blocks))
        lvl = percent_level(used)
        out.append(C("system", mount, "Disk usage", lvl,
                     f"{used}% used · {size_text(st.f_bavail * st.f_frsize)} free · warn at 85%, fail at 95%",
                     "" if lvl == "pass" else "Free space: old logs, Docker images (docker system df), backups."))
    if (root / "var/run/reboot-required").exists():
        out.append(C("system", "Kernel", "Reboot required", "warn", "/var/run/reboot-required exists",
                     "Plan a reboot to load the updated kernel or libraries."))
    else:
        out.append(C("system", "Kernel", "Reboot required", "pass", "No pending reboot"))
    if (root / "run/systemd/timesync/synchronized").exists():
        out.append(C("system", "Clock", "Time synchronisation", "pass", "systemd-timesyncd reports synchronised"))
    else:
        out.append(C("system", "Clock", "Time synchronisation", "skip", "Could not confirm time sync from files",
                     "Check with timedatectl."))
    return out


# --------------------------------------------------------------- updates
def updates(root):
    out = []
    try:
        path = root / "var/lib/update-notifier/updates-available"
        msg = path.read_text(errors="replace")
        total = re.search(r"^(\d+) updates? can be (?:applied|installed)", msg, re.M | re.I)
        security = re.search(r"^(\d+) (?:of these updates? (?:is|are) (?:a )?(?:standard )?security updates?|(?:standard )?security updates? can be (?:applied|installed))", msg, re.M | re.I)
        total_n = int(total[1]) if total else None
        sec = int(security[1]) if security else None
        stamp = dt.datetime.fromtimestamp(path.stat().st_mtime, dt.timezone.utc)
        age = dt.datetime.now(dt.timezone.utc) - stamp
        status = "fail" if sec else "warn" if total_n else "pass" if total_n == 0 else "skip"
        if status == "pass" and (age > dt.timedelta(days=7) or age < dt.timedelta(0)):
            status = "warn"
        count = f"{total_n} updates available" if total_n is not None else "Total not reported"
        breakdown = f"{sec} security" if sec is not None else "security breakdown not reported"
        out.append(C("updates", "apt", "Pending updates", status,
                     f"{count}, {breakdown} · update-notifier cache dated {stamp:%Y-%m-%d %H:%M UTC}",
                     "" if status == "pass" else "Refresh the package inventory before planning maintenance."))
    except OSError:
        out.append(C("updates", "apt", "Pending updates", "skip", "update-notifier data not available",
                     "Check with apt list --upgradable."))
    try:
        auto = text(root, "etc/apt/apt.conf.d/20auto-upgrades")
        on = 'Unattended-Upgrade "1"' in auto
        out.append(C("updates", "apt", "Automatic security updates", "pass" if on else "warn",
                     "unattended-upgrades enabled" if on else "unattended-upgrades disabled",
                     "" if on else "Enable unattended-upgrades for security updates."))
    except OSError:
        out.append(C("updates", "apt", "Automatic security updates", "warn", "No 20auto-upgrades configuration",
                     "Install and enable unattended-upgrades."))
    return out


# -------------------------------------------------------------- accounts
def accounts(root):
    out = []
    try:
        users = [l.split(":") for l in text(root, "etc/passwd").splitlines() if l.count(":") >= 6]
        zero = [u[0] for u in users if u[2] == "0"]
        extra = [u for u in zero if u != "root"]
        out.append(C("accounts", "/etc/passwd", "Accounts with UID 0", "fail" if extra else "pass",
                     f"UID 0: {', '.join(zero) or 'none'}",
                     "Remove or rename the extra UID 0 accounts." if extra else ""))
        shells = [u[0] for u in users if not u[6].endswith(("nologin", "false", "sync")) and u[6]]
        out.append(C("accounts", "/etc/passwd", "Accounts that can log in", "pass",
                     f"{len(shells)} with a login shell: {', '.join(shells[:12])}"))
    except OSError:
        out.append(C("accounts", "/etc/passwd", "Accounts", "error", "/etc/passwd not readable"))
    try:
        groups = {l.split(":")[0]: l.split(":")[3] for l in text(root, "etc/group").splitlines() if l.count(":") >= 3}
        admins = sorted({m for g in ("sudo", "wheel", "admin") for m in groups.get(g, "").split(",") if m})
        out.append(C("accounts", "sudo", "Administrators", "warn" if len(admins) > 3 else "pass",
                     f"{len(admins)} in sudo/wheel/admin: {', '.join(admins) or 'none'}",
                     "Review whether every admin still needs sudo." if len(admins) > 3 else ""))
    except OSError:
        pass
    try:
        empty = [l.split(":")[0] for l in text(root, "etc/shadow").splitlines() if l.count(":") >= 2 and l.split(":")[1] == ""]
        out.append(C("accounts", "/etc/shadow", "Empty passwords", "fail" if empty else "pass",
                     f"Accounts without password: {', '.join(empty)}" if empty else "No account has an empty password",
                     "Lock these accounts (passwd -l)." if empty else ""))
    except OSError:
        out.append(C("accounts", "/etc/shadow", "Empty passwords", "skip", "Needs root to read /etc/shadow",
                     "Have an authorised operator verify empty password fields locally."))
    return out


# ------------------------------------------------------------------- ssh
def sshd_settings(root):
    """First value wins, like sshd. Include is expanded in place; Match blocks are ignored."""
    values = {}

    def parse(path, depth=0):
        if depth > 4:
            return
        for raw in path.read_text(errors="replace").splitlines():
            parts = raw.strip().split(None, 1)
            if not parts or parts[0].startswith("#"):
                continue
            key, val = parts[0].lower(), (parts[1] if len(parts) > 1 else "").strip()
            if key == "match":
                return
            if key == "include":
                for pattern in val.split():
                    base = root / "etc/ssh" if not pattern.startswith("/") else root
                    for inc in sorted(base.glob(pattern.lstrip("/"))):
                        try:
                            parse(inc, depth + 1)
                        except OSError:
                            pass
                continue
            values.setdefault(key, val.partition("#")[0].strip().lower())
    parse(root / "etc/ssh/sshd_config")
    return values


def ssh(root):
    try:
        s = sshd_settings(root)
    except OSError:
        return [C("ssh", "sshd", "SSH server", "skip", "No /etc/ssh/sshd_config (SSH server not installed?)")]
    out = []
    root_login = s.get("permitrootlogin", "prohibit-password")
    out.append(C("ssh", "sshd", "Root login", "fail" if root_login == "yes" else "pass",
                 f"PermitRootLogin {root_login}",
                 "Set PermitRootLogin no (or prohibit-password)." if root_login == "yes" else ""))
    pw = s.get("passwordauthentication", "yes")
    out.append(C("ssh", "sshd", "Password login", "warn" if pw == "yes" else "pass",
                 f"PasswordAuthentication {pw}",
                 "Use SSH keys and set PasswordAuthentication no." if pw == "yes" else ""))
    empty = s.get("permitemptypasswords", "no")
    out.append(C("ssh", "sshd", "Empty passwords over SSH", "fail" if empty == "yes" else "pass",
                 f"PermitEmptyPasswords {empty}", "Set PermitEmptyPasswords no." if empty == "yes" else ""))
    port = s.get("port", "22")
    out.append(C("ssh", "sshd", "SSH port", "pass", f"Port {port}"))
    methods = s.get("authenticationmethods", "")
    alternatives = [set(chain.split(",")) for chain in methods.split()]
    multifactor_chain = alternatives and all(
        "publickey" in chain and any(m == "password" or m.split(":")[0] == "keyboard-interactive" for m in chain)
        for chain in alternatives)
    out.append(C("ssh", "sshd", "SSH two-factor (2FA)", "skip" if multifactor_chain else "warn",
                 f"Global AuthenticationMethods: {methods or 'default'}; PasswordAuthentication: {pw}. "
                 + ("Multiple methods configured." if multifactor_chain else "A second method is not required by the global setting."),
                 "Verify effective Match rules, PAM and hardware-key user verification for each administrative login path."))
    x11 = s.get("x11forwarding", "no")
    out.append(C("ssh", "sshd", "X11 forwarding", "warn" if x11 == "yes" else "pass", f"X11Forwarding {x11}",
                 "Set X11Forwarding no unless you need graphical apps over SSH." if x11 == "yes" else ""))
    tries = s.get("maxauthtries", "6")
    out.append(C("ssh", "sshd", "Login attempts per connection", "warn" if tries.isdigit() and int(tries) > 4 else "pass",
                 f"MaxAuthTries {tries}", "Set MaxAuthTries 3." if tries.isdigit() and int(tries) > 4 else ""))
    allow = s.get("allowusers") or s.get("allowgroups")
    out.append(C("ssh", "sshd", "SSH restricted to named users", "pass" if allow else "warn",
                 f"AllowUsers/AllowGroups: {allow}" if allow else "Every account with a valid key may log in",
                 "" if allow else "Add AllowUsers <your-admins> (or AllowGroups ssh-users)."))
    keys, weak = 0, []
    homes = [root / "root"] + sorted((root / "home").glob("*"))
    for home in homes:
        try:
            for line in (home / ".ssh/authorized_keys").read_text(errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                keys += 1
                if "ssh-dss" in line.split()[:2] or ("ssh-rsa" in line and len(line) < 300):
                    weak.append(home.name)
        except OSError:
            continue
    out.append(C("ssh", "authorized_keys", "Authorised SSH keys", "warn" if weak else "pass" if keys else "skip",
                 f"{keys} keys readable" + (f"; weak/old key types for: {', '.join(sorted(set(weak)))}" if weak else ""),
                 "Replace DSA/short RSA keys with ed25519 (ssh-keygen -t ed25519)." if weak else
                 "" if keys else "Run with sudo to read every user's keys."))
    return out


# --------------------------------------------------------------- network
def listeners(root):
    found = set()
    tunnels = wireguard_addresses(root)
    for name in ("tcp", "tcp6"):
        try:
            lines = text(root, f"proc/net/{name}").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4 or parts[3] != "0A":
                continue
            addr, port = parts[1].split(":")
            found.add((int(port, 16), bind_scope(addr, tunnels)))
    return found


def network(root):
    out = []
    ports = listeners(root)
    scopes = ("all interfaces", "specific address", "private address", "WireGuard", "loopback")
    evidence = []
    for scope in scopes:
        numbers = sorted(p for p, label in ports if label == scope)
        if numbers:
            evidence.append(f"{scope}: " + ", ".join(map(str, numbers)))
    unusual = sorted({p for p, scope in ports if scope in ("all interfaces", "specific address") and p not in (22, 80, 443)})
    readable = any(os.access(root / "proc/net" / table, os.R_OK) for table in ("tcp", "tcp6"))
    out.append(C("network", "TCP", "Open ports", "warn" if unusual else "pass" if readable else "skip",
                 (" · ".join(evidence) or ("No TCP listeners observed" if readable else "Socket tables unavailable"))
                 + ". External reachability untested.",
                 "Review firewall and bind policy for ports " + ", ".join(map(str, unusual)) if unusual else ""))
    try:
        ufw = text(root, "etc/ufw/ufw.conf")
        on = "ENABLED=yes" in ufw.replace(" ", "")
        out.append(C("network", "ufw", "Firewall", "pass" if on else "fail",
                     "UFW configured to start; active rules not inspected" if on else "UFW disabled in configuration",
                     "" if on else "Enable ufw after allowing SSH (ufw allow OpenSSH; ufw enable)."))
    except OSError:
        if (root / "etc/nftables.conf").exists():
            out.append(C("network", "nftables", "Firewall", "warn", "nftables config present; loaded rules need root to confirm",
                         "Check with sudo nft list ruleset."))
        else:
            out.append(C("network", "firewall", "Firewall", "warn", "No ufw or nftables configuration found",
                         "Install and enable a firewall (ufw)."))
    if (root / "run/fail2ban/fail2ban.sock").exists():
        out.append(C("network", "fail2ban", "Brute-force protection", "pass", "Fail2ban socket present"))
    elif (root / "etc/fail2ban").exists():
        out.append(C("network", "fail2ban", "Brute-force protection", "warn", "fail2ban installed but not running",
                     "Start fail2ban (systemctl enable --now fail2ban)."))
    else:
        out.append(C("network", "fail2ban", "Brute-force protection", "warn", "fail2ban not installed",
                     "Install fail2ban or use key-only SSH."))
    return out


# ------------------------------------------------------------- hardening
def first_line(root, rel):
    try:
        return text(root, rel).strip()
    except OSError:
        return None


def hardening(root):
    out = []
    aa = first_line(root, "sys/module/apparmor/parameters/enabled")
    out.append(C("hardening", "AppArmor", "AppArmor", "pass" if aa == "Y" else "warn" if aa else "skip",
                 "AppArmor enabled" if aa == "Y" else "AppArmor disabled" if aa else "AppArmor not available",
                 "" if aa == "Y" else "Enable AppArmor (apt install apparmor; systemctl enable --now apparmor)."))
    for rel, want, title, fix in (
            ("proc/sys/kernel/randomize_va_space", "2", "Memory address randomisation (ASLR)", "sysctl kernel.randomize_va_space=2"),
            ("proc/sys/net/ipv4/tcp_syncookies", "1", "SYN flood protection", "sysctl net.ipv4.tcp_syncookies=1"),
            ("proc/sys/fs/protected_hardlinks", "1", "Hard link protection", "sysctl fs.protected_hardlinks=1"),
            ("proc/sys/kernel/dmesg_restrict", "1", "Restrict kernel log access", "sysctl kernel.dmesg_restrict=1"),
            ("proc/sys/kernel/yama/ptrace_scope", None, "Process tracing restrictions", "sysctl kernel.yama.ptrace_scope=1"),
            ("proc/sys/kernel/unprivileged_bpf_disabled", None, "Restrict unprivileged BPF", "sysctl kernel.unprivileged_bpf_disabled=2"),
            ("proc/sys/fs/protected_symlinks", "1", "Symlink protection", "sysctl fs.protected_symlinks=1"),
            ("proc/sys/kernel/kptr_restrict", None, "Kernel pointer hiding", "sysctl kernel.kptr_restrict=1"),
            ("proc/sys/net/ipv4/conf/all/accept_redirects", "0", "Ignore ICMP redirects", "sysctl net.ipv4.conf.all.accept_redirects=0")):
        v = first_line(root, rel)
        if v is None:
            continue
        ok = v != "0" if want is None else v == want
        out.append(C("hardening", rel.split("/", 2)[2], title, "pass" if ok else "warn", f"{rel.split('/', 2)[2]} = {v}",
                     "" if ok else f"Review workload compatibility before applying {fix}."))
    auditd = any((root / p).exists() for p in ("run/auditd.pid", "var/run/auditd.pid"))
    out.append(C("hardening", "auditd", "Security audit log (auditd)", "pass" if auditd else "warn",
                 "auditd PID file present" if auditd else "No auditd PID file observed",
                 "" if auditd else "Verify the audit daemon and its configured rules."))
    status, observed = lynis_result(root)
    out.append(C("hardening", "Lynis", "Last host configuration audit", status, observed,
                 "Review the weekly Lynis report and its completion time."))
    status, observed = job_result(root, "upload-scan", 8)
    out.append(C("hardening", "uploads", "Upload scanning before publication", status, observed,
                 "For services accepting files, record an end-to-end upload scanning test."))
    scanners = [n for n in ("rkhunter", "chkrootkit") if any(
        (root / d / n).is_file() for d in ("usr/bin", "usr/sbin", "usr/local/bin", "usr/local/sbin"))]
    out.append(C("hardening", "tools", "Optional rootkit tools", "skip",
                 "Inventory only: " + (", ".join(scanners) if scanners else "none found in standard paths")))
    from .defense import scheduled_results
    out.extend(scheduled_results(root))
    return out


def certificates(root):
    import ssl, datetime as _dt
    out = []
    out.extend(C("certificates", host, "Served certificate expiry", status, detail,
                 "Refresh the endpoint observation and review the reverse proxy certificate.")
               for host, status, detail in served_certificates(root))
    files = sorted((root / "etc/letsencrypt/live").glob("*/cert.pem"))
    if not files:
        return out or [C("certificates", "TLS", "Certificate expiry", "skip", "No certificates in /etc/letsencrypt/live (they may live in a container)",
                  "Check your reverse proxy or ACME container for certificate expiry.")]
    now = _dt.datetime.now(_dt.timezone.utc)
    for f in files[:30]:
        try:
            info = ssl._ssl._test_decode_cert(str(f))
            end = _dt.datetime.strptime(info["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=_dt.timezone.utc)
        except (OSError, ValueError, KeyError, AttributeError) as exc:
            out.append(C("certificates", f.parent.name, "Certificate expiry", "error", f"Not readable: {exc}", "Run with sudo."))
            continue
        days = (end - now).days
        out.append(C("certificates", f.parent.name, "Certificate expiry", "fail" if days < 0 else "warn" if days < 21 else "pass",
                     f"Valid until {end:%d %b %Y} ({days} days)",
                     "" if days >= 21 else "Renew now (certbot renew) and check the renewal timer."))
    return out


def backups(root):
    tools = [n for n in ("restic", "borg", "rsnapshot", "duplicity", "duplicati", "kopia", "rclone")
             if (root / "usr/bin" / n).exists() or (root / "usr/local/bin" / n).exists()]
    jobs = []
    for rel in ("etc/crontab",):
        try:
            if any("backup" in l.lower() and not l.lstrip().startswith("#") for l in text(root, rel).splitlines()):
                jobs.append("backup entry in crontab")
        except OSError:
            pass
    for d in ("etc/cron.d", "etc/cron.daily", "etc/cron.weekly", "etc/systemd/system"):
        try:
            jobs += [p.name for p in (root / d).iterdir() if "backup" in p.name.lower()]
        except OSError:
            pass
    status, observed = job_result(root, "restore-test", 36)
    found = tools or jobs
    return [C("backups", "backup", "Backup job found", "pass" if jobs else "warn",
              ("Tools: " + ", ".join(tools) if tools else "") + (" · jobs: " + ", ".join(jobs[:5]) if jobs else "") if found
              else "No backup tool or scheduled backup job found on this server",
              "" if found else "Set up automatic backups (e.g. restic or borg) to another location; see the Backup checklist."),
            C("backups", "restore", "Restore tested", status, observed,
              "Record the result of an isolated restore and integrity test.")]


# --------------------------------------------------------------- logging
def logging(root):
    persistent = (root / "var/log/journal").is_dir()
    return [C("logging", "journald", "Persistent logs", "pass" if persistent else "warn",
              "Journal kept on disk (/var/log/journal)" if persistent else "Journal is volatile (lost on reboot)",
              "" if persistent else "Create /var/log/journal or set Storage=persistent.")]


# ---------------------------------------------------------------- docker
class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, timeout=5):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def docker_get(sock, url):
    conn = _UnixHTTP(sock)
    try:
        conn.request("GET", url)
        r = conn.getresponse()
        if r.status != 200:
            raise OSError(f"Docker API {r.status}")
        return json.loads(r.read(20_000_000))
    finally:
        conn.close()


def docker(root):
    sock = str(root / "var/run/docker.sock")
    if not os.path.exists(sock):
        return [C("docker", "Docker", "Docker", "skip", "Docker is not installed")]
    try:
        version = docker_get(sock, "/version")
        containers = docker_get(sock, "/containers/json?all=1")
    except PermissionError:
        return [C("docker", "Docker", "Docker", "skip", "No access to the Docker socket",
                  "Run fahimos as a user in the docker group, or with sudo.")]
    except (OSError, ValueError) as exc:
        return [C("docker", "Docker", "Docker", "error", f"Docker API not readable: {exc}")]
    out = [C("docker", "Docker Engine", "Docker engine", "pass", f"Engine {version.get('Version')} · {len(containers)} containers")]
    for c in containers:
        name = (c.get("Names") or ["?"])[0].lstrip("/")
        try:
            i = docker_get(sock, f"/containers/{c['Id']}/json")
        except (OSError, ValueError):
            out.append(C("docker", name, "Container", "error", "Could not inspect container"))
            continue
        st, host = i.get("State") or {}, i.get("HostConfig") or {}
        policy = (host.get("RestartPolicy") or {}).get("Name") or "no"
        health = (st.get("Health") or {}).get("Status")
        if st.get("Restarting") or st.get("Status") == "restarting":
            out.append(C("docker", name, "Container status", "fail", "Restarting · restart policy " + policy,
                         "Inspect recent container logs and resource limits."))
        elif not st.get("Running"):
            code = st.get("ExitCode")
            bad = bool(code or st.get("OOMKilled") or st.get("Status") == "dead")
            status = "fail" if bad else "warn" if policy == "always" else "skip"
            evidence = (f"{st.get('Status')} · exit code {code} · restart policy {policy} · "
                        f"finished {st.get('FinishedAt') or 'unknown'}")
            if st.get("OOMKilled"):
                evidence += " · Docker reports an OOM kill"
            out.append(C("docker", name, "Container status", status, evidence,
                         "Inspect logs and confirm whether this service should be running." if status != "skip"
                         else "Confirm the expected lifecycle of this stopped container."))
        elif health == "unhealthy":
            out.append(C("docker", name, "Container health", "fail", "Docker health check: unhealthy",
                         f"Check docker inspect {name} → State.Health and the logs."))
        elif health == "starting":
            out.append(C("docker", name, "Container health", "warn", "Health check still starting"))
        else:
            out.append(C("docker", name, "Container status", "pass",
                         f"running · health {health or 'no healthcheck'} · restarts {i.get('RestartCount', 0)}"))
        if i.get("RestartCount", 0) > 3:
            out.append(C("docker", name, "Repeated restarts", "warn", f"{i['RestartCount']} restarts since creation",
                         "Check logs and resource limits."))
        if host.get("Privileged"):
            out.append(C("docker", name, "Privileged container", "warn", "Runs with --privileged",
                         "Drop privileged mode; grant only the capabilities it needs."))
        exposed = sorted({f"{b.get('HostIp') or '0.0.0.0'}:{b.get('HostPort')}"
                          for bs in ((i.get("NetworkSettings") or {}).get("Ports") or {}).values() for b in (bs or [])
                          if (b.get("HostIp") or "0.0.0.0") in ("0.0.0.0", "::", "") and b.get("HostPort") not in ("80", "443")})
        if exposed:
            out.append(C("docker", name, "Port published on all interfaces", "warn", ", ".join(exposed),
                         "Bind to 127.0.0.1 behind the reverse proxy unless it must be public. Docker bypasses ufw."))
    return out


STEPS = {"system": system, "updates": updates, "accounts": accounts, "ssh": ssh, "network": network,
         "hardening": hardening, "certificates": certificates, "backups": backups, "logging": logging, "docker": docker}


def run_step(step, root=Path("/")):
    try:
        if step in PROFILE_STEPS["malware"]:
            if root != Path("/"):
                return [C("malware", step, STEP_LABELS[step], "skip", "Live host only")]
            import asyncio
            from .defense import scan
            return [asyncio.run(scan(step))]
        return STEPS[step](root)
    except Exception as exc:  # one broken source must not stop the run
        return [C(step, STEP_LABELS[step], "Check failed", "error", f"{type(exc).__name__}: {exc}")]


def summary(checks):
    s = {k: 0 for k in STATUS_ORDER}
    for c in checks:
        s[c["status"]] += 1
    return s


def verdict(s):
    if s.get("fail"):
        return "bad", f"{s['fail']} problem{'s' * (s['fail'] != 1)}"
    if s.get("warn"):
        return "warn", f"{s['warn']} notice{'s' * (s['warn'] != 1)}"
    if s.get("error"):
        return "warn", f"{s['error']} check error{'s' * (s['error'] != 1)}"
    if s.get("skip"):
        return "muted", f"{s['skip']} not checked"
    if not s.get("pass"):
        return "muted", "No results"
    return "ok", "All good"
