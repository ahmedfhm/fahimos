"""Small local evidence records produced by the operator's scheduled checks."""
import datetime as dt
import ipaddress
import json
import os
import re
import socket
import struct
import sys
from pathlib import Path


def checked_at(value):
    stamp = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None or stamp > dt.datetime.now(dt.timezone.utc):
        raise ValueError("Invalid observation time")
    return stamp


def dated_result(stamp, ok, max_days):
    age = (dt.datetime.now(dt.timezone.utc) - stamp).days
    status = "fail" if not ok else "warn" if age >= max_days else "pass"
    return status, f"Reported {'success' if ok else 'failure'} at {stamp.isoformat()} ({age} days ago)"


def evidence_dir(root):
    system = root / "var/lib/fahimos/evidence"
    if root == Path("/") and not system.exists():
        workspace = Path(os.environ.get("FAHIMOS_HOME") or Path.home() / ".local/share/fahimos")
        local = workspace / "evidence"
        if local.is_dir():
            return local
    return system


def job_result(root, name, max_days):
    path = evidence_dir(root) / (name + ".json")
    try:
        with path.open("rb") as f:
            data = f.read(4097)
        if len(data) > 4096:
            raise ValueError()
        record = json.loads(data)
        if type(record) is not dict or type(record.get("ok")) is not bool or not isinstance(record.get("checkedAt"), str):
            raise ValueError()
        return dated_result(checked_at(record["checkedAt"]), record["ok"], max_days)
    except FileNotFoundError:
        return "skip", "No local result provided"
    except (OSError, ValueError, OverflowError):
        return "error", "Unreadable or invalid local result"


def lynis_result(root):
    path = root / "var/log/lynis-report.dat"
    if not path.exists():
        path = evidence_dir(root) / "lynis-report.dat"
    try:
        with path.open("rb") as f:
            raw = f.read(4_000_001)
        if len(raw) > 4_000_000:
            raise ValueError()
        report = raw.decode("utf-8")
        end = re.search(r"^report_datetime_end=(.+)$", report, re.M)
        if not end:
            return "skip", "Lynis report has no completion timestamp"
        stamp = dt.datetime.strptime(end[1], "%Y-%m-%d %H:%M:%S").astimezone()
        checked_at(stamp.isoformat())
        age = dt.datetime.now(dt.timezone.utc) - stamp
        return ("warn" if age > dt.timedelta(days=7) else "pass",
                f"Last completed Lynis audit: {stamp.isoformat()}")
    except FileNotFoundError:
        return "skip", "No local Lynis report provided"
    except (OSError, ValueError, OverflowError):
        return "error", "Unreadable or invalid Lynis report"


def wireguard_addresses(root):
    interfaces = set()
    for dev in (root / "sys/class/net").glob("*"):
        try:
            if "DEVTYPE=wireguard" in (dev / "uevent").read_text().splitlines():
                interfaces.add(dev.name)
        except OSError:
            continue
    addresses = set()
    if not interfaces:
        return addresses
    try:
        for line in (root / "proc/net/if_inet6").read_text().splitlines():
            fields = line.split()
            if len(fields) == 6 and fields[-1] in interfaces:
                addresses.add(ipaddress.IPv6Address(bytes.fromhex(fields[0])))
    except (OSError, ValueError):
        pass
    if root == Path("/"):
        import fcntl
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for name in interfaces:
                try:
                    req = struct.pack("256s", name.encode()[:15])
                    reply = fcntl.ioctl(sock, 0x8915, req)  # Linux SIOCGIFADDR
                    addresses.add(ipaddress.IPv4Address(reply[20:24]))
                except OSError:
                    continue
    return addresses


def bind_scope(raw, tunnels):
    # /proc/net/tcp{,6} prints each native-endian 32-bit word separately.
    packed = b"".join(int(raw[i:i + 8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(raw), 8))
    addr = ipaddress.ip_address(packed)
    addr = getattr(addr, "ipv4_mapped", None) or addr
    if addr.is_loopback:
        return "loopback"
    if addr.is_unspecified:
        return "all interfaces"
    if addr in tunnels:
        return "WireGuard"
    return "private address" if addr.is_private else "specific address"


def tls_observation(host):
    """One explicit, certificate-validated TLS handshake for an operator-specified host."""
    import ssl
    if len(host) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label, re.I | re.ASCII)
                                   for label in host.split(".")):
        raise ValueError("Provide a DNS hostname without a port, path or URL scheme")
    record = {"host": host.lower(), "checkedAt": dt.datetime.now(dt.timezone.utc).isoformat()}
    try:
        with socket.create_connection((host, 443), timeout=5) as conn:
            with ssl.create_default_context().wrap_socket(conn, server_hostname=host) as tls:
                expiry = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
        record.update(result="verified", expiresAt=dt.datetime.fromtimestamp(expiry, dt.timezone.utc).isoformat())
    except ssl.SSLCertVerificationError:
        record.update(result="invalid")
    except OSError:
        record.update(result="unavailable")
    return record


def served_certificates(root):
    for path in sorted((evidence_dir(root) / "tls").glob("*.json")):
        try:
            with path.open("rb") as f:
                raw = f.read(4097)
            if len(raw) > 4096:
                raise ValueError()
            record = json.loads(raw)
            if record["host"] != path.stem:
                raise ValueError()
            stamp = checked_at(record["checkedAt"])
            result = record["result"]
            if result == "unavailable":
                status, detail = "error", "TLS connection unavailable"
            elif result == "invalid":
                status, detail = "fail", "Certificate validation failed"
            elif result == "verified":
                expiry = dt.datetime.fromisoformat(record["expiresAt"].replace("Z", "+00:00"))
                days = (expiry - dt.datetime.now(dt.timezone.utc)).days
                status = "fail" if days < 0 else "warn" if days < 21 else "pass"
                detail = f"Presented certificate expires {expiry.date()} ({days} days)"
                if status == "pass" and dt.datetime.now(dt.timezone.utc) - stamp > dt.timedelta(days=1):
                    status, detail = "warn", detail + " · observation older than 24 hours"
            else:
                raise ValueError()
            yield path.stem, status, f"{detail} · observed {stamp.isoformat()}"
        except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
            yield path.stem, "error", "Invalid TLS observation"
