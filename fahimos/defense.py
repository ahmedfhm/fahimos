"""Explicit local scanner jobs. Keep raw records and file names out of reports."""
import asyncio
import datetime as dt
import json
import tempfile
import os
import signal
from pathlib import Path

if __name__ != "__main__":
    from .checks import C
else:
    # The standalone systemd collector needs only the verdict.
    def C(category, target, title, status, evidence, remediation=""):
        return {"status": status}

SCANNERS = {
    "rkhunter": ("Rootkit Hunter", "rkhunter", ["--check", "--skip-keypress", "--report-warnings-only", "--nocolors", "--nolog"]),
    "chkrootkit": ("chkrootkit", "chkrootkit", ["-q"]),
    "clamav": ("ClamAV", "clamscan", ["--recursive", "--infected", "--follow-dir-symlinks=0",
                                       "--follow-file-symlinks=0", "--cross-fs=no", "/tmp", "/var/tmp"]),
}
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"


def executable(tool):
    for directory in SYSTEM_PATH.split(":"):
        path = Path(directory) / SCANNERS[tool][1]
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    return None


def result(tool, code, lines):
    name = SCANNERS[tool][0]
    target = "/tmp and /var/tmp" if tool == "clamav" else "local system"
    if tool == "clamav" and code == 1:
        return C("malware", target, name, "fail", "ClamAV reported a detection in temporary files.",
                 "Review the scanner locally. Isolate confirmed malicious files after investigation.")
    if lines and (tool == "chkrootkit" and code == 0 or tool == "rkhunter" and code in (0, 1)):
        return C("malware", target, name, "warn", f"{lines} lines of diagnostic output. Review locally.",
                 "Check the original scanner diagnostics and confirm any alert before taking action.")
    if code != 0:
        return C("malware", target, name, "error", f"Scan incomplete (exit {code}).",
                 "Check signatures, permissions and the scanner configuration.")
    return C("malware", target, name, "pass", "Scanner completed without reported alerts in this scope.")


async def scan(tool, timeout=600):
    name, binary, args = SCANNERS[tool]
    path = executable(tool)
    if not path:
        package = "clamav" if tool == "clamav" else binary
        return C("malware", binary, name, "skip", "Optional engine unavailable.",
                 f"On Debian or Ubuntu install {package} and review its configuration.")
    if tool != "clamav" and os.geteuid() != 0:
        return C("malware", binary, name, "skip", "System-wide inspection requires root.",
                 "An administrator can run the malware profile from a trusted installation.")
    try:
        proc = await asyncio.create_subprocess_exec(
            path, *args, cwd="/", env={"PATH": SYSTEM_PATH, "LC_ALL": "C", "HOME": str(Path.home())},
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT, start_new_session=True)
    except OSError:
        return C("malware", binary, name, "error", "Unable to start scanner.")

    async def collect():
        lines = 0
        partial = False
        while chunk := await proc.stdout.read(65536):
            lines += chunk.count(b"\n")
            partial = not chunk.endswith(b"\n")
        return result(tool, await proc.wait(), lines + int(partial))

    try:
        return await asyncio.wait_for(collect(), timeout)
    except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        await proc.communicate()
        if isinstance(exc, asyncio.CancelledError):
            raise
        return C("malware", binary, name, "error", "Scanner exceeded its time limit.")


def scheduled_results(root=Path("/")):
    from .audit_evidence import checked_at

    for key, (name, _, _) in SCANNERS.items():
        path = root / "var/lib/fahimos-malware" / (key + ".json")
        status, message = "error", "Invalid scheduled scan record."
        try:
            with path.open("rb") as stream:
                raw = stream.read(1025)
            if len(raw) > 1024:
                raise ValueError()
            record = json.loads(raw)
            stamp = checked_at(record["checkedAt"])
            state = record["status"]
            if record["engine"] != key or state not in ("pass", "fail", "error", "warn", "skip"):
                raise ValueError()
            status = state
            message = stamp.isoformat() + " · " + {
                "pass": "No alerts in scope.", "fail": "Detection reported. Investigate locally.",
                "error": "Incomplete scan.", "warn": "Diagnostics require review.",
                "skip": "Engine unavailable or permission missing.",
            }[state]
            if dt.datetime.now(dt.timezone.utc) - stamp >= dt.timedelta(hours=36):
                message = "Stale · " + message
                if status in ("pass", "skip"):
                    status = "warn"
        except FileNotFoundError:
            status, message = "skip", "No scheduled result."
        except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
            pass
        yield C("malware", "scheduled/" + key, name, status, message,
                "Review fahimos-malware.timer, scanner configuration and local diagnostics.")


async def collect_daily(directory):
    for key in SCANNERS:
        try:
            status = (await scan(key))["status"]
        except Exception:
            status = "error"
        record = {"engine": key, "status": status, "checkedAt": dt.datetime.now(dt.timezone.utc).isoformat()}
        with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as out:
            json.dump(record, out)
        os.chmod(out.name, 0o644)
        os.replace(out.name, directory / (key + ".json"))


if __name__ == "__main__":
    asyncio.run(collect_daily(Path("/var/lib/fahimos-malware")))
