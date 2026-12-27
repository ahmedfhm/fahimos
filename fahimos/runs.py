"""Stored check runs: a separate runs.sqlite next to the compliance workspace."""
import datetime as dt
import json
import socket
import tempfile
import sqlite3
import uuid
from pathlib import Path
from .checks import STATUS_LABELS, STATUS_ORDER, profile_label, summary, verdict


def stamp():
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


class Runs:
    def __init__(self, folder):
        folder = Path(folder)
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.db = sqlite3.connect(folder / "runs.sqlite", isolation_level=None, timeout=5)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, started TEXT, finished TEXT, profile TEXT, host TEXT, status TEXT, summary TEXT, report TEXT);
        CREATE TABLE IF NOT EXISTS checks(run TEXT REFERENCES runs, seq INTEGER, category TEXT, target TEXT, title TEXT, status TEXT, evidence TEXT, remediation TEXT, PRIMARY KEY(run,seq));
        """)
        # a run that never finished (crash, Ctrl+C) is marked, never left "running"
        self.db.execute("UPDATE runs SET status='interrupted' WHERE status='running'")

    def start(self, profile):
        rid = uuid.uuid4().hex[:12]
        self.db.execute("INSERT INTO runs VALUES(?,?,NULL,?,?,'running','{}','')", (rid, stamp(), profile, socket.gethostname()))
        return rid

    def add(self, rid, checks):
        n = self.db.execute("SELECT COUNT(*) FROM checks WHERE run=?", (rid,)).fetchone()[0]
        self.db.executemany("INSERT INTO checks VALUES(?,?,?,?,?,?,?,?)",
                            [(rid, n + i, c["category"], c["target"], c["title"], c["status"], c["evidence"], c["remediation"]) for i, c in enumerate(checks)])

    def finish(self, rid, report=""):
        s = summary(self.checks(rid))
        self.db.execute("UPDATE runs SET finished=?, status='completed', summary=?, report=? WHERE id=?", (stamp(), json.dumps(s), report, rid))

    def cancel(self, rid):
        self.db.execute("UPDATE runs SET status='interrupted', finished=? WHERE id=? AND status='running'", (stamp(), rid))

    def set_report(self, rid, report):
        self.db.execute("UPDATE runs SET report=? WHERE id=?", (report, rid))

    def get(self, rid):
        row = self.db.execute("SELECT * FROM runs WHERE id=?", (rid,)).fetchone()
        if not row:
            raise ValueError("Unknown run")
        r = dict(row)
        r["summary"] = json.loads(r["summary"] or "{}")
        return r

    def list(self, limit=50):
        out = []
        for row in self.db.execute("SELECT * FROM runs ORDER BY started DESC LIMIT ?", (limit,)):
            r = dict(row)
            r["summary"] = json.loads(r["summary"] or "{}")
            out.append(r)
        return out

    def checks(self, rid):
        rows = [dict(r) for r in self.db.execute("SELECT * FROM checks WHERE run=? ORDER BY seq", (rid,))]
        return sorted(rows, key=lambda c: (STATUS_ORDER.index(c["status"]), c["category"], c["target"]))


def duration(run):
    try:
        secs = (dt.datetime.fromisoformat(run["finished"]) - dt.datetime.fromisoformat(run["started"])).total_seconds()
    except (TypeError, ValueError):
        return ""
    return f"{secs:.0f} s" if secs < 120 else f"{secs / 60:.0f} min"


def markdown(run, checks):
    s = summary(checks)
    lines = [f"# FAHIMOS server check · {run['host']}", "",
             f"- Check: {profile_label(run['profile'])}", f"- Started: {run['started']}",
             f"- Finished: {run['finished'] or '—'}", f"- Result: {verdict(s)[1]}",
             "- Counts: " + " · ".join(f"{STATUS_LABELS[k]} {s[k]}" for k in STATUS_ORDER), "",
             "Read-only check of local files, /proc and the Docker socket. Nothing was changed on the server.", ""]
    for status in STATUS_ORDER:
        group = [c for c in checks if c["status"] == status]
        if not group:
            continue
        lines += [f"## {STATUS_LABELS[status]} ({len(group)})", ""]
        for c in group:
            lines.append(f"- **{c['title']}** · {c['target']} ({c['category']})  ")
            lines.append(f"  {c['evidence']}" + (f"  \n  Next step: {c['remediation']}" if c["remediation"] and status != "pass" else ""))
        lines.append("")
    return "\n".join(lines)


def write_private(path, body):
    """Replace even an existing export atomically with an owner-only file."""
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(body)
            f.close()
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)


def export(run, checks, folder):
    folder = Path(folder).expanduser()
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    base = folder / f"fahimos-{run['host']}-{run['started'][:19].replace(':', '').replace('T', '-')}-{run['id']}"
    write_private(Path(str(base) + ".md"), markdown(run, checks))
    write_private(Path(str(base) + ".json"), json.dumps({"format": 1, "run": run, "checks": checks}, ensure_ascii=False, indent=2))
    return str(base) + ".md"
