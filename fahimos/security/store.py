"""Security Center database: the single source of truth.

Audits are append-only: once finished they are never modified. Every detection of a
finding is stored as a sighting of a specific audit, so history is never overwritten.
"""
import datetime as dt
import hashlib
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from . import lifecycle as L
from .sanitize import clean

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS audits(
  id TEXT PRIMARY KEY, kind TEXT, started TEXT, finished TEXT, duration REAL, status TEXT,
  scope TEXT, config TEXT, tools TEXT, errors TEXT, summary TEXT, requested_by TEXT, verifies TEXT);
CREATE TABLE IF NOT EXISTS coverage(
  audit TEXT REFERENCES audits, tool TEXT, asset TEXT, version TEXT, status TEXT, error TEXT,
  duration REAL, found INTEGER, PRIMARY KEY(audit, tool, asset));
CREATE TABLE IF NOT EXISTS findings(
  id TEXT PRIMARY KEY, fingerprint TEXT UNIQUE, title TEXT, description TEXT, tool TEXT, rule TEXT,
  category TEXT, asset_type TEXT, asset TEXT, project TEXT, file TEXT, line INTEGER, commit_sha TEXT,
  package TEXT, package_version TEXT, evidence TEXT, cve TEXT, cwe TEXT, cvss REAL, epss REAL,
  severity TEXT, impact TEXT, confidence TEXT, recommendation TEXT, acceptance TEXT, refs TEXT,
  owner TEXT, owner_kind TEXT, status TEXT, version INTEGER, first_seen TEXT, last_seen TEXT,
  first_audit TEXT, last_audit TEXT, lock_by TEXT, lock_until TEXT, risk_expires TEXT, resolved_at TEXT);
CREATE INDEX IF NOT EXISTS f_status ON findings(status);
CREATE TABLE IF NOT EXISTS sightings(
  finding TEXT REFERENCES findings, audit TEXT REFERENCES audits, tool TEXT, at TEXT, evidence TEXT,
  line INTEGER, commit_sha TEXT, PRIMARY KEY(finding, audit, tool));
CREATE TABLE IF NOT EXISTS builtin_passes(
  audit TEXT REFERENCES audits, asset TEXT, rule TEXT, PRIMARY KEY(audit,asset,rule));
CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY, finding TEXT, at TEXT, actor TEXT, actor_kind TEXT, action TEXT,
  before TEXT, after TEXT, note TEXT, audit TEXT);
CREATE TABLE IF NOT EXISTS deps(finding TEXT, depends_on TEXT, PRIMARY KEY(finding, depends_on));
CREATE TABLE IF NOT EXISTS remediations(
  id INTEGER PRIMARY KEY, finding TEXT, at TEXT, actor TEXT, actor_kind TEXT, summary TEXT, plan TEXT);
CREATE TABLE IF NOT EXISTS links(
  id INTEGER PRIMARY KEY, finding TEXT, kind TEXT, ref TEXT, url TEXT, at TEXT, actor TEXT, actor_kind TEXT);
CREATE TABLE IF NOT EXISTS verifications(
  id INTEGER PRIMARY KEY, finding TEXT, requested_at TEXT, requested_by TEXT, audit TEXT,
  done_at TEXT, result TEXT, evidence TEXT);
CREATE TABLE IF NOT EXISTS tokens(
  id TEXT PRIMARY KEY, name TEXT, kind TEXT, hash TEXT UNIQUE, created TEXT, revoked TEXT, last_used TEXT);
"""
FIELDS_HUMAN = {"title", "description", "severity", "impact", "confidence", "recommendation", "acceptance",
                "owner", "owner_kind", "project", "risk_expires"}


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def j(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def tool_family(tool):
    return {"opengrep": "semgrep", "testssl.sh": "tls", "testssl": "tls", "sslyze": "tls"}.get(tool, tool)


def fingerprint(f):
    """Stable identity across audits and tools. Same CVE in the same package on the same asset is one
    finding whether Trivy, Grype or OSV-Scanner reported it; same secret location is one finding for
    Gitleaks and TruffleHog."""
    if f.get("key"):
        parts = ["key", f["asset"], f["key"]]
    elif f.get("cve") and f.get("package"):
        parts = ["vuln", f["asset"], f["package"], f["cve"]]
    elif f.get("category") == "secret":
        parts = ["secret", f["asset"], f.get("file", ""), str(f.get("line") or ""), f.get("commit") or ""]
    else:
        parts = [tool_family(f["tool"]), f.get("rule", ""), f["asset"], f.get("file", ""),
                 f.get("package", ""), f.get("cve", "")]
    return hashlib.sha256("\x1f".join(str(p) for p in parts).encode()).hexdigest()


class Conflict(ValueError):
    pass


class Forbidden(PermissionError):
    pass


class SecurityStore:
    def __init__(self, folder):
        folder = Path(folder)
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = folder / "security.sqlite"
        self.db = sqlite3.connect(self.path, isolation_level=None, timeout=10, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        with self.tx():
            if "severity" not in {col[1] for col in self.db.execute("PRAGMA table_info(sightings)")}:
                self.db.execute("ALTER TABLE sightings ADD COLUMN severity TEXT")
                self.db.execute("UPDATE sightings SET severity=(SELECT severity FROM findings WHERE id=sightings.finding)")
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    # ---------------------------------------------------------------- basics
    @contextmanager
    def tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def rows(self, sql, *params):
        return [dict(r) for r in self.db.execute(sql, params)]

    def one(self, sql, *params):
        r = self.db.execute(sql, params).fetchone()
        return dict(r) if r else None

    def setting(self, key, default=None):
        r = self.one("SELECT value FROM meta WHERE key=?", "setting:" + key)
        return json.loads(r["value"]) if r else default

    def set_setting(self, key, value):
        self.db.execute("INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        ("setting:" + key, j(value)))

    def _next_id(self):
        r = self.one("SELECT value FROM meta WHERE key='finding_seq'")
        n = int(r["value"]) + 1 if r else 1
        self.db.execute("INSERT INTO meta VALUES('finding_seq',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(n),))
        return f"FND-{n:06d}"

    def _event(self, fid, actor, kind, action, before=None, after=None, note="", audit=None):
        self.db.execute("INSERT INTO events(finding,at,actor,actor_kind,action,before,after,note,audit) VALUES(?,?,?,?,?,?,?,?,?)",
                        (fid, now(), actor, kind, action, j(before) if before is not None else None,
                         j(after) if after is not None else None, clean(note, 2000), audit))

    # ---------------------------------------------------------------- audits
    def start_audit(self, kind="scan", scope=None, config=None, requested_by="operator", verifies=None):
        aid = "AUD-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)
        self.db.execute("INSERT INTO audits(id,kind,started,status,scope,config,tools,errors,summary,requested_by,verifies) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                        (aid, kind, now(), "running", j(scope or {}), j(config or {}), "{}", "[]", "{}", requested_by, verifies))
        return aid

    def _running(self, aid):
        a = self.one("SELECT status FROM audits WHERE id=?", aid)
        if not a:
            raise ValueError("Unknown audit")
        if a["status"] != "running":
            raise Conflict("Audit already finished; history is immutable")

    def record_tool(self, aid, tool, asset, version="", status="ok", error="", duration=0.0, found=0):
        self._running(aid)
        self.db.execute("INSERT OR REPLACE INTO coverage VALUES(?,?,?,?,?,?,?,?)",
                        (aid, tool, asset, version or "", status, clean(error, 2000), duration, found))

    def record_builtin_passes(self, aid, asset, rules):
        with self.tx():
            self._running(aid)
            self.db.executemany("INSERT OR IGNORE INTO builtin_passes VALUES(?,?,?)",
                                ((aid, asset, rule) for rule in rules))

    def _checked_absence(self, aid, finding):
        if finding["tool"] != "fahimos":
            return True
        return bool(self.one("SELECT 1 FROM builtin_passes WHERE audit=? AND asset=? AND rule=?",
                             aid, finding["asset"], finding["rule"]))

    def ingest(self, aid, findings):
        """Store the normalised findings of one tool run. Returns {new, seen, reopened}."""
        self._running(aid)
        counts = {"new": 0, "seen": 0, "reopened": 0}
        ts = now()
        with self.tx():
            self._expire_risks()
            for f in findings:
                f = normalise(f)
                fp = fingerprint(f)
                cur = self.one("SELECT * FROM findings WHERE fingerprint=?", fp)
                if cur is None:
                    fid = self._next_id()
                    row = {"id": fid, "fingerprint": fp, "title": f["title"], "description": f["description"],
                           "tool": f["tool"], "rule": f["rule"], "category": f["category"], "asset_type": f["asset_type"],
                           "asset": f["asset"], "project": f["project"], "file": f["file"], "line": f["line"],
                           "commit_sha": f["commit"], "package": f["package"], "package_version": f["package_version"],
                           "evidence": f["evidence"], "cve": f["cve"], "cwe": f["cwe"], "cvss": f["cvss"], "epss": f["epss"],
                           "severity": f["severity"], "impact": f["impact"], "confidence": f["confidence"],
                           "recommendation": f["recommendation"], "acceptance": f["acceptance"], "refs": j(f["references"]),
                           "owner": "", "owner_kind": "", "status": L.OPEN, "version": 1, "first_seen": ts, "last_seen": ts,
                           "first_audit": aid, "last_audit": aid, "lock_by": None, "lock_until": None,
                           "risk_expires": None, "resolved_at": None}
                    self.db.execute(f"INSERT INTO findings({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))
                    self._event(fid, f["tool"], "system", "detected", None, {"status": L.OPEN, "severity": f["severity"]}, audit=aid)
                    counts["new"] += 1
                else:
                    fid = cur["id"]
                    upd = {"last_seen": ts, "last_audit": aid, "evidence": f["evidence"] or cur["evidence"],
                           "line": f["line"] or cur["line"], "commit_sha": f["commit"] or cur["commit_sha"]}
                    for k in ("cvss", "epss", "cwe"):           # enrich, never erase
                        if f[k] not in (None, "") and cur[k] in (None, ""):
                            upd[k] = f[k]
                    if f["tool"] == "fahimos" and f["severity"] != cur["severity"]:
                        manual = self.one("SELECT 1 FROM events WHERE finding=? AND action='edited' "
                                          "AND json_type(after, '$.severity') IS NOT NULL", fid)
                        if not manual:
                            upd.update(severity=f["severity"], version=cur["version"] + 1)
                            self._event(fid, "fahimos", "system", "reclassified", {"severity": cur["severity"]},
                                        {"severity": f["severity"]}, audit=aid)
                    if cur["status"] == L.RESOLVED:
                        upd.update(status=L.REOPENED, version=cur["version"] + 1, resolved_at=None)
                        self._event(fid, f["tool"], "system", "reopened", {"status": L.RESOLVED}, {"status": L.REOPENED},
                                    "Detected again after it was resolved", audit=aid)
                        counts["reopened"] += 1
                    self.db.execute(f"UPDATE findings SET {','.join(k + '=?' for k in upd)} WHERE id=?", (*upd.values(), fid))
                    counts["seen"] += 1
                severity = row["severity"] if cur is None else upd.get("severity", cur["severity"])
                self.db.execute("INSERT OR REPLACE INTO sightings(finding,audit,tool,at,evidence,line,commit_sha,severity) "
                                "VALUES(?,?,?,?,?,?,?,?)", (fid, aid, f["tool"], ts, f["evidence"], f["line"], f["commit"], severity))
        return counts

    def finish_audit(self, aid, status="completed", errors=None):
        """Close the audit, then settle verifications: a finding waiting for verification whose
        tool and asset were covered by this audit and that was not seen again is resolved."""
        self._running(aid)
        with self.tx():
            started = self.one("SELECT started FROM audits WHERE id=?", aid)["started"]
            cov = self.rows("SELECT tool, asset, version, status FROM coverage WHERE audit=?", aid)
            covered = {(tool_family(c["tool"]), c["asset"]) for c in cov if c["status"] == "ok"}
            seen = {r["finding"] for r in self.rows("SELECT DISTINCT finding FROM sightings WHERE audit=?", aid)}
            if status == "completed":
                waiting = self.rows("SELECT * FROM findings WHERE status IN (?,?) OR id IN "
                                    "(SELECT finding FROM verifications WHERE result='requested')",
                                    L.PENDING_REVIEW, L.PENDING_VERIFICATION)
                for f in waiting:
                    tools = {tool_family(r["tool"]) for r in self.rows("SELECT DISTINCT tool FROM sightings WHERE finding=?", f["id"])}
                    if not any((t, f["asset"]) in covered for t in tools):
                        continue
                    versions = {c["tool"]: c["version"] for c in cov}
                    if f["id"] not in seen and not self._checked_absence(aid, f):
                        continue
                    if f["id"] in seen:
                        result, evidence = "still_present", f"Detected again by audit {aid}"
                    else:
                        result, evidence = "fixed", f"Not detected by audit {aid} (tools: {j(versions)})"
                    open_req = self.one("SELECT id FROM verifications WHERE finding=? AND result='requested' ORDER BY id DESC", f["id"])
                    if open_req:
                        self.db.execute("UPDATE verifications SET audit=?, done_at=?, result=?, evidence=? WHERE id=?",
                                        (aid, now(), result, evidence, open_req["id"]))
                    else:
                        self.db.execute("INSERT INTO verifications(finding,requested_at,requested_by,audit,done_at,result,evidence) "
                                        "VALUES(?,?,?,?,?,?,?)", (f["id"], started, "system", aid, now(), result, evidence))
                    self._event(f["id"], "verifier", "system", "verification", None, {"result": result}, evidence, audit=aid)
                    if f["status"] == L.PENDING_VERIFICATION:
                        target = L.RESOLVED if result == "fixed" else L.IN_PROGRESS
                        self.db.execute("UPDATE findings SET status=?, version=version+1, resolved_at=?, lock_by=NULL, lock_until=NULL WHERE id=?",
                                        (target, now() if target == L.RESOLVED else None, f["id"]))
                        self._event(f["id"], "verifier", "system", "status", {"status": f["status"]}, {"status": target},
                                    "Verified fixed" if target == L.RESOLVED else "Verification failed: still present", audit=aid)
            fin = now()
            dur = (dt.datetime.fromisoformat(fin) - dt.datetime.fromisoformat(started)).total_seconds()
            summary = {"tools": len({c["tool"] for c in cov}), "findings_seen": len(seen),
                       "by_severity": {s: n for s, n in self.db.execute(
                           "SELECT s.severity, COUNT(DISTINCT s.finding) FROM sightings s WHERE s.audit=? "
                           "GROUP BY s.severity", (aid,))},
                       "new": len(self.rows("SELECT id FROM findings WHERE first_audit=?", aid))}
            self.db.execute("UPDATE audits SET finished=?, duration=?, status=?, errors=?, summary=?, tools=? WHERE id=?",
                            (fin, dur, status, j(errors or []), j(summary),
                             j({c["tool"]: c["version"] for c in cov}), aid))
        return self.audit(aid)

    def audit(self, aid):
        a = self.one("SELECT * FROM audits WHERE id=?", aid)
        if not a:
            raise ValueError("Unknown audit")
        for k in ("scope", "config", "tools", "errors", "summary"):
            a[k] = json.loads(a[k] or "null")
        a["coverage"] = self.rows("SELECT tool, asset, version, status, error, duration, found FROM coverage WHERE audit=?", aid)
        return a

    def list_audits(self, limit=100):
        out = []
        for a in self.rows("SELECT id FROM audits ORDER BY started DESC, id DESC LIMIT ?", limit):
            x = self.audit(a["id"])
            x.pop("coverage")
            out.append(x)
        return out

    def audit_results(self, aid):
        a = self.audit(aid)
        a["findings"] = self.rows("SELECT f.id, f.title, s.severity, f.status, f.asset, f.tool AS first_tool, s.tool, s.evidence "
                                  "FROM sightings s JOIN findings f ON f.id=s.finding WHERE s.audit=? ORDER BY f.id", aid)
        return a

    def diff(self, older, newer):
        """New, persistent, fixed (not seen although covered) and reopened findings between two audits."""
        def seen(a):
            return {r["finding"] for r in self.rows("SELECT DISTINCT finding FROM sightings WHERE audit=?", a)}
        a, b = seen(older), seen(newer)
        covered = {(tool_family(c["tool"]), c["asset"]) for c in self.rows("SELECT tool, asset FROM coverage WHERE audit=? AND status='ok'", newer)}
        fixed = []
        for fid in sorted(a - b):
            f = self.one("SELECT asset,tool,rule FROM findings WHERE id=?", fid)
            tools = {tool_family(r["tool"]) for r in self.rows("SELECT DISTINCT tool FROM sightings WHERE finding=?", fid)}
            if any((t, f["asset"]) in covered for t in tools) and self._checked_absence(newer, f):
                fixed.append(fid)
        reopened = sorted({r["finding"] for r in self.rows("SELECT finding FROM events WHERE audit=? AND action='reopened'", newer)})
        new = sorted(fid for fid in b - a if self.one("SELECT first_audit FROM findings WHERE id=?", fid)["first_audit"] == newer)
        return {"older": older, "newer": newer, "new": new, "persistent": sorted(a & b), "fixed": fixed,
                "reopened": reopened, "not_covered": sorted(set(a - b) - set(fixed))}

    # -------------------------------------------------------------- findings
    def _expire_risks(self):
        today = now()[:10]
        for f in self.rows("SELECT id FROM findings WHERE status=? AND risk_expires IS NOT NULL AND risk_expires < ?", L.ACCEPTED_RISK, today):
            self.db.execute("UPDATE findings SET status=?, version=version+1 WHERE id=?", (L.REOPENED, f["id"]))
            self._event(f["id"], "system", "system", "status", {"status": L.ACCEPTED_RISK}, {"status": L.REOPENED}, "Accepted risk expired")

    def get(self, fid):
        f = self.one("SELECT * FROM findings WHERE id=?", fid)
        if not f:
            raise KeyError(f"Unknown finding {fid}")
        f["refs"] = json.loads(f["refs"] or "[]")
        f["depends_on"] = [r["depends_on"] for r in self.rows("SELECT depends_on FROM deps WHERE finding=?", fid)]
        f["tools"] = [r["tool"] for r in self.rows("SELECT DISTINCT tool FROM sightings WHERE finding=?", fid)]
        f["links"] = self.rows("SELECT kind, ref, url, at, actor FROM links WHERE finding=? ORDER BY id", fid)
        f["remediations"] = self.rows("SELECT at, actor, actor_kind, summary, plan FROM remediations WHERE finding=? ORDER BY id", fid)
        f["verifications"] = self.rows("SELECT requested_at, requested_by, audit, done_at, result, evidence FROM verifications WHERE finding=? ORDER BY id", fid)
        f["locked"] = bool(f["lock_by"] and f["lock_until"] and f["lock_until"] > now())
        return f

    def find(self, status=None, severity=None, tool=None, asset=None, project=None, owner=None, category=None,
             since=None, until=None, text=None, active_only=False, limit=500):
        sql, args = ["SELECT * FROM findings WHERE 1=1"], []
        for col, val in (("status", status), ("severity", severity), ("asset", asset), ("project", project),
                         ("owner", owner), ("category", category)):
            if val:
                vals = val if isinstance(val, (list, tuple, set)) else [val]
                sql.append(f"AND {col} IN ({','.join('?' * len(vals))})")
                args += list(vals)
        if tool:
            sql.append("AND id IN (SELECT finding FROM sightings WHERE tool=?)")
            args.append(tool)
        if since:
            sql.append("AND last_seen >= ?"); args.append(since)
        if until:
            sql.append("AND first_seen <= ?"); args.append(until)
        if text:
            sql.append("AND (title LIKE ? OR id LIKE ? OR cve LIKE ? OR asset LIKE ?)"); args += [f"%{text}%"] * 4
        if active_only:
            sql.append(f"AND status IN ({','.join('?' * len(L.ACTIVE))})"); args += list(L.ACTIVE)
        sql.append("ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id LIMIT ?")
        args.append(limit)
        self._expire_risks()
        return self.rows(" ".join(sql), *args)

    def history(self, fid):
        self.get(fid)
        out = self.rows("SELECT seq, at, actor, actor_kind, action, before, after, note, audit FROM events WHERE finding=? ORDER BY seq", fid)
        for e in out:
            e["before"] = json.loads(e["before"]) if e["before"] else None
            e["after"] = json.loads(e["after"]) if e["after"] else None
        return out

    def evidence(self, fid):
        self.get(fid)
        return self.rows("SELECT audit, tool, at, line, commit_sha, evidence FROM sightings WHERE finding=? ORDER BY at", fid)

    def _check_version(self, f, version):
        if version is not None and int(version) != f["version"]:
            raise Conflict(f"{f['id']} changed (version {f['version']}, you sent {version}); reload it first")

    def _require_lock(self, f, actor, kind):
        if kind == "agent":
            if not (f["lock_by"] == actor and f["lock_until"] and f["lock_until"] > now()):
                raise Forbidden(f"Claim {f['id']} first (claim_finding); agents may only change findings they hold")

    def transition(self, fid, target, actor, kind="human", reason="", version=None, risk_expires=None):
        if target not in L.STATES:
            raise ValueError(f"Unknown status {target}")
        if target == L.RESOLVED:
            raise Forbidden("Resolved is set only by a verification audit that no longer detects the problem")
        with self.tx():
            self._expire_risks()
            f = self.get(fid)
            self._check_version(f, version)
            if not L.allowed(kind, f["status"], target):
                raise Forbidden(f"{kind} may not move {fid} from {f['status']} to {target}")
            if target in L.NEEDS_REASON and not reason.strip():
                raise ValueError(f"A reason is required for {target}")
            self._require_lock(f, actor, kind)
            if target == L.ACCEPTED_RISK:
                if not risk_expires:
                    raise ValueError("Accepted Risk needs an expiry date (YYYY-MM-DD)")
                dt.date.fromisoformat(risk_expires)
            if target == L.IN_PROGRESS:
                pending = [d for d in f["depends_on"] if self.one("SELECT status FROM findings WHERE id=?", d)["status"] not in L.CLOSED]
                if pending and kind == "agent":
                    raise Forbidden(f"Blocked by unresolved dependencies: {', '.join(pending)}")
            if target == L.PENDING_REVIEW and kind == "agent":
                if not (f["remediations"] or f["links"]):
                    raise ValueError("Propose a remediation or attach a commit/PR before asking for review")
            if target == L.PENDING_VERIFICATION and kind == "human":
                last_author = self.one("SELECT actor FROM events WHERE finding=? AND after LIKE ? ORDER BY seq DESC LIMIT 1",
                                       fid, f'%"{L.PENDING_REVIEW}"%')
                if last_author and last_author["actor"] == actor:
                    raise Forbidden("The author of a fix cannot approve it; another person must review")
            upd = {"status": target, "version": f["version"] + 1}
            if target == L.ACCEPTED_RISK:
                upd["risk_expires"] = risk_expires
            if target in (L.PENDING_REVIEW, L.FALSE_POSITIVE, L.ACCEPTED_RISK):
                upd.update(lock_by=None, lock_until=None)
            if target == L.REOPENED:
                upd["resolved_at"] = None
            self.db.execute(f"UPDATE findings SET {','.join(k + '=?' for k in upd)} WHERE id=?", (*upd.values(), fid))
            self._event(fid, actor, kind, "status", {"status": f["status"]}, {"status": target}, reason)
            if target == L.PENDING_VERIFICATION:
                # A verification that already passed after the latest fix counts as the evidence.
                last_fix = max([x["at"] for x in f["links"]] + [x["at"] for x in f["remediations"]] or [""])
                ok = self.one("SELECT * FROM verifications WHERE finding=? AND result='fixed' AND done_at>=? ORDER BY id DESC",
                              fid, last_fix)
                if ok:
                    self.db.execute("UPDATE findings SET status=?, version=version+1, resolved_at=?, lock_by=NULL, lock_until=NULL WHERE id=?",
                                    (L.RESOLVED, now(), fid))
                    self._event(fid, "verifier", "system", "status", {"status": target}, {"status": L.RESOLVED},
                                f"Verified fixed by audit {ok['audit']} before approval", audit=ok["audit"])
        return self.get(fid)

    def claim(self, fid, actor, kind="agent", ttl_minutes=30):
        """Temporary exclusive lock so two agents never work the same finding."""
        ttl_minutes = max(1, min(int(ttl_minutes), 240))
        with self.tx():
            f = self.get(fid)
            if f["status"] in L.CLOSED:
                raise Conflict(f"{fid} is {f['status']}")
            if f["locked"] and f["lock_by"] != actor:
                raise Conflict(f"{fid} is claimed by {f['lock_by']} until {f['lock_until']}")
            until = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=ttl_minutes)).isoformat(timespec="seconds")
            upd = {"lock_by": actor, "lock_until": until, "owner": actor, "owner_kind": kind, "version": f["version"] + 1}
            if f["status"] in (L.OPEN, L.CONFIRMED, L.REOPENED):
                upd["status"] = L.ASSIGNED
            self.db.execute(f"UPDATE findings SET {','.join(k + '=?' for k in upd)} WHERE id=?", (*upd.values(), fid))
            self._event(fid, actor, kind, "claimed", {"status": f["status"], "owner": f["owner"]},
                        {"status": upd.get("status", f["status"]), "owner": actor, "lock_until": until})
        return self.get(fid)

    def release(self, fid, actor, kind="agent"):
        with self.tx():
            f = self.get(fid)
            if kind == "agent" and f["lock_by"] != actor:
                raise Forbidden("Only the holder can release a claim")
            self.db.execute("UPDATE findings SET lock_by=NULL, lock_until=NULL, version=version+1 WHERE id=?", (fid,))
            self._event(fid, actor, kind, "released")
        return self.get(fid)

    def update_fields(self, fid, fields, actor, kind="human", version=None, reason=""):
        if kind != "human":
            raise Forbidden("Agents propose changes with propose_remediation; they do not edit findings")
        bad = set(fields) - FIELDS_HUMAN
        if bad:
            raise ValueError(f"Not editable: {', '.join(sorted(bad))}")
        if "severity" in fields:
            fields["severity"] = L.norm_severity(fields["severity"])
        with self.tx():
            f = self.get(fid)
            self._check_version(f, version)
            clean_fields = {k: clean(v, 4000) if isinstance(v, str) else v for k, v in fields.items()}
            self.db.execute(f"UPDATE findings SET {','.join(k + '=?' for k in clean_fields)}, version=version+1 WHERE id=?",
                            (*clean_fields.values(), fid))
            self._event(fid, actor, kind, "edited", {k: f[k] for k in clean_fields}, clean_fields, reason)
        return self.get(fid)

    def assign(self, fid, owner, owner_kind, actor):
        with self.tx():
            f = self.get(fid)
            upd = {"owner": owner, "owner_kind": owner_kind, "version": f["version"] + 1}
            if f["status"] in (L.OPEN, L.CONFIRMED, L.REOPENED):
                upd["status"] = L.ASSIGNED
            self.db.execute(f"UPDATE findings SET {','.join(k + '=?' for k in upd)} WHERE id=?", (*upd.values(), fid))
            self._event(fid, actor, "human", "assigned", {"owner": f["owner"], "status": f["status"]},
                        {"owner": owner, "status": upd.get("status", f["status"])})
        return self.get(fid)

    def propose_remediation(self, fid, actor, kind, summary, plan=""):
        if not summary.strip():
            raise ValueError("A summary is required")
        with self.tx():
            f = self.get(fid)
            self._require_lock(f, actor, kind)
            self.db.execute("INSERT INTO remediations(finding,at,actor,actor_kind,summary,plan) VALUES(?,?,?,?,?,?)",
                            (fid, now(), actor, kind, clean(summary, 2000), clean(plan, 20000)))
            self._event(fid, actor, kind, "remediation_proposed", None, {"summary": clean(summary, 300)})
        return self.get(fid)

    def attach(self, fid, actor, kind, link_kind, ref, url=""):
        if link_kind not in ("commit", "pr", "issue"):
            raise ValueError("kind must be commit, pr or issue")
        if not ref.strip():
            raise ValueError("ref is required")
        with self.tx():
            f = self.get(fid)
            self._require_lock(f, actor, kind)
            self.db.execute("INSERT INTO links(finding,kind,ref,url,at,actor,actor_kind) VALUES(?,?,?,?,?,?,?)",
                            (fid, link_kind, clean(ref, 200), clean(url, 500), now(), actor, kind))
            self._event(fid, actor, kind, "linked", None, {"kind": link_kind, "ref": clean(ref, 200)})
        return self.get(fid)

    def request_verification(self, fid, actor, kind):
        with self.tx():
            f = self.get(fid)
            if f["status"] not in (L.PENDING_REVIEW, L.PENDING_VERIFICATION, L.IN_PROGRESS):
                raise Conflict(f"Verification makes sense once a fix exists; {fid} is {f['status']}")
            if kind == "agent":
                self._require_lock(f, actor, kind) if f["status"] == L.IN_PROGRESS else None
            if not self.one("SELECT id FROM verifications WHERE finding=? AND result='requested'", fid):
                self.db.execute("INSERT INTO verifications(finding,requested_at,requested_by,result) VALUES(?,?,?,?)",
                                (fid, now(), actor, "requested"))
                self._event(fid, actor, kind, "verification_requested")
        return self.get(fid)

    def add_dependency(self, fid, depends_on, actor, kind="human"):
        if fid == depends_on:
            raise ValueError("A finding cannot depend on itself")
        self.get(fid); self.get(depends_on)
        with self.tx():
            # refuse cycles
            stack, seen = [depends_on], set()
            while stack:
                cur = stack.pop()
                if cur == fid:
                    raise ValueError("That dependency would create a cycle")
                if cur in seen:
                    continue
                seen.add(cur)
                stack += [r["depends_on"] for r in self.rows("SELECT depends_on FROM deps WHERE finding=?", cur)]
            self.db.execute("INSERT OR IGNORE INTO deps VALUES(?,?)", (fid, depends_on))
            self._event(fid, actor, kind, "dependency_added", None, {"depends_on": depends_on})
        return self.get(fid)

    def pending_verifications(self):
        return self.rows("SELECT v.finding, v.requested_at, v.requested_by, f.tool, f.asset FROM verifications v "
                         "JOIN findings f ON f.id=v.finding WHERE v.result='requested' ORDER BY v.id")

    def stats(self):
        by_status = {s: n for s, n in self.db.execute("SELECT status, COUNT(*) FROM findings GROUP BY status")}
        by_sev = {s: n for s, n in self.db.execute(
            f"SELECT severity, COUNT(*) FROM findings WHERE status IN ({','.join('?' * len(L.ACTIVE))}) GROUP BY severity", tuple(L.ACTIVE))}
        return {"by_status": by_status, "active_by_severity": by_sev,
                "active": sum(by_sev.values()), "audits": self.one("SELECT COUNT(*) n FROM audits")["n"],
                "pending_verifications": len(self.pending_verifications()),
                "claimed": self.one("SELECT COUNT(*) n FROM findings WHERE lock_until > ?", now())["n"]}

    # ---------------------------------------------------------------- tokens
    def create_token(self, name, kind="agent"):
        if kind not in ("agent", "human"):
            raise ValueError("kind must be agent or human")
        raw = "fos_" + secrets.token_urlsafe(32)
        tid = secrets.token_hex(4)
        self.db.execute("INSERT INTO tokens VALUES(?,?,?,?,?,NULL,NULL)",
                        (tid, clean(name, 60), kind, hashlib.sha256(raw.encode()).hexdigest(), now()))
        return tid, raw

    def check_token(self, raw):
        if not raw:
            return None
        t = self.one("SELECT * FROM tokens WHERE hash=? AND revoked IS NULL", hashlib.sha256(raw.encode()).hexdigest())
        if t:
            self.db.execute("UPDATE tokens SET last_used=? WHERE id=?", (now(), t["id"]))
        return t

    def revoke_token(self, tid):
        self.db.execute("UPDATE tokens SET revoked=? WHERE id=? AND revoked IS NULL", (now(), tid))

    def tokens(self):
        return self.rows("SELECT id, name, kind, created, revoked, last_used FROM tokens ORDER BY created")


def normalise(f):
    """Fill defaults and sanitise every text field of an adapter finding."""
    from .lifecycle import norm_severity
    out = {k: f.get(k) for k in ("tool", "rule", "title", "description", "category", "asset_type", "asset", "project",
                                 "file", "line", "commit", "package", "package_version", "evidence", "cve", "cwe",
                                 "cvss", "epss", "severity", "impact", "confidence", "recommendation", "acceptance",
                                 "references", "key")}
    for k in ("tool", "asset"):
        if not out[k]:
            raise ValueError(f"finding without {k}")
    for k in ("rule", "title", "description", "category", "asset_type", "project", "file", "commit", "package",
              "package_version", "evidence", "cve", "cwe", "impact", "recommendation", "acceptance", "key"):
        out[k] = clean(out[k] or "", 8000 if k in ("description", "evidence") else 1000)
    kind, _, base = str(out["asset"]).partition(":")
    if kind in ("path", "repo") and out["file"]:
        root = base.rstrip("/") + "/"
        if out["file"].startswith(root):
            out["file"] = out["file"][len(root):]      # same location → same identity across tools
        out["file"] = out["file"].lstrip("./") if out["file"].startswith("./") else out["file"]
    out["title"] = out["title"] or out["rule"] or "Finding"
    out["category"] = out["category"] or "other"
    out["asset_type"] = out["asset_type"] or "server"
    out["confidence"] = (out["confidence"] or "medium").lower()
    if out["confidence"] not in ("high", "medium", "low"):
        out["confidence"] = "medium"
    for k in ("cvss", "epss"):
        try:
            out[k] = float(out[k]) if out[k] not in (None, "") else None
        except (TypeError, ValueError):
            out[k] = None
    try:
        out["line"] = int(out["line"]) if out["line"] not in (None, "") else None
    except (TypeError, ValueError):
        out["line"] = None
    out["severity"] = norm_severity(out["severity"], out["cvss"])
    out["acceptance"] = out["acceptance"] or default_acceptance(out)
    out["references"] = [clean(r, 500) for r in (out["references"] or [])][:20]
    return out


def default_acceptance(f):
    tool = f["tool"]
    if f.get("cve") and f.get("package"):
        return f"{tool} no longer reports {f['cve']} for {f['package']} on {f['asset']} in a verification audit."
    return f"A verification audit with {tool} on {f['asset']} no longer reports “{f['title'] or f['rule']}”."
