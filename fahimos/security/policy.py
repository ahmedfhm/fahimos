"""Retention, backups and encryption for the Security Center database."""
import datetime as dt
import json
import os
import sqlite3
from pathlib import Path

MAGIC = b"FOSB1"
DEFAULTS = {"retention_days": 365, "keep_min_audits": 20, "backup_dir": "", "backup_keep": 14}


def policy(store):
    return {**DEFAULTS, **(store.setting("policy", {}) or {})}


def set_policy(store, **changes):
    cur = policy(store)
    for k, v in changes.items():
        if k not in DEFAULTS:
            raise ValueError(f"Unknown policy setting {k}; known: {', '.join(DEFAULTS)}")
        cur[k] = type(DEFAULTS[k])(v) if DEFAULTS[k] != "" else str(v)
    if cur["retention_days"] < 30:
        raise ValueError("retention_days must be at least 30")
    store.set_setting("policy", cur)
    return cur


def apply_retention(store, dry_run=False):
    """Purge per-audit details (coverage and sightings) of audits older than the retention period,
    always keeping the newest keep_min_audits audits and every audit a finding still points to.
    Audit metadata, findings and their full event history are never deleted."""
    p = policy(store)
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=p["retention_days"])).isoformat(timespec="seconds")
    audits = store.rows("SELECT id, started, summary FROM audits WHERE status!='running' ORDER BY started DESC")
    protected = {a["id"] for a in audits[:p["keep_min_audits"]]}
    for r in store.rows("SELECT first_audit, last_audit FROM findings"):
        protected |= {r["first_audit"], r["last_audit"]}
    protected |= {r["audit"] for r in store.rows("SELECT audit FROM verifications WHERE audit IS NOT NULL")}
    victims = [a for a in audits if a["started"] < cutoff and a["id"] not in protected
               and not json.loads(a["summary"] or "{}").get("purged")]
    if not dry_run:
        with store.tx():
            for a in victims:
                store.db.execute("DELETE FROM sightings WHERE audit=?", (a["id"],))
                store.db.execute("DELETE FROM coverage WHERE audit=?", (a["id"],))
                s = json.loads(a["summary"] or "{}")
                s.update(purged=True, purged_at=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                         policy=f"retention {p['retention_days']} days")
                store.db.execute("UPDATE audits SET summary=? WHERE id=?", (json.dumps(s), a["id"]))
    return {"purged": [a["id"] for a in victims], "kept": len(audits) - len(victims), "cutoff": cutoff, "dry_run": dry_run}


def _key(passphrase, salt):
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(passphrase.encode())


def backup(store, target, passphrase=None):
    """Consistent SQLite copy; AES-256-GCM encrypted when a passphrase is given."""
    target = Path(target).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp-sqlite")
    with sqlite3.connect(tmp) as dst:
        store.db.backup(dst)
    try:
        raw = tmp.read_bytes()
    finally:
        tmp.unlink(missing_ok=True)
    if passphrase:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        salt, nonce = os.urandom(16), os.urandom(12)
        data = MAGIC + salt + nonce + AESGCM(_key(passphrase, salt)).encrypt(nonce, raw, MAGIC)
    else:
        data = raw
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return {"path": str(target), "encrypted": bool(passphrase), "bytes": len(data)}


def restore(source, target_folder, passphrase=None):
    """Restore a backup into a new workspace folder (never over an existing database)."""
    data = Path(source).expanduser().read_bytes()
    if data.startswith(MAGIC):
        if not passphrase:
            raise ValueError("This backup is encrypted; set FAHIMOS_BACKUP_PASSPHRASE")
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        salt, nonce, ct = data[5:21], data[21:33], data[33:]
        try:
            data = AESGCM(_key(passphrase, salt)).decrypt(nonce, ct, MAGIC)
        except InvalidTag:
            raise ValueError("Wrong passphrase or damaged backup") from None
    if not data.startswith(b"SQLite format 3"):
        raise ValueError("Not a FahimOS security database")
    folder = Path(target_folder).expanduser()
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    dest = folder / "security.sqlite"
    if dest.exists():
        raise FileExistsError(f"{dest} exists; restore into an empty workspace")
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    with sqlite3.connect(dest) as db:
        if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("Restored database failed the integrity check")
    return str(dest)


def scheduled_backup(store):
    p = policy(store)
    if not p["backup_dir"]:
        return None
    d = Path(p["backup_dir"]).expanduser()
    name = "security-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S") + ".fosb"
    res = backup(store, d / name, os.environ.get("FAHIMOS_BACKUP_PASSPHRASE"))
    old = sorted(d.glob("security-*.fosb"))[:-p["backup_keep"]]
    for f in old:
        f.unlink()
    return res
