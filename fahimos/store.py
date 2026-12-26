"""Private, workspace-scoped storage with transactional audit history."""
from contextlib import contextmanager
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import uuid
from .catalog import CONSENT, CONTROLS

def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

def check_text(s, limit=160):
    if not isinstance(s,str) or not s.strip() or len(s)>limit or any(ord(c)<32 for c in s):
        raise ValueError("Invalid text")
    return s.strip()

class Workspace:
    def __init__(self, team="default"):
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}",team):
            raise ValueError("Invalid workspace")
        os.umask(0o077)
        self.path=Path(os.environ.get("FAHIMOS_HOME",Path.home()/".local/share/fahimos"))/team
        self.path.mkdir(mode=0o700,parents=True,exist_ok=True)
        self.db=sqlite3.connect(self.path/"work.sqlite",isolation_level=None,timeout=5)
        self.db.row_factory=sqlite3.Row
        self.db.executescript("""
        PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS audits(id TEXT PRIMARY KEY, created TEXT, scope TEXT, profile TEXT, lang TEXT, archived INTEGER, consent TEXT);
        CREATE UNIQUE INDEX IF NOT EXISTS active ON audits(archived) WHERE archived=0;
        CREATE TABLE IF NOT EXISTS tasks(audit TEXT REFERENCES audits, control TEXT, state TEXT, result TEXT, owner TEXT, due TEXT, evidence TEXT, expires TEXT, version INTEGER, PRIMARY KEY(audit,control));
        CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, audit TEXT REFERENCES audits, at TEXT, actor TEXT, control TEXT, reason TEXT, before TEXT, after TEXT, request TEXT, UNIQUE(audit,request));
        """)
    @contextmanager
    def transaction(self,write=True):
        self.db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise
    def rows(self,sql,*params):
        return [dict(r) for r in self.db.execute(sql,params)]
    def audit(self,aid=None):
        rows=self.rows("SELECT * FROM audits WHERE id=?",aid) if aid else self.rows("SELECT * FROM audits WHERE archived=0")
        if not rows: raise ValueError("No audit selected")
        return rows[0]
    def event(self,aid,actor,control,reason,before,after,request=None):
        self.db.execute("INSERT INTO events(audit,at,actor,control,reason,before,after,request) VALUES(?,?,?,?,?,?,?,?)",(aid,now(),actor,control,reason,json.dumps(before),json.dumps(after),request))
    def create(self,scope,profile,lang,reset=None):
        check_text(scope)
        with self.transaction():
            active=self.rows("SELECT id FROM audits WHERE archived=0")
            if active:
                if reset!=active[0]["id"]: raise ValueError("Active audit exists")
                self.db.execute("UPDATE audits SET archived=1 WHERE id=?",(reset,))
                self.event(reset,"operator","","archived",False,True)
            aid=uuid.uuid4().hex[:16]
            consent={"text":CONSENT[lang],"version":1,"scope_sha256":hashlib.sha256(scope.encode()).hexdigest(),"controls":list(CONTROLS)}
            self.db.execute("INSERT INTO audits VALUES(?,?,?,?,?,0,?)",(aid,now(),scope,profile,lang,json.dumps(consent)))
            self.db.executemany("INSERT INTO tasks VALUES(?,?,'open','pending','','','','',1)",[(aid,c) for c in CONTROLS])
            self.event(aid,"operator","","scope accepted",None,consent)
            return aid
    def update(self,aid,c,version,actor,reason,fields,key=None):
        check_text(reason)
        if c not in CONTROLS: raise ValueError("Unknown control")
        for f,v in fields.items():
            if f not in {"state","result","owner","due","evidence","expires"}: raise ValueError("Unknown field")
            check_text(v,600)
            if f in {"due","expires"}: dt.date.fromisoformat(v)
        with self.transaction():
            if self.audit(aid)["archived"]: raise ValueError("Archived audit")
            if key:
                found=self.rows("SELECT * FROM events WHERE audit=? AND request=?",aid,key)
                if found:
                    e=found[0]
                    if e["control"]!=c or e["reason"]!=reason or e["actor"]!=actor or not all(json.loads(e["after"]).get(k)==v for k,v in fields.items()): raise ValueError("Request key reused")
                    return
            old=self.rows("SELECT * FROM tasks WHERE audit=? AND control=?",aid,c)[0]
            if old["version"]!=version: raise ValueError("Version conflict; reload the task")
            new={**old,**fields,"version":version+1}
            if new["state"] not in {"open","in_progress","blocked","in_review","done"} or new["result"] not in {"pending","observed","pass","fail","exception","na"}: raise ValueError("Invalid state")
            if new["result"] in {"pass","exception","na"} and actor!="operator": raise ValueError("Operator review required")
            if (new["state"]=="done" or new["result"] in {"pass","fail","exception","na"}) and not new["evidence"]: raise ValueError("Evidence required")
            if new["result"]=="exception" and not new["expires"]: raise ValueError("Exception needs expiry")
            self.db.execute("UPDATE tasks SET state=:state,result=:result,owner=:owner,due=:due,evidence=:evidence,expires=:expires,version=:version WHERE audit=:audit AND control=:control",new)
            self.event(aid,actor,c,reason,old,new,key)
    def snapshot(self,aid=None):
        with self.transaction(False):
            audit=self.audit(aid)
            tasks=self.rows("SELECT * FROM tasks WHERE audit=? ORDER BY control",audit["id"])
            events=self.rows("SELECT * FROM events WHERE audit=? ORDER BY seq",audit["id"])
        for task in tasks:
            task["expired"]=bool(task["expires"] and task["expires"]<now()[:10])
        return {"format":1,"audit":audit,"tasks":tasks,"events":events,"revision":events[-1]["seq"]}
