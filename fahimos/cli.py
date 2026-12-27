import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path
from .catalog import BSI,CONSENT,CONTROLS,GUIDE,REFS,title
from .engine import collect,demo,differences
from .store import Workspace

def emit(data):print(json.dumps(data,ensure_ascii=False,indent=2))
def parser():
    from . import __version__
    p=argparse.ArgumentParser(prog="fahimos",description="FAHIMOS OS · server health, read-only security checks and compliance checklists. Run without arguments for the dashboard.")
    p.add_argument("--version",action="version",version="fahimos "+__version__)
    p.add_argument("command",nargs="?",choices="demo audit checklist history diff refs explain doctor status changes tasks handoff manual export web import-lynis backup skills restoration oscal check observe-tls".split())
    p.add_argument("action",nargs="?")
    p.add_argument("item",nargs="?")
    for option in ("audit","scope","state","result","owner","due","evidence","expires","reason","request-id","output","query","project"):
        p.add_argument("--"+option)
    p.add_argument("--team")
    p.add_argument("--lang",choices=("de","es","en"))
    p.add_argument("--profile",choices=("company","association","aviation"),default="company")
    p.add_argument("--actor",choices=("operator","codex","claude"),default="operator")
    p.add_argument("--target",choices=("codex","claude","both"),default="both")
    for opt in ("yes","local","read-only","json","open","dry-run"):
        p.add_argument("--"+opt,action="store_true")
    p.add_argument("--if-version",type=int)
    p.add_argument("--since-revision",type=int,default=0)
    return p

def home():return Path(os.environ.get("FAHIMOS_HOME",Path.home()/".local/share/fahimos"))
def prefs():
    try:return json.loads((home()/"prefs.json").read_text())
    except (OSError,ValueError):return {}
def resolve(a):
    saved=prefs()
    explicit={k:v for k,v in (("team",a.team),("lang",a.lang)) if v}
    a.team=a.team or os.getenv("FAHIMOS_TEAM") or saved.get("team") or "default"
    a.lang=a.lang or saved.get("lang") or "en"
    if not explicit.get("team") and not saved.get("team") and a.team=="default" and (home()/"demo").exists() and not (home()/"default").exists():a.team="demo"
    if a.command=="demo" and a.team=="default":explicit["team"]="demo"
    if explicit:
        try:
            home().mkdir(parents=True,exist_ok=True)
            (home()/"prefs.json").write_text(json.dumps({**saved,**explicit}))
        except OSError:pass

def run(a):
    if a.command == "observe-tls":
        from .runs import write_private
        from .audit_evidence import tls_observation
        record = tls_observation(a.action or "")
        if a.output:
            dest = Path(a.output) / (record["host"] + ".json")
            write_private(dest, json.dumps(record))
        emit(record)
        if record["result"] != "verified":
            raise SystemExit(1)
        return
    if a.command=="oscal":
        from .oscal import compare
        return emit(compare(Path(a.action)))
    if a.command=="doctor":
        return emit({"sqlite":sqlite3.sqlite_version,"python":sys.version.split()[0],"local_web":"loopback","catalog":len(CONTROLS)})
    if a.command=="manual":return print(GUIDE[a.lang])
    if a.command=="refs":return emit({k:v for k,v in REFS.items() if not a.query or a.query.casefold() in str((k,v)).casefold()})
    if a.command=="explain":
        row=CONTROLS[a.action]
        return emit({"control":row[0],"title":title(row,a.lang),"reference":REFS[row[-1]],"mapping":"supporting · editorial","guide":GUIDE[a.lang],"bsi":BSI if a.action=="BC-01" else None})
    if a.command=="skills":
        from .skills import manage
        return emit(manage(a))
    ws=Workspace(a.team)
    if a.command=="check":
        from .checks import PROFILE_STEPS,run_step,summary,verdict
        from .runs import Runs,export
        profile=a.action or "full"
        if profile not in PROFILE_STEPS:raise ValueError("Unknown check: choose "+", ".join(PROFILE_STEPS))
        runs=Runs(ws.path)
        rid=runs.start(profile)
        for step in PROFILE_STEPS[profile]:runs.add(rid,run_step(step))
        runs.finish(rid)
        path=export(runs.get(rid),runs.checks(rid),a.output or "~/fahimos-reports")
        runs.set_report(rid,path)
        s=summary(runs.checks(rid))
        if a.json:return emit({"format":1,"run":rid,"summary":s,"report":path,"checks":runs.checks(rid)})
        from .checks import STATUS_LABELS
        print(f"FAHIMOS · {verdict(s)[1]} · "+" · ".join(f"{STATUS_LABELS[k]} {v}" for k,v in s.items()))
        for c in runs.checks(rid):
            if c["status"] in ("fail","error","warn"):print(f"  {c['status']:<5} {c['title']} · {c['target']}: {c['evidence'][:100]}")
        return print("Report: "+path)
    if a.command=="demo":
        if a.team=="default":ws=Workspace("demo")
        return emit({"team":ws.path.name,"audit":demo(ws,a.lang),"open":"fahimos --team "+ws.path.name})
    if not a.command:
        if sys.stdout.isatty():
            from .ui import Desk
            return Desk(ws,a.lang).run()
        return emit(ws.rows("select id,scope,profile,archived from audits order by created desc"))
    if a.command=="history":return emit(ws.rows("SELECT id,scope,created,archived FROM audits ORDER BY rowid DESC"))
    if a.command=="audit":
        if a.actor!="operator":raise ValueError("Operator consent required")
        if not (a.local and a.read_only):raise ValueError("Specify --local --read-only")
        if a.action not in (None,"reset","resume"):raise ValueError("Unknown audit action")
        old=ws.audit(a.audit) if a.action else None
        scope=(old or {}).get("scope") or a.scope or "Local Linux"
        print(scope,"·",", ".join(CONTROLS),"\n/etc/os-release · /etc/passwd (counts) · /proc/net/tcp · /var/log/journal",file=sys.stderr)
        print(CONSENT[a.lang],file=sys.stderr)
        if not a.yes and (not sys.stdin.isatty() or input("Enter YES to continue: ")!="YES"):return print("Cancelled")
        aid=old["id"] if a.action=="resume" else ws.create(scope,(old or {}).get("profile",a.profile),a.lang,reset=(old or {}).get("id"))
        collect(ws,aid)
        return emit({"audit":aid})
    if a.command=="web":
        from .web import serve
        return serve(ws,a.lang,a.open)
    if a.command=="backup":
        if not a.output:raise ValueError("--output required")
        path=Path(a.output)
        with path.open("xb"):pass
        with sqlite3.connect(path) as other:ws.db.backup(other)
        return
    s=ws.snapshot(a.audit)
    aid=s["audit"]["id"]
    if a.command=="restoration":
        from .recovery import record
        if a.actor!="operator" or a.if_version is None or not a.audit:raise ValueError("Operator, audit and version required")
        with Path(a.action).open() as f:data=json.loads(f.read(4096))
        record(ws,aid,a.if_version,data)
        return emit({"revision":ws.snapshot(aid)["revision"]})
    if a.command=="import-lynis":
        from .imports import lynis
        return emit(lynis(ws,aid,Path(a.action)))
    if a.command=="export":
        from .reports import save
        save(s,a.lang,a.output or "report.zip")
        return
    if a.command=="diff":
        history=ws.rows("SELECT id FROM audits WHERE scope=? AND profile=? AND rowid<(SELECT rowid FROM audits WHERE id=?) ORDER BY rowid DESC LIMIT 1",s["audit"]["scope"],s["audit"]["profile"],aid)
        if not history:raise ValueError("No previous comparable run")
        return emit(differences(ws.snapshot(history[0]["id"]),s))
    if a.command=="changes":return emit([e for e in s["events"] if e["seq"]>a.since_revision])
    if a.command=="tasks" and a.action=="update":
        if not a.audit or a.if_version is None or not a.reason:raise ValueError("--audit, --if-version and --reason required")
        fields={k:getattr(a,k) for k in ("state","result","owner","due","evidence","expires") if getattr(a,k)}
        if not fields:raise ValueError("No changes")
        ws.update(aid,a.item,a.if_version,a.actor,a.reason,fields,a.request_id)
        return emit({"audit":aid,"revision":ws.snapshot(aid)["revision"]})
    if a.command in ("tasks","handoff","status","checklist"):
        rows=sorted(s["tasks"],key=lambda t:(not t["expired"],t["result"]!="fail",t["control"]))
        if a.command=="handoff" or a.action=="next":rows=[t for t in rows if t["state"]!="done" or t["expired"]][:3]
        return emit({"format":1,"audit":aid,"revision":s["revision"],"tasks":rows})
    raise ValueError("Unknown action")
def main():
    if len(sys.argv)>1 and sys.argv[1]=="sec":
        from .security.cli import main as sec_main
        raise SystemExit(sec_main(sys.argv[2:]))
    a=parser().parse_args()
    resolve(a)
    try: run(a)
    except (ValueError,KeyError,OSError,sqlite3.Error,TypeError) as exc:
        print(json.dumps({"error":str(exc)}),file=sys.stderr)
        raise SystemExit(2)
    except KeyboardInterrupt:pass
if __name__=="__main__":main()
