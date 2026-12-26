import os
from pathlib import Path
import stat
from .catalog import CONTROLS
from .store import now

def inspect(root=Path("/")):
    """Only collect presence and counts. No network, subprocess or raw log capture."""
    for control in CONTROLS:
        try:
            if control=="INV-01":
                evidence="OS release metadata available" if (root/"etc/os-release").stat().st_size else "Empty metadata"
            elif control=="NET-01":
                with (root/"proc/net/tcp").open() as f:
                    count=sum(len(parts)>3 and parts[3]=="0A" for parts in map(str.split,f))
                evidence=f"{count} local IPv4 TCP listeners; external reachability untested"
            elif control=="IAM-01":
                with (root/"etc/passwd").open() as f:
                    count=sum(len(parts)>2 and parts[2]=="0" for parts in (l.split(":") for l in f))
                evidence=f"{count} accounts with UID zero; privileges require review"
            elif control=="LOG-01":
                evidence="Persistent journal directory present" if stat.S_ISDIR((root/"var/log/journal").stat().st_mode) else "Review logging policy"
            else: continue
            yield control,"observed",evidence
        except (OSError,UnicodeError):
            yield control,"pending","Source unavailable; operator review required"

def collect(ws,aid,root=Path("/")):
    for c,result,evidence in inspect(root):
        old=ws.rows("SELECT * FROM tasks WHERE audit=? AND control=?",aid,c)[0]
        if old["result"]=="pending" and old["evidence"]!=evidence:
            ws.update(aid,c,old["version"],"local","Scoped observation",{"result":result,"evidence":evidence,"state":"in_review"})

def demo(ws,lang):
    if ws.rows("SELECT id FROM audits LIMIT 1"): return ws.audit()["id"]
    first=ws.create("DEMO · Nord / Linux-01","association",lang)
    for c in ("BK-01","BC-01"):
        ws.update(first,c,1,"operator","Synthetic exercise",{"result":"pass","state":"done","evidence":"Synthetic exercise A · integrity reviewed"})
    aid=ws.create("DEMO · Nord / Linux-01","association",lang,reset=first)
    ws.update(aid,"BK-01",1,"operator","Synthetic backup reviewed",{"result":"pass","state":"done","evidence":"Synthetic backup B · archive readable"})
    ws.update(aid,"BC-01",1,"operator","Synthetic exercise missed recovery target",{"result":"fail","owner":"IT","state":"blocked","evidence":"Test B · target 30 min · measured 47 min"})
    ws.update(aid,"UPD-01",1,"operator","Synthetic time-limited exception",{"result":"exception","expires":"2025-01-01","evidence":"Synthetic approval expired"})
    return aid

def differences(before,after):
    prior={r["control"]:r for r in before["tasks"]}
    return [{"control":r["control"],"before":prior[r["control"]]["result"],"after":r["result"],
             "change":"regression" if prior[r["control"]]["result"]=="pass" and r["result"]=="fail" else "resolved" if prior[r["control"]]["result"]=="fail" and r["result"]=="pass" else "persistent" if r["result"]==prior[r["control"]]["result"] else "changed"} for r in after["tasks"]]
