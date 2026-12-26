"""Read existing local reports. Accept test identifiers only."""
import hashlib
import re
def lynis(ws,aid,path):
    with path.open("rb") as f:raw=f.read(4_000_001)
    if len(raw)>4_000_000:raise ValueError("Report too large")
    text=raw.decode("utf-8")
    ids=sorted(set(re.findall(r"^(?:warning|suggestion)\[\]=([A-Z]{2,12}-[0-9]{3,8})(?=\||$)",text,re.M)))
    version=re.search(r"^lynis_version=([0-9.]{1,20})$",text,re.M)
    if not version:raise ValueError("Missing Lynis version")
    key="lynis:"+hashlib.sha256(raw).hexdigest()
    with ws.transaction():
        if ws.audit(aid)["archived"]:raise ValueError("Archived audit")
        if not ws.rows("SELECT seq FROM events WHERE audit=? AND request=?",aid,key):
            ws.event(aid,"import","","Lynis report","",{"version":version[1],"ids":ids},key)
    return {"imported_ids":ids,"version":version[1]}
