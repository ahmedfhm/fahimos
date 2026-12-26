"""Read-only comparison against the bundled three-control selection."""
import json
from .catalog import BSI

def compare(path):
    with path.open("rb") as f:raw=f.read(32*1024*1024+1)
    if len(raw)>32*1024*1024:raise ValueError("Catalog exceeds limit")
    catalog=json.loads(raw)["catalog"]
    if catalog["uuid"]!=BSI["catalog_uuid"]:raise ValueError("Catalog UUID differs")
    controls={}
    stack=[catalog]
    while stack:
        node=stack.pop()
        for c in node.get("controls",[]):
            if c["id"] in controls:raise ValueError("Duplicate OSCAL ID")
            controls[c["id"]]=c
            stack.append(c)
        stack.extend(node.get("groups",[]))
    delta=[]
    for old in BSI["controls"]:
        c=controls.get(old["id"])
        delta.append({"id":old["id"],"label":old["label"],"state":"removed" if c is None else "unchanged" if c.get("title")==old["title_de"] else "changed"})
    return {"catalog":catalog["uuid"],"version":catalog["metadata"]["version"],"subset":delta}
