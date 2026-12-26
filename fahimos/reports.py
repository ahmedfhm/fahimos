import hashlib
import html
import io
import json
from pathlib import Path
import tempfile
import zipfile
from xml.sax.saxutils import escape
from .catalog import BSI,CONTROLS,GUIDE,REFS,title

def document(s,lang):
    """Allowlisted report. Excludes free text, people, host names and event payloads."""
    heading={"de":"Prüfbericht","es":"Informe de revisión","en":"Review report"}[lang]
    rows=[("title","FAHIMOS · "+heading),("p",f"ID {s['audit']['id']} · Revision {s['revision']}"),("p",GUIDE[lang])]
    applicable=[t for t in s["tasks"] if t["result"]!="na" or t["expired"]]
    checked=sum(t["result"] in {"pass","fail"} and not t["expired"] for t in applicable)
    rows.append(("p",f"Coverage {checked}/{len(applicable)} · Pass {sum(t['result']=='pass' and not t['expired'] for t in applicable)}/{len(applicable)}"))
    rows.append(("h","01 · Controls"))
    for t in s["tasks"]:
        r=CONTROLS[t["control"]]
        rows.append(("p",f"{r[0]} · {title(r,lang)} · {t['result']} · {t['state']} · {r[-1]}"+(" · expired" if t["expired"] else "")))
    rows.append(("h","02 · References"))
    for key,(kind,name,url) in REFS.items():
        rows.extend([("p",f"{key} · {kind} · {name}"),("url",url)])
    rows.append(("h","03 · BC-01"))
    for c in BSI["controls"]: rows.append(("p",c["label"]+" · "+c["title_de"]))
    rows.append(("p",BSI["attribution"]+" · "+BSI["license"]+" · "+BSI["changes"]))
    rows.append(("url", BSI["license_url"]))
    return rows

def formats(s,lang):
    rows=document(s,lang)
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer
    styles=getSampleStyleSheet()
    buf=io.BytesIO()
    doc=SimpleDocTemplate(buf,pagesize=A4,title="FAHIMOS")
    flow=[]
    for tag,val in rows:
        flow.extend([Paragraph(escape(val),styles[{"title":"Title","h":"Heading2"}.get(tag,"BodyText")]),Spacer(1,4)])
    def footer(canvas,doc):
        canvas.drawRightString(540,36,f"FAHIMOS   {doc.page}")
    doc.build(flow,onFirstPage=footer,onLaterPages=footer)
    return {"report.pdf":buf.getvalue(),"report.md":("\n\n".join({"title":"# ","h":"## "}.get(tag,"")+v for tag,v in rows)+"\n").encode(),
        "report.html":('<!doctype html><meta charset="utf-8"><title>FAHIMOS</title>'+''.join('<p>'+html.escape(v)+'</p>' for _,v in rows)).encode(),
        "report.json":json.dumps({"revision":s["revision"],"audit":s["audit"]["id"],"content":rows},ensure_ascii=False,indent=2).encode()}
def bundle(files):
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w",zipfile.ZIP_DEFLATED) as z:
        for name,data in files.items(): z.writestr(name,data)
        z.writestr("SHA256SUMS","".join(hashlib.sha256(data).hexdigest()+"  "+name+"\n" for name,data in files.items()))
    return out.getvalue()
def save(s,lang,target):
    files=formats(s,lang)
    target=Path(target)
    data=bundle(files) if target.suffix==".zip" else files["report"+target.suffix]
    with tempfile.NamedTemporaryFile(dir=target.parent,delete=False) as f:
        f.write(data)
    Path(f.name).replace(target)
