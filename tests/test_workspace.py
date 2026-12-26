import os
import sqlite3
import zipfile
import io
import pytest
from fahimos.store import Workspace
from fahimos.engine import demo,collect,differences
from fahimos.reports import formats,bundle
from fahimos.imports import lynis
from fahimos.recovery import record
import json
from pathlib import Path

@pytest.fixture
def ws(tmp_path,monkeypatch):
    monkeypatch.setenv("FAHIMOS_HOME",str(tmp_path))
    return Workspace()

def test_workspace(ws):
    a=demo(ws,"es")
    assert len(ws.snapshot()["tasks"])==12
    old=ws.rows("SELECT id FROM audits WHERE archived=1")[0]["id"]
    assert any(d["change"]=="regression" for d in differences(ws.snapshot(old),ws.snapshot()))
    assert any(t["expired"] for t in ws.snapshot()["tasks"])
    with pytest.raises(ValueError):ws.update(old,"BC-01",1,"claude","Update",{"state":"done"})
    assert not Workspace("other").rows("SELECT * FROM audits")
    with pytest.raises(ValueError):Workspace("../invalid")
    ws.update(a,"INV-01",1,"codex","Working",{"state":"in_progress"},"k")
    ws.update(a,"INV-01",1,"codex","Working",{"state":"in_progress"},"k")
    with pytest.raises(ValueError):ws.update(a,"INV-01",1,"claude","Working",{"state":"in_progress"})
    with pytest.raises(ValueError):ws.update(a,"INV-01",2,"claude","Approve",{"result":"pass"})
    assert ws.snapshot()["events"][-1]["actor"]=="codex"

def test_reports(ws,tmp_path):
    a=demo(ws,"de")
    record(ws,a,2,json.loads(Path("examples/restoration.json").read_text()))
    data=formats(ws.snapshot(),"es")
    assert data["report.pdf"].startswith(b"%PDF")
    assert b"Synthetic archive" not in data["report.json"]
    assert str(ws.snapshot()["revision"]).encode() in data["report.md"]
    with zipfile.ZipFile(io.BytesIO(bundle(data))) as z:assert z.testzip() is None
    with sqlite3.connect(tmp_path/"restored.db") as dst:
        ws.db.backup(dst)
        assert dst.execute("SELECT COUNT(*) FROM audits").fetchone()[0]==2

def test_missing_sources_and_import(ws,tmp_path):
    a=ws.create("Demo","company","en")
    collect(ws,a,tmp_path)
    assert all(t["result"]=="pending" for t in ws.snapshot()["tasks"])
    assert lynis(ws,a,Path("examples/lynis-report.dat"))["imported_ids"]==["SSH-7408"]
    rev=ws.snapshot()["revision"]
    lynis(ws,a,Path("examples/lynis-report.dat"))
    assert rev==ws.snapshot()["revision"]
    assert ws.snapshot()["audit"]["id"]==a

def test_reset(ws):
    a=demo(ws,"en")
    b=ws.create("Demo","association","en",reset=a)
    assert b!=a and all(t["evidence"]=="" for t in ws.snapshot()["tasks"])

def test_skills_preserve_local_changes(ws,tmp_path):
    from fahimos.cli import parser
    from fahimos.skills import manage
    args=parser().parse_args(["skills","install","--project",str(tmp_path),"--dry-run"])
    assert len(manage(args))==18 and not (tmp_path/".agents").exists()
    args.dry_run=False
    names=manage(args)
    (tmp_path/names[-1]).write_text("local edits")
    args.action="uninstall"
    with pytest.raises(ValueError):manage(args)
    assert (tmp_path/names[0]).exists()
