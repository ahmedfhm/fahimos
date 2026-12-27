import asyncio
from pathlib import Path
from fahimos.metrics import Metrics, human_rate
from fahimos.checklists import LISTS, Ticks
from fahimos.runs import Runs
from fahimos.store import Workspace
from fahimos.ui import Desk, ChecklistsScreen, HomeScreen
from textual.widgets import ListView


def w(root, rel, body):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body)


def test_metrics_deltas(tmp_path):
    w(tmp_path, "proc/stat", "cpu 100 0 100 800 0 0 0 0\n")
    w(tmp_path, "proc/meminfo", "MemTotal: 1000 kB\nMemAvailable: 250 kB\nSwapTotal: 0 kB\n")
    w(tmp_path, "proc/net/dev", "h\nh\n  lo: 999 0 0 0 0 0 0 0 999 0\n eth0: 1000 0 0 0 0 0 0 0 500 0\n veth1: 5 0 0 0 0 0 0 0 5 0\n")
    w(tmp_path, "proc/diskstats", "   8 0 sda 1 0 10 0 1 0 20 0 0 0 0\n")
    w(tmp_path, "proc/loadavg", "0.5 0.4 0.3 1/2 3\n")
    w(tmp_path, "proc/uptime", "100.0 50.0\n")
    m = Metrics(tmp_path)
    assert round(m.now["mem"]) == 75
    w(tmp_path, "proc/stat", "cpu 150 0 150 900 0 0 0 0\n")          # 100 busy of 200
    w(tmp_path, "proc/net/dev", "h\nh\n  lo: 99999 0 0 0 0 0 0 0 9 0\n eth0: 3000 0 0 0 0 0 0 0 1500 0\n")
    m._t -= 1.0
    n = m.sample()
    assert round(n["cpu"]) == 50
    assert 1500 < n["rx"] < 2500 and n["tx"] < n["rx"]               # lo and veth ignored
    assert human_rate(1_500_000) == "1.5 MB/s"


def test_ticks_manual_and_auto(tmp_path):
    runs = Runs(tmp_path)
    rid = runs.start("full")
    runs.add(rid, [{"category": "network", "target": "ufw", "title": "Firewall", "status": "pass", "evidence": "", "remediation": ""},
                   {"category": "ssh", "target": "sshd", "title": "Password login", "status": "warn", "evidence": "", "remediation": ""}])
    runs.finish(rid)
    t = Ticks(runs)
    items = {i["id"]: i for i in t.state("linux")}
    assert items["fw"]["done"] and items["fw"]["source"] == "check"
    assert not items["sshkeys"]["done"] and items["sshkeys"]["auto"] == "warn"
    assert t.toggle("linux", "fw") is False          # manual override wins over the check
    assert not {i["id"]: i for i in t.state("linux")}["fw"]["done"]
    assert all(l["items"] for l in LISTS) and len(LISTS) >= 7


def test_dashboard_and_checklists(monkeypatch, tmp_path):
    monkeypatch.setenv("FAHIMOS_HOME", str(tmp_path))
    ws = Workspace()

    async def exercise():
        app = Desk(ws, "en")
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause(1.2)
            assert isinstance(app.screen, HomeScreen)
            assert len(app.screen.query_one("#lists", ListView).children) == len(LISTS)
            await pilot.press("l")
            await pilot.pause()
            assert isinstance(app.screen, ChecklistsScreen)
            await pilot.press("space")
            await pilot.pause()
            await pilot.press("tab", "down")
            await pilot.pause()
            assert app.screen.current == LISTS[1]["id"]
            await pilot.press("escape")
            await pilot.pause()
    asyncio.run(exercise())
    assert Ticks(Runs(ws.path)).progress("security")[0] == 1


def test_security_center_screen(monkeypatch, tmp_path):
    from fahimos import ui
    from fahimos.security.tui import SecurityScreen
    from textual.widgets import DataTable, TabbedContent
    monkeypatch.setenv("FAHIMOS_HOME", str(tmp_path))
    monkeypatch.setattr(ui, "REPORTS", str(tmp_path / "r"))
    monkeypatch.setattr(ui, "run_step", lambda step, root=None: [{"category": step, "target": "t", "title": "Thing " + step,
                        "status": "fail" if step == "updates" else "pass", "evidence": "e", "remediation": "fix"}])
    ws = Workspace()

    async def exercise():
        app = Desk(ws, "en")
        async with app.run_test(size=(140, 40)) as pilot:
            await pilot.pause(0.5)
            await pilot.press("s")
            for _ in range(80):
                await pilot.pause(0.1)
                if isinstance(app.screen, ui.ResultsScreen):
                    break
            await pilot.press("escape")
            await pilot.pause(0.3)
            await pilot.press("x")
            await pilot.pause(0.8)
            assert isinstance(app.screen, SecurityScreen)
            tabs = app.screen.query_one(TabbedContent)
            for tab in ("t-audits", "t-findings", "t-remediation", "t-agents", "t-network", "t-api", "t-git",
                        "t-infrastructure", "t-compliance", "t-reports", "t-overview"):
                tabs.active = tab
                await pilot.pause(0.1)
            tabs.active = "t-findings"
            await pilot.pause(0.2)
            assert app.screen.query_one("#findings", DataTable).row_count == 1
            await pilot.press("escape")
    asyncio.run(exercise())
    from fahimos.security.store import SecurityStore
    s = SecurityStore(ws.path)
    assert s.list_audits()[0]["tools"] == {"fahimos": __import__("fahimos").__version__}
    assert s.find()[0]["tool"] == "fahimos"
