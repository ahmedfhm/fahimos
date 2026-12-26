import asyncio
from fahimos.checks import PROFILE_STEPS
from pathlib import Path
from fahimos.store import Workspace
from fahimos.ui import Desk, HomeScreen, ResultsScreen
from fahimos import ui
from textual.widgets import ListView


def fake_step(step, root=None):
    return [{"category": step, "target": "t", "title": "Thing " + step, "status": "fail" if step == "updates" else "pass",
             "evidence": "e [bold]not markup[/bold]", "remediation": "fix it"}]


def test_start_runs_everything(monkeypatch, tmp_path):
    monkeypatch.setenv("FAHIMOS_HOME", str(tmp_path))
    monkeypatch.setattr(ui, "run_step", fake_step)
    monkeypatch.setattr(ui, "REPORTS", str(tmp_path / "reports"))
    ws = Workspace()

    async def exercise():
        app = Desk(ws, "en")
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            assert isinstance(app.screen, HomeScreen)
            await pilot.pause(0.5)
            await pilot.press("s")
            for _ in range(100):
                await pilot.pause(0.1)
                if isinstance(app.screen, ResultsScreen):
                    break
            assert isinstance(app.screen, ResultsScreen)
            await pilot.pause(0.3)
            await pilot.pause()
            assert len(app.screen.query_one("#checks", ListView).children) == len(PROFILE_STEPS["full"])
            await pilot.click("#f-fail")
            await pilot.pause()
            assert len(app.screen.query_one("#checks", ListView).children) == 1
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, HomeScreen)
            assert len(app.screen.query_one("#history", ListView).children) == 1
            await pilot.press("c")
            await pilot.pause()
            await pilot.press("escape", "m")
            await pilot.pause()

    asyncio.run(exercise())
    runs = Desk(ws).runs.list()
    assert runs[0]["status"] == "completed" and runs[0]["summary"]["fail"] == 1
    assert Path(runs[0]["report"]).exists()
    assert ws.audit()["scope"]  # controls review created by Start


def test_empty_home(monkeypatch, tmp_path):
    monkeypatch.setenv("FAHIMOS_HOME", str(tmp_path))
    ws = Workspace()

    async def exercise():
        app = Desk(ws, "en")
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            assert app.screen.query_one("#empty").display
            await pilot.press("q")

    asyncio.run(exercise())
    assert ws.rows("SELECT id FROM audits") == []


def test_hanging_step_times_out_and_esc_cancels(monkeypatch, tmp_path):
    import time
    monkeypatch.setenv("FAHIMOS_HOME", str(tmp_path))
    monkeypatch.setattr(ui, "REPORTS", str(tmp_path / "reports"))
    monkeypatch.setattr(ui, "STEP_TIMEOUT", 0.3)
    monkeypatch.setattr(ui, "run_step", lambda step, root=None: time.sleep(1) or [])
    ws = Workspace()

    async def exercise():
        app = Desk(ws, "en")
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.press("down", "down", "down")  # focus stays on Start; profile Full
            await pilot.pause(0.5)
            await pilot.press("s")
            for _ in range(60):
                await pilot.pause(0.1)
                if isinstance(app.screen, ResultsScreen):
                    break
            assert isinstance(app.screen, ResultsScreen)
            await pilot.pause(0.3)
            assert all(c["status"] == "error" for c in app.screen.checks) and len(app.screen.checks) == len(PROFILE_STEPS["full"])
            await pilot.press("s")          # new check, then cancel it
            await pilot.pause(0.2)
            await pilot.press("escape")
            await pilot.pause(0.2)

    asyncio.run(exercise())
    statuses = [r["status"] for r in Desk(ws).runs.list()]
    assert "interrupted" in statuses and "completed" in statuses
