import asyncio
import json
from textual.widgets import Button, RadioButton, TabbedContent, Static, ListView
from fahimos.store import Workspace
from fahimos.ui import Desk


def test_language_switch(tmp_path, monkeypatch):
    monkeypatch.setenv("FAHIMOS_HOME", str(tmp_path))
    async def exercise():
        app = Desk(Workspace())
        async with app.run_test(size=(80, 29)) as pilot:
            await pilot.pause()
            app.screen.query(RadioButton)[2].value = True
            await pilot.pause()
            await pilot.click("#locale", offset=(6, 0))
            await pilot.pause()
            assert app.lang == "de"
            assert app.screen.profile() == "access"
            assert str(app.screen.query_one("#nav-start", Button).label) == "Audit starten"
            assert json.loads((tmp_path / "prefs.json").read_text())["lang"] == "de"
            await pilot.press("f3")
            await pilot.pause()
            assert "Warum" in str(app.screen.query_one("#cl-detail", Static).render())
            app.screen.query_one("#cl-items", ListView).index = 2
            await pilot.press("f7")
            await pilot.pause()
            assert app.screen.query_one("#cl-items", ListView).index == 2
            await pilot.press("f4")
            await pilot.pause()
            app.screen.query_one(TabbedContent).active = "t-malware"
            await pilot.pause()
            await pilot.press("f7")
            await pilot.pause()
            assert app.screen.query_one(TabbedContent).active == "t-malware"
            assert "starten" in str(app.screen.query_one("#run-malware", Button).label)
            await pilot.press("f5")
            await pilot.pause()
            await pilot.click("#open-guide")
            await pilot.pause()
            assert app.screen.language == "de"
            await pilot.press("right", "f7")
            await pilot.pause()
            assert app.screen.index == 1 and app.screen.language == "en"
    asyncio.run(exercise())


def test_switch_while_running_preserves_audit(tmp_path, monkeypatch):
    from fahimos import ui
    monkeypatch.setenv("FAHIMOS_HOME", str(tmp_path))
    monkeypatch.setattr(ui, "REPORTS", str(tmp_path / "out"))
    monkeypatch.setattr(ui, "run_step", lambda step: [
        {"category": step, "target": "server", "title": "Disk usage", "status": "pass",
         "evidence": "original", "remediation": ""}])

    async def exercise():
        app = Desk(Workspace())
        async with app.run_test(size=(80, 28)) as pilot:
            await pilot.press("s")
            await pilot.pause(.2)
            await pilot.press("f7")
            for _ in range(60):
                await pilot.pause(.1)
                if isinstance(app.screen, ui.ResultsScreen):
                    break
            await pilot.pause()
            assert "Speicherplatzbelegung" in str(app.screen.query_one("#detail", Static).render())
            await pilot.press("f7")
            await pilot.pause()
            assert "Disk usage" in str(app.screen.query_one("#detail", Static).render())
            assert len(app.runs.list()) == 1
            assert app.runs.checks(app.screen.rid)[0]["title"] == "Disk usage"
            await pilot.press("escape", "f6", "f7")
            await pilot.pause()
            assert app.lang == "de"
    asyncio.run(exercise())
