import asyncio
from textual.widgets import TabbedContent
from fahimos import defense
from fahimos.store import Workspace
from fahimos.ui import Desk, HomeScreen, ResultsScreen


def test_engine_outcomes(monkeypatch):
    assert defense.result("clamav", 1, 0)["status"] == "fail"
    assert defense.result("clamav", 2, 1)["status"] == "error"
    assert defense.result("chkrootkit", 0, 1)["status"] == "warn"
    assert defense.result("rkhunter", 0, 0)["status"] == "pass"
    monkeypatch.setattr(defense, "executable", lambda tool: None)
    assert asyncio.run(defense.scan("clamav"))["status"] == "skip"


def test_navigation_and_scanner(monkeypatch, tmp_path):
    monkeypatch.setenv("FAHIMOS_HOME", str(tmp_path))
    monkeypatch.setattr("fahimos.ui.REPORTS", str(tmp_path / "reports"))
    monkeypatch.setattr(defense, "executable", lambda tool: None)

    async def exercise():
        app = Desk(Workspace())
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.click("#nav-manual")
            await pilot.pause()
            assert app.screen.query_one("#manual").size.height > 10
            await pilot.click("#nav-security")
            await pilot.pause()
            app.screen.query_one(TabbedContent).active = "t-malware"
            await pilot.pause()
            await pilot.click("#run-malware")
            for _ in range(45):
                await pilot.pause(0.1)
                if isinstance(app.screen, ResultsScreen):
                    break
            assert isinstance(app.screen, ResultsScreen)
            assert all(c["status"] == "skip" for c in app.screen.checks)
            await pilot.press("escape")
            await pilot.click("#nav-home")
            await pilot.pause()
            assert isinstance(app.screen, HomeScreen)
    asyncio.run(exercise())
