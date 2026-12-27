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
                if isinstance(app.screen, ResultsScreen) and hasattr(app.screen, "checks"):
                    break
            assert isinstance(app.screen, ResultsScreen)
            assert all(c["status"] == "skip" for c in app.screen.checks)
            await pilot.press("escape")
            await pilot.click("#nav-home")
            await pilot.pause()
            assert isinstance(app.screen, HomeScreen)
    asyncio.run(exercise())


def test_navigation_all_buttons_and_compliance(tmp_path, monkeypatch):
    monkeypatch.setenv("FAHIMOS_HOME", str(tmp_path))
    async def exercise():
        app = Desk(Workspace(), "es")
        async with app.run_test(size=(64, 26)) as pilot:
            await pilot.pause()
            assert [button.id for button in app.screen.query("Button")] == [
                "nav-home", "nav-start", "nav-checklists", "nav-security", "nav-manual", "nav-controls"]
            await pilot.press("f3")
            assert app.screen.query_one(".navigation").active_section == "checklists"
            for section in ("controls", "checklists", "security", "manual"):
                await pilot.click("#nav-" + section)
                await pilot.pause()
                assert app.screen.query_one(".navigation").active_section == section
                assert len(app.screen_stack) == 3
            await pilot.click("#open-guide")
            await pilot.pause()
            assert app.screen.language == "es"
            await pilot.press("right")
            await pilot.click("#language")
            assert app.screen.index == 1 and app.screen.language == "en"
            await pilot.press("f4")
            await pilot.pause()
            app.screen.query_one(TabbedContent).active = "t-compliance"
            await pilot.pause()
            await pilot.click("#security-guide")
            await pilot.pause()
            assert len(app.screen.chapters) == 12
            await pilot.press("f1")
            await pilot.pause()
            assert isinstance(app.screen, HomeScreen)
            from textual.widgets import RadioButton
            app.screen.query(RadioButton)[2].value = True
            await pilot.pause()
            await pilot.press("f6")
            await pilot.click("#nav-start")
            assert app.screen.profile == "access"
            await pilot.press("escape")
    asyncio.run(exercise())


def test_manual_matches_control_catalog():
    from fahimos.catalog import CONTENT, CONTROLS
    for language in ("en", "es"):
        manual = (CONTENT / f"compliance.{language}.md").read_text(encoding="utf-8")
        assert manual.count("\n## ") == 12
        assert all(control in manual for control in CONTROLS)
        assert all(state in manual for state in ("PASS", "SKIP", "WARN", "FAIL", "ERROR"))


def test_daily_reports(tmp_path, monkeypatch):
    import datetime as dt
    import json
    from fahimos.checks import hardening

    folder = tmp_path / "var/lib/fahimos-malware"
    folder.mkdir(parents=True)
    assert all(c["status"] == "skip" for c in defense.scheduled_results(tmp_path))

    async def fake(key):
        if key == "chkrootkit":
            raise RuntimeError("private")
        return defense.result(key, int(key == "clamav"), 0)

    monkeypatch.setattr(defense, "scan", fake)
    asyncio.run(defense.collect_daily(folder))
    rows = [c for c in hardening(tmp_path) if c["category"] == "malware"]
    assert [c["status"] for c in rows] == ["pass", "error", "fail"]
    for path in folder.glob("*.json"):
        data = json.loads(path.read_text())
        assert set(data) == {"engine", "checkedAt", "status"}
        data["checkedAt"] = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=2)).isoformat()
        path.write_text(json.dumps(data))
    assert [c["status"] for c in defense.scheduled_results(tmp_path)] == ["warn", "error", "fail"]
    (folder / "rkhunter.json").write_text("{")
    assert next(defense.scheduled_results(tmp_path))["status"] == "error"
