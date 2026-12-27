"""FAHIMOS OS terminal app.

Home dashboard (live graphs) → Start check → live run → results.
Checklists, controls and manual hang off the home screen.

"""
import asyncio
import datetime as dt
import socket
import os
from .defense import scan
from pathlib import Path

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Grid, Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Footer, Label, ListItem, ListView, ProgressBar, RadioButton, RadioSet, Sparkline, Static

from .catalog import CONTENT, CONTROLS, GUIDE, REFS, title
from .checklists import LISTS, BY_ID, Ticks
from .checks import PROFILE_STEPS, PROFILES, STATUS_LABELS, STATUS_ORDER, STEP_LABELS, profile_label, run_step, summary, verdict
from .engine import collect
from .metrics import Metrics, cpu_word, disk_word, human_rate, human_size, load_word, mem_word, net_word, uptime_text
from .runs import Runs, duration, export


from .palette import BG, BLUE, LINE, MUTED, NAVY, ORANGE, RED, SKY, TEXT, DEEP, PANEL, SOFT

REPORTS = "~/fahimos-reports"
STEP_TIMEOUT = 60
COLOR = {"fail": RED, "error": ORANGE, "warn": ORANGE, "skip": MUTED, "pass": SKY}
ICON = {"fail": "✗", "error": "!", "warn": "▲", "skip": "–", "pass": "✓"}
LEVEL = {"bad": RED, "warn": ORANGE, "ok": SKY, "muted": MUTED}
SINGULAR = {"fail": "problem", "error": "check error", "warn": "notice", "skip": "not checked", "pass": "passed"}
NB = " "

LOGO_FAHIM = ("█▀▀ ▄▀█ █ █ █ █▀▄▀█", "█▀  █▀█ █▀█ █ █ ▀ █")
LOGO_OS = ("█▀█ █▀▀", "█▄█ ▄▄█")


def tilde(path):
    home = str(Path.home())
    return "~" + path[len(home):] if path.startswith(home + "/") else path


def sp(s):
    return s.replace(" ", NB)


def when(iso):
    try:
        t = dt.datetime.fromisoformat(iso)
    except (TypeError, ValueError):
        return "—"
    today = dt.datetime.now(t.tzinfo).date()
    day = "Today" if t.date() == today else "Yesterday" if t.date() == today - dt.timedelta(days=1) else t.strftime("%d %b %Y")
    return f"{day} {t:%H:%M}"


def pill(s):
    level, label = verdict(s)
    return Text(f" {label} ", style=f"bold {BG} on {LEVEL[level]}")


def meter(done, total, width=10):
    full = round(width * done / total) if total else 0
    return Text.assemble(("▰" * full, SKY), ("▱" * (width - full), LINE))


def panel(widget, title, subtitle=""):
    widget.border_title = title
    if subtitle:
        widget.border_subtitle = subtitle
    return widget


class TopBar(Static):
    """Session and host header."""

    def __init__(self, section):
        super().__init__(classes="topbar")
        self.section = section

    def on_mount(self):
        self.set_interval(15, self.refresh)

    def render(self):
        left = Text.assemble((NB + "FAHIM", f"bold {SKY}"), ("OS", f"bold {ORANGE}"), (NB * 3 + "│" + NB * 2, "#5a7fb0"), (sp(self.section), "#dbe7f5"))
        right = Text(sp(f"{socket.gethostname()}  ·  {dt.datetime.now():%a %d %b  %H:%M} "), style="#dbe7f5")
        pad = max(1, self.size.width - left.cell_len - right.cell_len)
        return Text.assemble(left, NB * pad, right)


class Navigation(Grid):
    """Persistent main sections with keyboard and mouse controls."""
    def __init__(self, active):
        super().__init__(classes="navigation")
        self.active_section = active

    def compose(self):
        for key, label in (("home", "Dashboard"), ("security", "X Center"), ("checklists", "Checklists"),
                           ("manual", "Manuals"), ("controls", "Controls")):
            yield Button(label, id="nav-" + key, classes="selected" if key == self.active_section else "")
        yield Button("▶ Audit", id="nav-start")

    def on_resize(self, event):
        self.set_class(event.size.width < 74, "compact")

    def on_button_pressed(self, event):
        event.stop()
        if self.screen is not self.app.screen:
            return
        self.app.action_section(event.button.id[4:])


class MatrixStream(Static):
    def on_mount(self):
        self.frame = 0
        if os.getenv("FAHIMOS_REDUCED_MOTION") == "1":
            self.display = False
        else:
            self.set_interval(0.12, self.draw_frame)

    def draw_frame(self):
        self.frame += 1
        output = Text()
        for row in range(self.size.height):
            if row:
                output.append("\n")
            for column in range(self.size.width):
                head = (self.frame // (column % 3 + 1) + column * column + 5 * column) % 11
                distance = (head - row) % 11
                glyph = "0123456789ABCDEF"[(column * 13 + row * 7 + self.frame // 3) % 16]
                output.append(glyph if distance < 6 else " ",
                              style=(ORANGE, SKY, BLUE, "#3169af", "#234d83", DEEP)[min(distance, 5)])
        self.update(output)


class HomeScreen(Screen):
    BINDINGS = [Binding("s", "start", "Start check"), Binding("x", "security", "Security Center"), Binding("l", "checklists", "Checklists"),
                Binding("c", "controls", "Controls"), Binding("m", "manual", "Manual"), Binding("q", "app.quit", "Quit")]

    def compose(self) -> ComposeResult:
        yield TopBar("Dashboard")
        yield Navigation("home")
        with VerticalScroll(id="homescroll"):
            with Horizontal(id="toprow"):
                yield panel(Static(id="logo", classes="panel"), "[0] FAHIMOS OS")
                yield panel(Static(id="status", classes="panel"), "[1] Your server right now")
            with Horizontal(id="graphs"):
                with Vertical(id="g-cpu", classes="panel graph") as p:
                    panel(p, "[2] Processor (CPU)")
                    yield Sparkline([], id="s-cpu", summary_function=max)
                    yield Static(id="t-cpu", classes="gtext")
                with Vertical(id="g-mem", classes="panel graph") as p:
                    panel(p, "[3] Memory (RAM)")
                    yield Sparkline([], id="s-mem", summary_function=max)
                    yield Static(id="t-mem", classes="gtext")
                with Vertical(id="g-net", classes="panel graph") as p:
                    panel(p, "[4] Internet traffic")
                    yield Sparkline([], id="s-rx", classes="half rx", summary_function=max)
                    yield Sparkline([], id="s-tx", classes="half tx", summary_function=max)
                    yield Static(id="t-net", classes="gtext")
                with Vertical(id="g-disk", classes="panel graph") as p:
                    panel(p, "[5] Disk")
                    yield Static(id="diskbar")
                    yield Sparkline([], id="s-io", classes="half", summary_function=max)
                    yield Static(id="t-disk", classes="gtext")
            with Horizontal(id="bottom"):
                with Vertical(classes="panel", id="newcard") as p:
                    panel(p, "[6] New check")
                    with RadioSet(id="profiles"):
                        for i, (_pid, label, _hint) in enumerate(PROFILES):
                            yield RadioButton(label, value=i == 0)
                    yield Static(PROFILES[0][2], id="hint", classes="muted")
                    yield Button("▶  Start check", id="start")
                    yield Static("Local diagnostics · no automatic fixes", classes="muted tiny")
                with Vertical(classes="panel", id="historycard") as p:
                    panel(p, "[7] History")
                    yield ListView(id="history")
                    yield Static("No check yet.\nPress Start check to record the state of this server.", id="empty", classes="muted")
                with Vertical(classes="panel", id="listcard") as p:
                    panel(p, "[8] Checklists", "Enter opens")
                    yield ListView(id="lists")
        yield Footer()

    def on_mount(self):
        self.query_one("#nav-start", Button).focus()
        self.refresh_metrics()
        self.set_interval(1, self.refresh_metrics)

    async def on_screen_resume(self):
        await self.load_history()
        await self.load_lists()
        self.refresh_metrics()

    # ----------------------------------------------------------- live
    def refresh_metrics(self):
        m = self.app.metrics
        n = m.now
        width = max(10, self.query_one("#s-cpu").size.width or 40)
        cut = lambda series: list(series)[-width:]
        self.query_one("#s-cpu", Sparkline).data = cut(m.cpu)
        self.query_one("#s-mem", Sparkline).data = cut(m.mem)
        self.query_one("#s-rx", Sparkline).data = cut(m.rx)
        self.query_one("#s-tx", Sparkline).data = cut(m.tx)
        self.query_one("#s-io", Sparkline).data = [a + b for a, b in zip(cut(m.rd), cut(m.wr))]

        def words(level, word, sentence, extra=""):
            return Text.assemble((word, f"bold {LEVEL[level]}"), (NB + "·" + NB + extra if extra else "", TEXT), ("\n" + sentence, MUTED))

        cpu, mem, disk = n.get("cpu", 0.0), n.get("mem", 0.0), n.get("disk", 0.0)
        rx, tx = n.get("rx", 0.0), n.get("tx", 0.0)
        cpus, load = n.get("cpus", 1), n.get("load", 0.0)
        self.query_one("#g-cpu").border_subtitle = f"{cpu:.0f}%"
        self.query_one("#t-cpu", Static).update(words(*cpu_word(cpu), extra=sp(f"load {load:.1f} · {cpus} cores")))
        self.query_one("#g-mem").border_subtitle = f"{mem:.0f}%"
        self.query_one("#t-mem", Static).update(words(*mem_word(mem), extra=sp(f"{human_size(n.get('mem_used', 0))} / {human_size(n.get('mem_total', 0))}")))
        self.query_one("#g-net").border_subtitle = f"↓ {human_rate(rx)}  ↑ {human_rate(tx)}"
        self.query_one("#t-net", Static).update(Text.assemble(
            (net_word(rx + tx)[1] + "\n", f"bold {LEVEL[net_word(rx + tx)[0]]}"),
            ("↓" + NB + "in" + NB, f"bold {SKY}"), (sp(human_rate(rx)) + NB * 3, TEXT), ("↑" + NB + "out" + NB, f"bold {ORANGE}"), (sp(human_rate(tx)), TEXT),
            ("\n" + net_word(rx + tx)[2], MUTED)))
        self.query_one("#g-disk").border_subtitle = f"{disk:.0f}% used"
        bar_w = max(8, (self.query_one("#diskbar").size.width or 20))
        full = round(bar_w * disk / 100)
        lvl = disk_word(disk)
        self.query_one("#diskbar", Static).update(Text.assemble(("█" * full, LEVEL[lvl[0]]), ("░" * (bar_w - full), LINE)))
        self.query_one("#t-disk", Static).update(words(lvl[0], lvl[1], sp(f"read {human_rate(n.get('rd', 0))} · write {human_rate(n.get('wr', 0))}"),
                                                       extra=sp(f"{human_size(n.get('disk_free', 0))} free")))
        self.update_logo(n)
        self.update_status(n)

    def update_logo(self, n):
        t = Text()
        for a, b in zip(LOGO_FAHIM, LOGO_OS):
            t.append(sp(a), style=f"bold {SKY}")
            t.append(NB * 2)
            t.append(sp(b), style=f"bold {ORANGE}")
            t.append("\n")
        t.append(sp("Server health · checks · compliance") + "\n", style=MUTED)
        t.append(sp(f"{socket.gethostname()} · up {uptime_text(n.get('uptime', 0))}"), style=TEXT)
        self.query_one("#logo", Static).update(t)

    def update_status(self, n):
        levels = [cpu_word(n.get("cpu", 0))[0], mem_word(n.get("mem", 0))[0], disk_word(n.get("disk", 0))[0],
                  load_word(n.get("load", 0), n.get("cpus", 1))[0]]
        last = next((r for r in self.app.runs.list(5) if r["status"] == "completed"), None)
        run_level = verdict(last["summary"])[0] if last else "muted"
        worst = "bad" if "bad" in levels or run_level == "bad" else "warn" if "warn" in levels or run_level == "warn" else "ok"
        headline = {"ok": "Vitals stable", "warn": "Worth a look", "bad": "Needs attention"}[worst]
        t = Text()
        t.append(f" {headline} ", style=f"bold {BG} on {LEVEL[worst]}")
        t.append("\n\n")
        parts = [("Processor", cpu_word(n.get("cpu", 0))), ("memory", mem_word(n.get("mem", 0))),
                 ("disk", disk_word(n.get("disk", 0))), ("tasks", load_word(n.get("load", 0), n.get("cpus", 1)))]
        for i, (name, (lvl, word, _s)) in enumerate(parts):
            t.append(sp(name + " "), style=TEXT)
            t.append(sp(word.lower()), style=f"bold {LEVEL[lvl]}")
            t.append(sp(" · ") if i < len(parts) - 1 else "\n", style=MUTED)
        if last:
            t.append(sp(f"Last check {when(last['started'])}: "), style=MUTED)
            t.append(sp(verdict(last["summary"])[1]), style=f"bold {LEVEL[run_level]}")
            t.append(sp(" — open it in History") if run_level in ("bad", "warn") else "", style=MUTED)
        else:
            t.append("No check yet — press Start check (s) to look for problems.", style=MUTED)
        self.query_one("#status", Static).update(t)

    # ---------------------------------------------------------- lists
    async def load_history(self):
        runs = self.app.runs.list()
        lv = self.query_one("#history", ListView)
        await lv.clear()
        items = []
        for r in runs:
            line = Text.assemble((sp(when(r["started"])) + NB * 2, "bold"), (sp(profile_label(r["profile"])) + NB * 2, MUTED))
            if r["status"] == "completed":
                line.append_text(pill(r["summary"]))
            else:
                line.append(" Interrupted ", style=f"{BG} on {MUTED}")
            items.append(ListItem(Label(line), id="run-" + r["id"]))
        await lv.extend(items)
        self.query_one("#empty").display = not runs
        lv.display = bool(runs)

    async def load_lists(self):
        lv = self.query_one("#lists", ListView)
        idx = lv.index
        await lv.clear()
        ticks = self.app.ticks
        items = []
        for l in LISTS:
            done, total = ticks.progress(l["id"])
            width = max(10, (lv.size.width or (self.app.size.width - 34) // 2 - 5) - 8)
            name = l["title"]
            if len(name) > width:
                name = name[:width - 1] + "…"
            label = Text.assemble((sp(name.ljust(width)), TEXT), (sp(f" {done}/{total}"), MUTED))
            items.append(ListItem(Label(label), id="list-" + l["id"]))
        await lv.extend(items)
        if idx is not None:
            lv.index = idx

    def profile(self):
        idx = self.query_one(RadioSet).pressed_index
        return PROFILES[max(idx, 0)][0]

    def on_radio_set_changed(self, event):
        self.query_one("#hint", Static).update(PROFILES[event.index][2])

    def on_button_pressed(self, event):
        if event.button.id == "start":
            self.action_start()

    def on_list_view_selected(self, event):
        iid = event.item.id if event.item else ""
        if iid.startswith("run-"):
            self.app.push_screen(ResultsScreen(iid[4:]))
        elif iid.startswith("list-"):
            self.app.push_screen(ChecklistsScreen(iid[5:]))

    def action_start(self):
        self.app.push_screen(RunScreen(self.profile()))

    def action_checklists(self):
        self.app.action_section("checklists")

    def action_security(self):
        self.app.action_section("security")

    def action_controls(self):
        self.app.action_section("controls")

    def action_manual(self):
        self.app.action_section("manual")


class RunScreen(Screen):
    BINDINGS = [Binding("escape", "cancel", "Cancel"), Binding("q", "app.quit", "Quit")]

    def __init__(self, profile):
        super().__init__()
        self.profile = profile
        self.steps = PROFILE_STEPS[profile]
        self.results = []

    def compose(self) -> ComposeResult:
        yield TopBar("Running · " + profile_label(self.profile))
        with VerticalScroll(classes="panel", id="runcard") as p:
            panel(p, "[1] " + profile_label(self.profile))
            yield Static("Preparing check …", id="phase")
            yield ProgressBar(total=len(self.steps) + 2, show_eta=False, id="bar")
            yield MatrixStream(id="rain")
            yield Static(id="counts", classes="muted")
            yield Static(id="steps")
            yield Static("Running for 0 s · Esc cancels", id="elapsed", classes="muted")
            yield Static("Local diagnostic tools · no automatic fixes", classes="muted tiny")
        yield Footer()

    def on_mount(self):
        self.render_steps(-1)
        self.started = asyncio.get_running_loop().time()
        self.rid = None
        self.set_interval(1, self.tick)
        self.job = self.run_worker(self.execute(), exclusive=True)

    def tick(self):
        secs = int(asyncio.get_running_loop().time() - self.started)
        self.query_one("#elapsed", Static).update(f"Running for {secs} s · Esc cancels")

    def action_cancel(self):
        self.job.cancel()
        if self.rid:
            self.app.runs.cancel(self.rid)
        self.app.notify("Check cancelled.", severity="warning")
        self.app.pop_screen()

    def render_steps(self, active):
        t = Text()
        for i, step in enumerate(self.steps + ["save", "report"]):
            label = STEP_LABELS.get(step, {"save": "Save results & update controls", "report": "Write report"}.get(step))
            if i < active:
                t.append(NB * 2 + "✓" + NB, style=f"bold {SKY}"); t.append(sp(label) + "\n")
            elif i == active:
                t.append(NB * 2 + "●" + NB, style=f"bold {SKY}"); t.append(sp(label + "  (running)") + "\n", style="bold")
            else:
                t.append(NB * 2 + "○" + NB, style=MUTED); t.append(sp(label) + "\n", style=MUTED)
        if self.size.height < 30 and len(self.steps) > 5:
            lines = t.split()
            first = max(0, min(active - 2, len(lines) - 5))
            t = Text("\n").join(lines[first:first + 5])
        self.query_one("#steps", Static).update(t)
        s = summary(self.results)
        counts = Text(sp(f"{len(self.results)} results so far"))
        for k in STATUS_ORDER[:3]:
            if s[k]:
                counts.append(sp(f"  ·  {s[k]} {SINGULAR[k]}{'s' * (s[k] != 1 and k != 'skip')}"), style=COLOR[k])
        self.query_one("#counts", Static).update(counts)

    async def execute(self):
        app = self.app
        rid = self.rid = app.runs.start(self.profile)
        total = len(self.steps) + 2
        bar = self.query_one("#bar", ProgressBar)
        for i, step in enumerate(self.steps):
            self.query_one("#phase", Static).update(Text(f"Step {i + 1} of {total}: {STEP_LABELS[step]}", style="bold"))
            self.render_steps(i)
            try:
                if self.profile == "malware":
                    found = [await scan(step)]
                else:
                    found = await asyncio.wait_for(asyncio.to_thread(run_step, step), STEP_TIMEOUT)
            except asyncio.TimeoutError:
                found = [{"category": step, "target": STEP_LABELS[step], "title": "Step timed out", "status": "error",
                          "evidence": f"No answer within {STEP_TIMEOUT} s; the run continued without it.",
                          "remediation": "Run this check again; if it repeats, the source is hanging."}]
            app.runs.add(rid, found)
            self.results += found
            bar.advance(1)
            await asyncio.sleep(0.2)
        self.query_one("#phase", Static).update(Text(f"Step {total - 1} of {total}: Saving results", style="bold"))
        self.render_steps(len(self.steps))
        app.update_controls()
        bar.advance(1)
        self.render_steps(len(self.steps) + 1)
        self.query_one("#phase", Static).update(Text(f"Step {total} of {total}: Writing report", style="bold"))
        app.runs.finish(rid)
        app.record_security(self.results)
        try:
            path = export(app.runs.get(rid), app.runs.checks(rid), REPORTS)
            app.runs.set_report(rid, path)
        except OSError as exc:
            app.notify(f"Report not written: {exc}", severity="error")
        bar.advance(1)
        await asyncio.sleep(0.3)
        app.notify(f"Check finished: {verdict(summary(self.results))[1]}.", title="FAHIMOS OS")
        app.switch_screen(ResultsScreen(rid))


class ResultsScreen(Screen):
    BINDINGS = [Binding("escape,b", "back", "Back"), Binding("e", "export", "Export report"),
                Binding("s", "again", "New check"), Binding("a", "filter('all')", "All", show=False),
                Binding("q", "app.quit", "Quit")]

    def __init__(self, rid):
        super().__init__()
        self.rid = rid
        self.filter = "all"

    def compose(self) -> ComposeResult:
        yield TopBar("Results")
        yield Static(id="runhead")
        with Horizontal(id="stats"):
            yield Button("All", id="f-all", classes="stat")
            for k in STATUS_ORDER:
                yield Button(STATUS_LABELS[k], id="f-" + k, classes="stat s-" + k)
        with Horizontal(id="body"):
            with Vertical(classes="panel", id="checkspanel") as p:
                panel(p, "[1] Findings")
                yield ListView(id="checks")
            with VerticalScroll(id="detailbox", classes="panel") as p:
                panel(p, "[2] Details")
                yield Static(id="detail")
        with Horizontal(id="actions"):
            yield Button("Export report", id="export")
            yield Button("New check", id="again", classes="primary")
            yield Button("Back", id="back")
        yield Static(id="report", classes="muted")
        yield Footer()

    async def on_mount(self):
        runs = self.app.runs
        self.run = runs.get(self.rid)
        self.checks = runs.checks(self.rid)
        s = summary(self.checks)
        head = Text.assemble((sp(profile_label(self.run["profile"])), f"bold {SKY}"),
                             sp(f"  ·  {when(self.run['started'])}  ·  {self.run['host']}"))
        if duration(self.run):
            head.append(sp(f"  ·  took {duration(self.run)}"))
        head.append(NB * 3)
        head.append_text(pill(s) if self.run["status"] == "completed" else Text(" Interrupted · results may be incomplete ", style=f"on {MUTED}"))
        self.query_one("#runhead", Static).update(head)
        self.query_one("#f-all", Button).label = f"All {len(self.checks)}"
        for k in STATUS_ORDER:
            self.query_one("#f-" + k, Button).label = f"{STATUS_LABELS[k]} {s[k]}"
        if self.run.get("report"):
            self.query_one("#report", Static).update("Report: " + tilde(self.run["report"]))
        await self.fill()
        self.query_one("#checks", ListView).focus()

    async def fill(self):
        lv = self.query_one("#checks", ListView)
        await lv.clear()
        self.shown = [c for c in self.checks if self.filter == "all" or c["status"] == self.filter]
        await lv.extend(ListItem(Label(Text.assemble((f" {ICON[c['status']]} ", f"bold {COLOR[c['status']]}"),
                                                     (c["title"], "bold"), (NB * 2 + c["target"], MUTED)))) for c in self.shown)
        self.query_one("#checkspanel").border_subtitle = f"{len(self.shown)}"
        for b in self.query(".stat"):
            b.set_class(b.id == "f-" + self.filter, "chosen")
        if self.shown:
            lv.index = 0
            self.show(self.shown[0])
        else:
            self.query_one("#detail", Static).update(Text("Nothing in this group.", style=MUTED))

    def show(self, c):
        t = Text()
        t.append(c["title"] + "\n", style="bold")
        t.append(f" {STATUS_LABELS[c['status']]} ", style=f"bold {BG} on {COLOR[c['status']]}")
        t.append(sp(f"  {c['category']} · {c['target']}") + "\n\n", style=MUTED)
        t.append(c["evidence"] + "\n")
        if c["remediation"] and c["status"] != "pass":
            t.append("\nNext step: ", style=f"bold {SKY}")
            t.append(c["remediation"] + "\n")
        self.query_one("#detail", Static).update(t)

    def on_list_view_highlighted(self, event):
        if event.list_view.index is not None and 0 <= event.list_view.index < len(getattr(self, "shown", [])):
            self.show(self.shown[event.list_view.index])

    async def on_button_pressed(self, event):
        bid = event.button.id or ""
        if bid.startswith("f-"):
            await self.action_filter(bid[2:])
        elif bid == "export":
            self.action_export()
        elif bid == "again":
            self.action_again()
        elif bid == "back":
            self.action_back()

    async def action_filter(self, key):
        self.filter = "all" if key == self.filter and key != "all" else key
        await self.fill()

    def action_export(self):
        try:
            path = export(self.run, self.checks, REPORTS)
        except OSError as exc:
            return self.app.notify(f"Report not written: {exc}", severity="error")
        self.app.runs.set_report(self.rid, path)
        self.query_one("#report", Static).update("Report: " + tilde(path) + "  (+ .json)")
        self.app.notify("Report saved to " + tilde(path), title="Export")

    def action_again(self):
        self.app.switch_screen(RunScreen(self.run["profile"]))

    def action_back(self):
        if len(self.app.screen_stack) > 2:
            self.app.pop_screen()
        else:
            self.app.switch_screen(HomeScreen())


class ChecklistsScreen(Screen):
    BINDINGS = [Binding("escape,b", "app.pop_screen", "Back"), Binding("space", "toggle", "Tick / untick"),
                Binding("tab", "switch", "Switch panel", show=True), Binding("q", "app.quit", "Quit")]

    def __init__(self, start=None):
        super().__init__()
        self.current = start or LISTS[0]["id"]

    def compose(self) -> ComposeResult:
        yield TopBar("Checklists")
        yield Navigation("checklists")
        with Horizontal(id="clbody"):
            with Vertical(classes="panel", id="clists") as p:
                panel(p, "[1] Checklists")
                yield ListView(id="cl-lists")
            with Vertical(classes="panel", id="citems") as p:
                panel(p, "[2] Items", "Space ticks")
                yield ListView(id="cl-items")
        with VerticalScroll(classes="panel", id="cdetail") as p:
            panel(p, "[3] What it means")
            yield Static(id="cl-detail")
        yield Footer()

    async def on_mount(self):
        await self.load_lists()
        await self.load_items()
        self.query_one("#cl-items", ListView).focus()

    async def load_lists(self):
        lv = self.query_one("#cl-lists", ListView)
        await lv.clear()
        rows = []
        for l in LISTS:
            done, total = self.app.ticks.progress(l["id"])
            rows.append(ListItem(Label(Text.assemble((sp(l["title"]) + "\n", "bold"), meter(done, total, 12), (sp(f" {done}/{total}"), MUTED))), id="cl-" + l["id"]))
        await lv.extend(rows)
        lv.index = [l["id"] for l in LISTS].index(self.current)

    async def load_items(self, keep=None):
        lst = BY_ID[self.current]
        self.items = self.app.ticks.state(self.current)
        lv = self.query_one("#cl-items", ListView)
        await lv.clear()
        rows = []
        width = max((len(i.get("section", "")) for i in self.items), default=0)
        last = None
        for it in self.items:
            box = Text("[✓] " if it["done"] else "[ ] ", style=f"bold {SKY}" if it["done"] else MUTED)
            tag = Text()
            if it["source"] == "check":
                tag = Text(NB * 2 + "verified by server check", style=BLUE)
            elif it["auto"] in ("fail", "warn", "error"):
                tag = Text(NB * 2 + "server check: " + STATUS_LABELS[it["auto"]].lower(), style=COLOR[it["auto"]])
            sec = Text()
            if width:
                label = it.get("section", "") if it.get("section") != last else ""
                sec = Text(sp(f"{label:<{width}} "), style=f"bold {ORANGE}")
                last = it.get("section")
            rows.append(ListItem(Label(Text.assemble(sec, box, (it["title"], TEXT if not it["done"] else MUTED), tag))))
        await lv.extend(rows)
        done = sum(i["done"] for i in self.items)
        self.query_one("#citems").border_title = f"[2] {lst['title']}"
        self.query_one("#citems").border_subtitle = f"{done}/{len(self.items)} · Space ticks"
        if self.items:
            lv.index = keep if keep is not None else 0
            self.show(self.items[lv.index])

    def show(self, it):
        lst = BY_ID[self.current]
        t = Text()
        if it.get("section"):
            t.append(it["section"] + " · ", style=f"bold {ORANGE}")
        t.append(it["title"] + "\n", style=f"bold {SKY}")
        t.append("Why it matters  ", style=f"bold {ORANGE}"); t.append(it["why"] + "\n")
        t.append("How to do it    ", style=f"bold {ORANGE}"); t.append(it["how"] + "\n")
        t.append("Reference       ", style=f"bold {ORANGE}"); t.append(it["ref"] + "\n", style=MUTED)
        if it.get("check"):
            status = it["auto"]
            t.append("Server check    ", style=f"bold {ORANGE}")
            t.append((f"“{it['check']}”: " + (STATUS_LABELS[status].lower() if status else "not run yet")) + "\n",
                     style=COLOR.get(status, MUTED))
        t.append(f"\n{lst['title']} · for: {lst['for']} · {lst['ref']}", style=MUTED)
        self.query_one("#cl-detail", Static).update(t)

    async def on_list_view_highlighted(self, event):
        if event.list_view.id == "cl-lists" and event.item and event.item.id:
            lid = event.item.id[3:]
            if lid != self.current:
                self.current = lid
                await self.load_items()
        elif event.list_view.id == "cl-items":
            i = event.list_view.index
            if i is not None and i < len(getattr(self, "items", [])):
                self.show(self.items[i])

    async def on_list_view_selected(self, event):
        if event.list_view.id == "cl-lists":
            self.query_one("#cl-items", ListView).focus()
        elif event.list_view.id == "cl-items":
            await self.action_toggle()

    async def action_toggle(self):
        lv = self.query_one("#cl-items", ListView)
        if lv.index is None or not self.items:
            return
        idx = lv.index
        self.app.ticks.toggle(self.current, self.items[idx]["id"])
        await self.load_items(keep=idx)
        await self.load_lists()
        lv.focus()

    def action_switch(self):
        a, b = self.query_one("#cl-lists", ListView), self.query_one("#cl-items", ListView)
        (b if a.has_focus else a).focus()


class ControlsScreen(Screen):
    """The compliance controls (BSI / ISO / GDPR / NIS2) behind the checks."""
    BINDINGS = [Binding("escape,b", "app.pop_screen", "Back"), Binding("n", "norm", "Reference"),
                Binding("l", "lists", "Full checklists"), Binding("q", "app.quit", "Quit")]

    def action_lists(self):
        self.app.switch_screen(ChecklistsScreen())

    def compose(self) -> ComposeResult:
        yield TopBar("Controls")
        yield Navigation("controls")
        with Vertical(classes="panel", id="ctrlpanel") as p:
            panel(p, "[1] Controls")
            yield ListView(id="controls")
        with VerticalScroll(id="ctrldetail", classes="panel") as p:
            panel(p, "[2] Details", "n shows the reference")
            yield Static(id="detail")
        yield Footer()

    async def on_mount(self):
        try:
            s = self.app.ws.snapshot()
        except ValueError:
            self.query_one("#detail", Static).update("No review yet. Run a check first: Start check fills the controls it can observe.")
            return
        self.records = sorted(s["tasks"], key=lambda t: (not t["expired"], t["result"] != "fail", t["control"]))
        self.query_one("#ctrlpanel").border_subtitle = f"{s['audit']['scope']} · revision {s['revision']}"
        lv = self.query_one(ListView)
        await lv.extend(ListItem(Label(Text.assemble((sp(f" {t['control']:<7}"), "bold"), title(CONTROLS[t["control"]], "en"),
                                                     (sp(f"  · {t['result']}") + (sp(" · expired") if t["expired"] else ""), MUTED)))) for t in self.records)
        lv.index = 0
        lv.focus()

    def on_list_view_highlighted(self, event):
        i = event.list_view.index
        if i is not None and i < len(getattr(self, "records", [])):
            t = self.records[i]
            self.query_one("#detail", Static).update(Text(f"{title(CONTROLS[t['control']], 'en')}\n{t['owner'] or 'No owner'} · {t['state']}\n\n{t['evidence'] or GUIDE['en']}"))

    def action_norm(self):
        i = self.query_one(ListView).index
        if i is not None and i < len(getattr(self, "records", [])):
            self.query_one("#detail", Static).update(Text("\n".join(REFS[CONTROLS[self.records[i]["control"]][-1]])))


class ComplianceManual(Screen):
    BINDINGS = [Binding("escape", "app.pop_screen", "Back"),
                Binding("left", "chapter(-1)", "Previous"), Binding("right", "chapter(1)", "Next"),
                Binding("q", "app.quit", "Quit")]

    def __init__(self, language):
        super().__init__()
        self.language = "es" if language == "es" else "en"
        self.index = 0

    def compose(self):
        yield TopBar("Compliance manual")
        yield Navigation("guide")
        with Horizontal(id="guide-tools"):
            yield Button("‹", id="previous")
            yield Static(id="chapter-title")
            yield Button("›", id="next")
            yield Button("ES / EN", id="language")
        with VerticalScroll(id="guide-body", classes="panel", can_focus=True):
            yield Static(id="guide-text")
        yield Footer()

    def on_mount(self):
        self.load_guide()
        self.query_one("#guide-body").focus()

    def load_guide(self):
        raw = (CONTENT / f"compliance.{self.language}.md").read_text(encoding="utf-8")
        self.chapters = [part.split("\n", 1) for part in raw.split("\n## ")[1:]]
        self.action_chapter(0)

    def action_chapter(self, change):
        self.index = min(len(self.chapters) - 1, max(0, self.index + change))
        title, body = self.chapters[self.index]
        self.query_one("#chapter-title", Static).update(Text(
            f"{self.index + 1}/{len(self.chapters)}   {title}", style=f"bold {ORANGE}"))
        self.query_one("#previous").disabled = self.index == 0
        self.query_one("#next").disabled = self.index == len(self.chapters) - 1
        text = Text()
        for i, part in enumerate(body.strip().split("**")):
            text.append(part, style=f"bold {SKY}" if i % 2 else TEXT)
        self.query_one("#guide-text", Static).update(text)
        self.query_one("#guide-body").scroll_home(animate=False)

    def on_button_pressed(self, event):
        if event.button.id == "language":
            self.language = "en" if self.language == "es" else "es"
            self.load_guide()
        elif event.button.id in ("previous", "next"):
            self.action_chapter(1 if event.button.id == "next" else -1)


class ManualScreen(Screen):
    BINDINGS = [Binding("escape,b", "app.pop_screen", "Back"), Binding("q", "app.quit", "Quit")]

    def compose(self) -> ComposeResult:
        yield TopBar("Manual")
        yield Navigation("manual")
        yield Button("Compliance manual  ·  ES / EN", id="open-guide", classes="guide-link")
        with VerticalScroll(classes="panel", id="manual") as p:
            panel(p, " Operator manual ", " ↑ ↓  Scroll ")
            yield Static("01   /   GETTING STARTED", classes="chapter")
            t = Text()
            t.append("The dashboard\n", style=f"bold {SKY}")
            t.append("The graphs update every second: processor, memory, internet traffic (current download ↓ and "
                     "upload ↑ of this server, not a speed test) and disk. Each one has a plain sentence telling you "
                     "whether it is fine.\n\n")
            t.append("Start check\n", style=f"bold {SKY}")
            t.append("Reads local system files, /proc and the Docker socket (read-only), saves every result on this "
                     "machine, updates the compliance controls it can observe and writes a Markdown + JSON report to "
                     "~/fahimos-reports.\n\n")
            t.append("Result groups\n", style=f"bold {SKY}")
            for k, meaning in (("fail", "something is wrong and should be fixed"),
                               ("error", "the source could not be read"),
                               ("warn", "worth a look, not necessarily wrong"),
                               ("skip", "not available here or needs root (sudo fahimos)"),
                               ("pass", "fine")):
                t.append(f" {ICON[k]} {STATUS_LABELS[k]}", style=f"bold {COLOR[k]}"); t.append(f" — {meaning}\n")
            yield Static(t)
            yield Static("02   /   SECURITY CENTER", classes="chapter")
            yield Static("Open X Center to review Findings. Select a row to read the evidence. "
                         "Filter by severity or tool. Press T to change status and V to verify a fix. "
                         "Audit History compares runs and distinguishes missing coverage from a verified fix.\n")
            yield Static("03   /   MALWARE & ROOTKITS", classes="chapter")
            yield Static("Choose Malware in X Center or run fahimos check malware. Rootkit Hunter and chkrootkit "
                         "inspect the host with administrator privileges. ClamAV scans /tmp and /var/tmp. "
                         "Review warnings locally. Check engine permissions and signature updates after an error. "
                         "Esc cancels an active scan. Set FAHIMOS_REDUCED_MOTION=1 for a still progress view.\n")
            yield Static("04   /   CHECKLISTS & REFERENCES", classes="chapter")
            t = Text()
            t.append("\nChecklists\n", style=f"bold {SKY}")
            t.append("Linux basics, backups, GDPR, NIS2, ISO 27001, incident response and access. Tick items with Space. "
                     "Items the server check can verify are ticked automatically when the check passes.\n\n")
            t.append("Review guidance\n", style=f"bold {SKY}")
            t.append(GUIDE.get(self.app.lang, GUIDE["en"]) + "\n\n")
            t.append("References\n", style=f"bold {SKY}")
            for kind, name, url in REFS.values():
                t.append(f" {name}", style="bold"); t.append(f" · {kind}\n {url}\n", style=MUTED)
            t.append("\nGuidance only: not legal advice and not a certification.", style=MUTED)
            yield Static(t)
        yield Footer()


class Desk(App):
    BINDINGS = [Binding(f"f{i}", f"section('{section}')", section.title(), show=False)
                for i, section in enumerate(("home", "security", "checklists", "manual", "controls", "start"), 1)]

    def action_section(self, key):
        current = self.screen
        if not current.query(Navigation) or not current.is_mounted:
            return
        home = next((screen for screen in self.screen_stack if isinstance(screen, HomeScreen)), None)
        if home is None:
            return
        if key == "start":
            home.action_start()
            return
        if key == "home":
            if isinstance(current, ComplianceManual):
                self.pop_screen()
            if self.screen is not home:
                self.pop_screen()
            return
        if current.query_one(Navigation).active_section == key:
            return
        from .security.tui import SecurityScreen
        factories = {"security": lambda: SecurityScreen(self.security, self.ws.path),
                     "checklists": ChecklistsScreen, "manual": ManualScreen, "controls": ControlsScreen}
        if isinstance(current, ComplianceManual):
            self.pop_screen()
            current = self.screen
            if current.query_one(Navigation).active_section == key:
                return
        target = factories[key]()
        if current is home:
            self.push_screen(target)
        else:
            self.switch_screen(target)

    def on_button_pressed(self, event):
        if event.button.has_class("guide-link"):
            self.push_screen(ComplianceManual(self.lang))

    TITLE = "FAHIMOS OS"
    CSS = f"""
    Screen {{background:{BG};color:{TEXT}}}
    .topbar {{dock:top;height:1;background:{NAVY};color:#dbe7f5}}
    Footer {{background:{PANEL}}}
    Footer .footer-key--key {{color:{ORANGE};background:{PANEL}}}
    Footer .footer-key--description {{color:{TEXT};background:{PANEL}}}
    .panel {{background:{PANEL};border:round {LINE};border-title-color:{SKY};border-title-style:bold;
             border-subtitle-color:{ORANGE};padding:0 1;margin:0 0 0 0}}
    .panel:focus-within {{border:round {BLUE}}}
    .muted {{color:{MUTED}}}
    .tiny {{margin-top:1}}
    ListView {{background:{PANEL}}}
    ListView > ListItem.-highlight {{background:{DEEP}}}
    ListView:focus > ListItem.-highlight {{background:{BLUE};color:{BG}}}
    Sparkline {{height:4;margin-top:1}}
    Sparkline > .sparkline--max-color {{color:{SKY}}}
    Sparkline > .sparkline--min-color {{color:{DEEP}}}
    Sparkline.half {{height:2;margin-top:0}}
    Sparkline.tx > .sparkline--max-color {{color:{ORANGE}}}
    Sparkline.tx > .sparkline--min-color {{color:#6b5418}}
    #homescroll {{height:1fr}}
    #toprow {{height:7}}
    #toprow > .panel {{height:100%}}
    #logo {{width:46}}
    #status {{width:1fr}}
    #graphs {{height:11}}
    .graph {{width:1fr}}
    .gtext {{height:4}}
    #diskbar {{height:1;margin-top:1}}
    #bottom {{height:1fr;min-height:18}}
    #newcard {{width:34}}
    #historycard {{width:1fr}}
    #listcard {{width:1fr}}
    RadioSet {{background:{PANEL};border:none;width:100%}}
    RadioButton {{background:{PANEL}}}
    #start {{width:100%;margin-top:1;height:3;background:{BLUE};color:{BG};border:none;text-style:bold}}
    #start:focus, #start:hover {{background:{SKY};text-style:bold}}
    #history, #lists {{height:1fr}}
    .navigation {{height:3;grid-size:6 1;grid-rows:3;background:{BG}}}
    .navigation.compact {{height:6;grid-size:3 2;grid-rows:3 3}}
    .guide-link {{height:3;width:100%;border:none;background:{SOFT};color:{ORANGE};text-style:bold}}
    .guide-link:hover, .guide-link:focus {{background:{DEEP};color:{TEXT}}}
    #guide-tools {{height:3}}
    #guide-tools Button {{height:3;min-width:5;width:6;background:{SOFT};border:none;color:{SKY}}}
    #guide-tools Button:hover, #guide-tools Button:focus {{background:{DEEP}}}
    #guide-tools #language {{width:10}}
    #chapter-title {{width:1fr;height:3;content-align:center middle}}
    #guide-body {{height:1fr;padding:1 2}}
    RadioButton.-on > .toggle--button {{color:{ORANGE}}}
    #guide-text {{height:auto}}
    Button.-primary {{background:{NAVY};color:{TEXT};border:none}}
    Button.-primary:hover, Button.-primary:focus {{background:{DEEP}}}
    .navigation Button {{min-width:1;width:100%;padding:0;border:none;background:{PANEL};color:{TEXT};height:3}}
    .navigation Button.selected {{background:{NAVY};color:{ORANGE};text-style:bold}}
    .navigation Button:hover, .navigation Button:focus {{background:{DEEP};color:white}}
    #nav-start {{background:{ORANGE};color:{BG};text-style:bold}}
    #nav-start:hover, #nav-start:focus {{background:#ffc78a;color:{BG}}}
    #rain {{height:4;background:{BG};margin-bottom:1}}
    #runcard {{height:1fr;margin:0 1}}
    #runcard #steps {{height:auto}}
    #manual {{height:1fr;padding:1 3}}
    #manual Static {{height:auto}}
    #manual .chapter {{color:{SKY};text-style:bold;background:{SOFT};padding:1 2;margin-bottom:1}}
    Tabs Tab.-active {{color:{SKY};text-style:bold}}

    #bar {{margin:1 0;width:100%}}
    #bar Bar {{width:1fr}}
    #bar Bar > .bar--bar {{color:{SKY};background:{SOFT}}}
    #bar Bar > .bar--complete {{color:{SKY};background:{SOFT}}}
    #runhead {{padding:1 2 0 2;height:auto}}
    #stats {{height:1;padding:0 1;margin:1 0}}
    .stat {{min-width:6;margin-right:1;background:{SOFT};border:none;height:1}}
    .stat.chosen {{text-style:bold reverse}}
    .s-fail {{color:{RED}}} .s-error {{color:{ORANGE}}} .s-warn {{color:{ORANGE}}} .s-skip {{color:{MUTED}}} .s-pass {{color:{SKY}}}
    #body {{height:1fr}}
    #checkspanel {{width:1fr}}
    #checks {{height:1fr}}
    #detailbox {{width:45%;height:100%}}
    #actions {{height:3;padding:0 1}}
    #actions Button {{margin-right:1;background:{SOFT};border:none;height:3}}
    #actions Button.primary {{background:{BLUE};color:{BG};text-style:bold}}
    #report {{padding:0 2;height:auto}}
    #clbody {{height:1fr}}
    #clists {{width:38}}
    #citems {{width:1fr}}
    #cl-lists, #cl-items {{height:1fr}}
    #cdetail {{height:11}}
    #ctrlpanel {{height:1fr}}
    #ctrldetail {{height:10}}
    #manual {{margin:0 1}}
    """ + __import__("fahimos.security.tui", fromlist=["CSS"]).CSS

    def __init__(self, ws, lang="en"):
        super().__init__()
        self.ws, self.lang = ws, lang
        self.runs = Runs(ws.path)
        self.ticks = Ticks(self.runs)
        self.metrics = Metrics()
        from .security.store import SecurityStore
        self.security = SecurityStore(ws.path)

    def record_security(self, checks):
        """Start check also feeds the Security Center: problems become tracked, verifiable findings."""
        try:
            from .security.adapters import check_rule, parse_fahimos
            from .security.runner import local_target
            target = local_target()
            aid = self.security.start_audit(kind="scan", scope={"plan": [["fahimos", target]]}, requested_by="dashboard")
            findings = parse_fahimos(checks, target)
            self.security.record_tool(aid, "fahimos", target, __import__("fahimos").__version__, found=len(findings))
            self.security.record_builtin_passes(aid, target, [check_rule(c) for c in checks if c["status"] == "pass"])
            self.security.ingest(aid, findings)
            self.security.finish_audit(aid)
        except Exception as exc:
            self.notify(f"Security Center not updated: {exc}", severity="warning")

    def on_mount(self):
        self.set_interval(1, self.metrics.sample)
        self.push_screen(HomeScreen())

    def update_controls(self):
        """Start check also refreshes the compliance controls it can observe."""
        try:
            try:
                aid = self.ws.audit()["id"]
            except ValueError:
                aid = self.ws.create(socket.gethostname()[:160] or "Local Linux", "company", "en")
            collect(self.ws, aid)
        except (ValueError, OSError) as exc:
            self.notify(f"Controls not updated: {exc}", severity="warning")
