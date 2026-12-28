"""FAHIMOS OS terminal app.

Home dashboard (live graphs) → Start audit → live run → results.
Checklists, controls and manual hang off the home screen.

"""
import asyncio
import json
import datetime as dt
import socket
import os
from .defense import scan
from pathlib import Path

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Grid, Horizontal, Vertical, VerticalScroll
from .i18n import LocalScreen as Screen, tr
from textual.widgets import Button, Footer, Label, ListItem, ListView, ProgressBar, RadioButton, RadioSet, Sparkline, Static

from .catalog import CONTENT, CONTROLS, GUIDE, REFS, title
from .checklists import LISTS, BY_ID, Ticks
from .checks import PROFILE_STEPS, PROFILES, STATUS_LABELS, STATUS_ORDER, STEP_LABELS, profile_label, run_step, summary, verdict
from .engine import collect
from .metrics import Metrics, cpu_word, disk_word, human_rate, human_size, load_word, mem_word, net_word, uptime_text
from .runs import Runs, duration, export


from .palette import BG, BLUE, LINE, MUTED, ORANGE, RED, SKY, TEXT, DEEP, PANEL, SOFT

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
    day = tr("Today") if t.date() == today else tr("Yesterday") if t.date() == today - dt.timedelta(days=1) else t.strftime("%d %b %Y")
    return f"{day} {t:%H:%M}"


def verdict_label(s):
    label = verdict(s)[1]
    count, _, rest = label.partition(" ")
    return count + " " + tr(rest) if count.isdigit() else tr(label)


def pill(s):
    level, label = verdict(s)[0], verdict_label(s)
    return Text(f" {label} ", style=f"bold {BG} on {LEVEL[level]}")


def meter(done, total, width=10):
    full = round(width * done / total) if total else 0
    return Text.assemble(("▰" * full, SKY), ("▱" * (width - full), LINE))


def panel(widget, title, subtitle=""):
    widget.border_title = tr(title)
    if subtitle:
        widget.border_subtitle = tr(subtitle)
    return widget


class LanguageSwitch(Static, can_focus=True):
    BINDINGS = [Binding("enter,space", "toggle", "EN / DE", show=False)]

    def render(self):
        return Text.assemble(*[(f" {lang.upper()} ", f"bold {BG} on {ORANGE}" if
                                (self.app.lang == "de") == (lang == "de") else SKY)
                               for lang in ("en", "de")])

    def on_click(self, event):
        event.stop()
        self.app.call_later(self.app.action_language, "en" if event.x < 4 else "de")

    def action_toggle(self):
        self.app.call_later(self.app.action_language)


class TopBar(Horizontal):
    def __init__(self, section):
        super().__init__(classes="topbar")
        self.section = section

    def compose(self):
        yield Static(id="host-title")
        yield LanguageSwitch(id="locale")

    def on_mount(self):
        self.update_header()
        self.set_interval(15, self.update_header)

    def on_resize(self):
        self.update_header()

    def update_header(self):
        left = Text.assemble((NB + "FAHIM", f"bold {SKY}"), ("OS", f"bold {ORANGE}"),
                             (NB * 2 + "│" + NB * 2, MUTED), (sp(tr(self.section)), TEXT))
        right = sp(f"{socket.gethostname()}  ·  {dt.datetime.now():%d.%m. %H:%M} ")
        pad = self.size.width - 8 - left.cell_len - len(right)
        if pad > 0:
            left.append(NB * pad + right)
        if self.query("#host-title"):
            self.query_one("#host-title", Static).update(left)


SECTIONS = (
    ("home", "Dashboard"), ("start", "Start audit"), ("checklists", "Checklists"),
    ("security", "X Center"), ("manual", "Manuals"), ("controls", "Controls"),
)


class Navigation(Grid):
    """Persistent main sections with keyboard and mouse controls."""
    def __init__(self, active):
        super().__init__(classes="navigation")
        self.active_section = active

    def compose(self):
        for key, label in SECTIONS:
            yield Button(tr(label), id="nav-" + key, classes="selected" if key == self.active_section else "")

    def on_resize(self, event):
        self.set_class(event.size.width < (84 if self.app.lang == "de" else 74), "compact")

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
    selected_profile = 0
    BINDINGS = [Binding("s", "start", "Start audit", show=False), Binding("x", "security", "Security Center"), Binding("l", "checklists", "Checklists"),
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
                    panel(p, "[6] Audit profile", "S to start")
                    with RadioSet(id="profiles"):
                        for i, (_pid, label, _hint) in enumerate(PROFILES):
                            yield RadioButton(tr(label), value=i == self.selected_profile)
                    yield Static(tr(PROFILES[self.selected_profile][2]), id="hint", classes="muted")
                    yield Static(tr("Local diagnostics · no automatic fixes"), classes="muted tiny")
                with Vertical(classes="panel", id="historycard") as p:
                    panel(p, "[7] History")
                    yield ListView(id="history")
                    yield Static(tr("No check yet.\nPress Start audit to record the state of this server."), id="empty", classes="muted")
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
        if not self.query("#s-cpu"):
            return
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
            return Text.assemble((tr(word), f"bold {LEVEL[level]}"), (NB + "·" + NB + extra if extra else "", TEXT), ("\n" + tr(sentence), MUTED))

        cpu, mem, disk = n.get("cpu", 0.0), n.get("mem", 0.0), n.get("disk", 0.0)
        rx, tx = n.get("rx", 0.0), n.get("tx", 0.0)
        cpus, load = n.get("cpus", 1), n.get("load", 0.0)
        self.query_one("#g-cpu").border_subtitle = f"{cpu:.0f}%"
        self.query_one("#t-cpu", Static).update(words(*cpu_word(cpu), extra=sp(tr("load {:.1f} · {} cores").format(load, cpus))))
        self.query_one("#g-mem").border_subtitle = f"{mem:.0f}%"
        self.query_one("#t-mem", Static).update(words(*mem_word(mem), extra=sp(f"{human_size(n.get('mem_used', 0))} / {human_size(n.get('mem_total', 0))}")))
        self.query_one("#g-net").border_subtitle = f"↓ {human_rate(rx)}  ↑ {human_rate(tx)}"
        self.query_one("#t-net", Static).update(Text.assemble(
            (tr(net_word(rx + tx)[1]) + "\n", f"bold {LEVEL[net_word(rx + tx)[0]]}"),
            ("↓" + NB + tr("in") + NB, f"bold {SKY}"), (sp(human_rate(rx)) + NB * 3, TEXT), ("↑" + NB + tr("out") + NB, f"bold {ORANGE}"), (sp(human_rate(tx)), TEXT),
            ("\n" + tr(net_word(rx + tx)[2]), MUTED)))
        self.query_one("#g-disk").border_subtitle = tr("{:.0f}% used").format(disk)
        bar_w = max(8, (self.query_one("#diskbar").size.width or 20))
        full = round(bar_w * disk / 100)
        lvl = disk_word(disk)
        self.query_one("#diskbar", Static).update(Text.assemble(("█" * full, LEVEL[lvl[0]]), ("░" * (bar_w - full), LINE)))
        self.query_one("#t-disk", Static).update(words(lvl[0], lvl[1], sp(f"{tr('read')} {human_rate(n.get('rd', 0))} · {tr('write')} {human_rate(n.get('wr', 0))}"),
                                                       extra=sp(f"{human_size(n.get('disk_free', 0))} {tr('free')}")))
        self.update_logo(n)
        self.update_status(n)

    def update_logo(self, n):
        t = Text()
        for a, b in zip(LOGO_FAHIM, LOGO_OS):
            t.append(sp(a), style=f"bold {SKY}")
            t.append(NB * 2)
            t.append(sp(b), style=f"bold {ORANGE}")
            t.append("\n")
        t.append(sp(tr("Server health · checks · compliance")) + "\n", style=MUTED)
        t.append(sp(f"{socket.gethostname()} · {tr('up')} {uptime_text(n.get('uptime', 0))}"), style=TEXT)
        self.query_one("#logo", Static).update(t)

    def update_status(self, n):
        levels = [cpu_word(n.get("cpu", 0))[0], mem_word(n.get("mem", 0))[0], disk_word(n.get("disk", 0))[0],
                  load_word(n.get("load", 0), n.get("cpus", 1))[0]]
        last = next((r for r in self.app.runs.list(5) if r["status"] == "completed"), None)
        run_level = verdict(last["summary"])[0] if last else "muted"
        worst = "bad" if "bad" in levels or run_level == "bad" else "warn" if "warn" in levels or run_level == "warn" else "ok"
        headline = {"ok": tr("Vitals stable"), "warn": tr("Worth a look"), "bad": tr("Needs attention")}[worst]
        t = Text()
        t.append(f" {headline} ", style=f"bold {BG} on {LEVEL[worst]}")
        t.append("\n\n")
        parts = [(tr("Processor"), cpu_word(n.get("cpu", 0))), (tr("memory"), mem_word(n.get("mem", 0))),
                 (tr("disk"), disk_word(n.get("disk", 0))), (tr("tasks"), load_word(n.get("load", 0), n.get("cpus", 1)))]
        for i, (name, (lvl, word, _s)) in enumerate(parts):
            t.append(sp(name + " "), style=TEXT)
            t.append(sp(tr(word) if self.app.lang == "de" else word.lower()), style=f"bold {LEVEL[lvl]}")
            t.append(sp(" · ") if i < len(parts) - 1 else "\n", style=MUTED)
        if last:
            t.append(sp(f"{tr('Last check')} {when(last['started'])}: "), style=MUTED)
            t.append(sp(verdict_label(last["summary"])), style=f"bold {LEVEL[run_level]}")
            t.append(sp(tr(" — open it in History")) if run_level in ("bad", "warn") else "", style=MUTED)
        else:
            t.append(tr("No check yet — press Start audit (s) to look for problems."), style=MUTED)
        self.query_one("#status", Static).update(t)

    # ---------------------------------------------------------- lists
    async def load_history(self):
        runs = self.app.runs.list()
        lv = self.query_one("#history", ListView)
        await lv.clear()
        items = []
        for r in runs:
            line = Text.assemble((sp(when(r["started"])) + NB * 2, "bold"), (sp(tr(profile_label(r["profile"]))) + NB * 2, MUTED))
            if r["status"] == "completed":
                line.append_text(pill(r["summary"]))
            else:
                line.append(tr(" Interrupted "), style=f"{BG} on {MUTED}")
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
            name = tr(l["title"])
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
        self.query_one("#hint", Static).update(tr(PROFILES[event.index][2]))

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
        yield TopBar(tr("Running · ") + tr(profile_label(self.profile)))
        with VerticalScroll(classes="panel", id="runcard") as p:
            panel(p, "[1] " + tr(profile_label(self.profile)))
            yield Static(tr("Preparing check …"), id="phase")
            yield ProgressBar(total=len(self.steps) + 2, show_eta=False, id="bar")
            yield MatrixStream(id="rain")
            yield Static(id="counts", classes="muted")
            yield Static(id="steps")
            yield Static(tr("Running for 0 s · Esc cancels"), id="elapsed", classes="muted")
            yield Static(tr("Local diagnostic tools · no automatic fixes"), id="run-hint", classes="muted tiny")
        yield Footer()

    def on_mount(self):
        self.render_steps(-1)
        self.started = asyncio.get_running_loop().time()
        self.rid = None
        self.set_interval(1, self.tick)
        self.job = self.run_worker(self.execute(), exclusive=True)

    def tick(self):
        secs = int(asyncio.get_running_loop().time() - self.started)
        self.query_one("#elapsed", Static).update(tr("Running for {} s · Esc cancels").format(secs))

    def action_cancel(self):
        self.job.cancel()
        if self.rid:
            self.app.runs.cancel(self.rid)
        self.app.notify(tr("Check cancelled."), severity="warning")
        self.app.pop_screen()

    def localize_progress(self):
        bar = self.query_one(TopBar)
        bar.section = tr("Running · ") + tr(profile_label(self.profile))
        bar.update_header()
        bar.query_one(LanguageSwitch).refresh()
        self.query_one("#runcard").border_title = "[1] " + tr(profile_label(self.profile))
        self.query_one("#run-hint", Static).update(tr("Local diagnostic tools · no automatic fixes"))
        self.tick()
        self.render_steps(self.active_step)
        self.refresh_bindings()

    def render_steps(self, active):
        self.active_step = active
        if active >= 0:
            stages = [STEP_LABELS[step] for step in self.steps] + ["Saving results", "Writing report"]
            phase = tr("Step {} of {} · {}").format(active + 1, len(stages), tr(stages[active]))
            self.query_one("#phase", Static).update(Text(phase, style="bold"))
        t = Text()
        for i, step in enumerate(self.steps + ["save", "report"]):
            label = STEP_LABELS.get(step, {"save": tr("Save results & update controls"), "report": tr("Write report")}.get(step))
            label = tr(label)
            if i < active:
                t.append(NB * 2 + "✓" + NB, style=f"bold {SKY}"); t.append(sp(label) + "\n")
            elif i == active:
                t.append(NB * 2 + "●" + NB, style=f"bold {SKY}"); t.append(sp(label + tr("  (running)")) + "\n", style="bold")
            else:
                t.append(NB * 2 + "○" + NB, style=MUTED); t.append(sp(label) + "\n", style=MUTED)
        if self.size.height < 30 and len(self.steps) > 5:
            lines = t.split()
            first = max(0, min(active - 2, len(lines) - 5))
            t = Text("\n").join(lines[first:first + 5])
        self.query_one("#steps", Static).update(t)
        s = summary(self.results)
        counts = Text(sp(tr("{} results so far").format(len(self.results))))
        for k in STATUS_ORDER[:3]:
            if s[k]:
                name = SINGULAR[k] + ("s" if s[k] != 1 else "")
                counts.append(sp(f"  ·  {s[k]} {tr(name)}"), style=COLOR[k])
        self.query_one("#counts", Static).update(counts)

    async def execute(self):
        app = self.app
        rid = self.rid = app.runs.start(self.profile)
        bar = self.query_one("#bar", ProgressBar)
        for i, step in enumerate(self.steps):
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
        self.render_steps(len(self.steps))
        app.update_controls()
        bar.advance(1)
        self.render_steps(len(self.steps) + 1)
        app.runs.finish(rid)
        app.record_security(self.results)
        try:
            path = export(app.runs.get(rid), app.runs.checks(rid), REPORTS)
            app.runs.set_report(rid, path)
        except OSError as exc:
            app.notify(tr("Report not written") + " · " + str(exc), severity="error")
        bar.advance(1)
        await asyncio.sleep(0.3)
        app.notify(tr("Check finished") + " · " + verdict_label(summary(self.results)), title="FAHIMOS OS")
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
            yield Button(tr("All"), id="f-all", classes="stat")
            for k in STATUS_ORDER:
                yield Button(tr(STATUS_LABELS[k]), id="f-" + k, classes="stat s-" + k)
        with Horizontal(id="body"):
            with Vertical(classes="panel", id="checkspanel") as p:
                panel(p, "[1] Findings")
                yield ListView(id="checks")
            with VerticalScroll(id="detailbox", classes="panel") as p:
                panel(p, "[2] Details")
                yield Static(id="detail")
        with Horizontal(id="actions"):
            yield Button(tr("Export report"), id="export")
            yield Button(tr("New check"), id="again", classes="primary")
            yield Button(tr("Back"), id="back")
        yield Static(id="report", classes="muted")
        yield Footer()

    async def on_mount(self):
        runs = self.app.runs
        self.run = runs.get(self.rid)
        self.checks = runs.checks(self.rid)
        s = summary(self.checks)
        head = Text.assemble((sp(tr(profile_label(self.run["profile"]))), f"bold {SKY}"),
                             sp(f"  ·  {when(self.run['started'])}  ·  {self.run['host']}"))
        if duration(self.run):
            head.append(sp(f"  ·  {tr('took')} {duration(self.run)}"))
        head.append(NB * 3)
        head.append_text(pill(s) if self.run["status"] == "completed" else Text(tr(" Interrupted · results may be incomplete "), style=f"on {MUTED}"))
        self.query_one("#runhead", Static).update(head)
        self.query_one("#f-all", Button).label = f"{tr('All')} {len(self.checks)}"
        for k in STATUS_ORDER:
            self.query_one("#f-" + k, Button).label = f"{tr(STATUS_LABELS[k])} {s[k]}"
        if self.run.get("report"):
            self.query_one("#report", Static).update(tr("Report: ") + tilde(self.run["report"]))
        await self.fill()
        self.query_one("#checks", ListView).focus()

    async def fill(self):
        lv = self.query_one("#checks", ListView)
        await lv.clear()
        self.shown = [c for c in self.checks if self.filter == "all" or c["status"] == self.filter]
        await lv.extend(ListItem(Label(Text.assemble((f" {ICON[c['status']]} ", f"bold {COLOR[c['status']]}"),
                                                     (tr(c["title"]), "bold"), (NB * 2 + c["target"], MUTED)))) for c in self.shown)
        self.query_one("#checkspanel").border_subtitle = f"{len(self.shown)}"
        for b in self.query(".stat"):
            b.set_class(b.id == "f-" + self.filter, "chosen")
        if self.shown:
            lv.index = 0
            self.show(self.shown[0])
        else:
            self.query_one("#detail", Static).update(Text(tr("Nothing in this group."), style=MUTED))

    def show(self, c):
        t = Text()
        t.append(tr(c["title"]) + "\n", style="bold")
        t.append(f" {tr(STATUS_LABELS[c['status']])} ", style=f"bold {BG} on {COLOR[c['status']]}")
        t.append(sp(f"  {tr(c['category'])} · {c['target']}") + "\n\n", style=MUTED)
        t.append(tr(c["evidence"]) + "\n")
        if tr(c["remediation"]) and c["status"] != "pass":
            t.append(tr("\nNext step: "), style=f"bold {SKY}")
            t.append(tr(c["remediation"]) + "\n")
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
            return self.app.notify(tr("Report not written") + " · " + str(exc), severity="error")
        self.app.runs.set_report(self.rid, path)
        self.query_one("#report", Static).update(tr("Report: ") + tilde(path) + "  (+ .json)")
        self.app.notify(tr("Report saved to ") + tilde(path), title=tr("Export"))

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
            rows.append(ListItem(Label(Text.assemble((sp(tr(l["title"])) + "\n", "bold"), meter(done, total, 12), (sp(f" {done}/{total}"), MUTED))), id="cl-" + l["id"]))
        await lv.extend(rows)
        lv.index = [l["id"] for l in LISTS].index(self.current)

    async def load_items(self, keep=None):
        lst = BY_ID[self.current]
        self.items = self.app.ticks.state(self.current)
        lv = self.query_one("#cl-items", ListView)
        await lv.clear()
        rows = []
        width = max((len(tr(i.get("section", ""))) for i in self.items), default=0)
        last = None
        for it in self.items:
            box = Text("[✓] " if it["done"] else "[ ] ", style=f"bold {SKY}" if it["done"] else MUTED)
            tag = Text()
            if it["source"] == "check":
                tag = Text(NB * 2 + tr("verified by server check"), style=BLUE)
            elif it["auto"] in ("fail", "warn", "error"):
                tag = Text(NB * 2 + tr("server check: ") + tr(STATUS_LABELS[it["auto"]]).lower(), style=COLOR[it["auto"]])
            sec = Text()
            if width:
                label = tr(it.get("section", "")) if it.get("section") != last else ""
                sec = Text(sp(f"{label:<{width}} "), style=f"bold {ORANGE}")
                last = it.get("section")
            rows.append(ListItem(Label(Text.assemble(sec, box, (tr(it["title"]), TEXT if not it["done"] else MUTED), tag))))
        await lv.extend(rows)
        done = sum(i["done"] for i in self.items)
        self.query_one("#citems").border_title = f"[2] {tr(lst['title'])}"
        self.query_one("#citems").border_subtitle = f"{done}/{len(self.items)} · {tr('Space ticks')}"
        if self.items:
            lv.index = keep if keep is not None else 0
            self.show(self.items[lv.index])

    def show(self, it):
        lst = BY_ID[self.current]
        t = Text()
        if it.get("section"):
            t.append(tr(it["section"]) + " · ", style=f"bold {ORANGE}")
        t.append(tr(it["title"]) + "\n", style=f"bold {SKY}")
        t.append(tr("Why it matters  "), style=f"bold {ORANGE}"); t.append(tr(it["why"]) + "\n")
        t.append(tr("How to do it    "), style=f"bold {ORANGE}"); t.append(tr(it["how"]) + "\n")
        t.append(tr("Reference       "), style=f"bold {ORANGE}"); t.append(it["ref"] + "\n", style=MUTED)
        if it.get("check"):
            status = it["auto"]
            t.append(tr("Server check    "), style=f"bold {ORANGE}")
            t.append((f"“{tr(it['check'])}”: " + (tr(STATUS_LABELS[status]).lower() if status else tr("not run yet"))) + "\n",
                     style=COLOR.get(status, MUTED))
        t.append(f"\n{tr(lst['title'])} · {tr('for')}: {tr(lst['for'])} · {lst['ref']}", style=MUTED)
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
            self.query_one("#detail", Static).update(tr("No review yet. Run a check first: Start audit fills the controls it can observe."))
            return
        self.records = sorted(s["tasks"], key=lambda t: (not t["expired"], t["result"] != "fail", t["control"]))
        self.query_one("#ctrlpanel").border_subtitle = f"{s['audit']['scope']} · revision {s['revision']}"
        lv = self.query_one(ListView)
        await lv.extend(ListItem(Label(Text.assemble((sp(f" {t['control']:<7}"), "bold"), title(CONTROLS[t["control"]], self.app.lang),
                                                     (sp(f"  · {tr(t['result'])}") + (sp(tr(" · expired")) if t["expired"] else ""), MUTED)))) for t in self.records)
        lv.index = 0
        lv.focus()

    def on_list_view_highlighted(self, event):
        i = event.list_view.index
        if i is not None and i < len(getattr(self, "records", [])):
            t = self.records[i]
            self.query_one("#detail", Static).update(Text(f"{title(CONTROLS[t['control']], self.app.lang)}\n{t['owner'] or tr('No owner')} · {tr(t['state'])}\n\n{t['evidence'] or GUIDE[self.app.lang]}"))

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
        self.language = language if language in ("de", "es") else "en"
        self.index = 0

    def compose(self):
        yield TopBar("Compliance manual")
        yield Navigation("guide")
        with Horizontal(id="guide-tools"):
            yield Button("‹", id="previous")
            yield Static(id="chapter-title")
            yield Button("›", id="next")
            if self.language == "es":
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
        yield Button(tr("Compliance manual"), id="open-guide", classes="guide-link")
        with VerticalScroll(classes="panel", id="manual") as p:
            panel(p, " Operator manual ", " ↑ ↓  Scroll ")
            yield Static(tr("01   /   GETTING STARTED"), classes="chapter")
            t = Text()
            t.append(tr("The dashboard\n"), style=f"bold {SKY}")
            t.append(tr("The graphs update every second: processor, memory, internet traffic (current download ↓ and "
                     "upload ↑ of this server, not a speed test) and disk. Each one has a plain sentence telling you "
                     "whether it is fine.\n\n"))
            t.append(tr("Start audit\n"), style=f"bold {SKY}")
            t.append(tr("Reads local system files, /proc and the Docker socket (read-only), saves every result on this "
                     "machine, updates the compliance controls it can observe and writes a Markdown + JSON report to "
                     "~/fahimos-reports.\n\n"))
            t.append(tr("Result groups\n"), style=f"bold {SKY}")
            for k, meaning in (("fail", tr("something is wrong and should be fixed")),
                               ("error", tr("the source could not be read")),
                               ("warn", tr("worth a look, not necessarily wrong")),
                               ("skip", tr("not available here or needs root (sudo fahimos)")),
                               ("pass", tr("fine"))):
                t.append(f" {ICON[k]} {tr(STATUS_LABELS[k])}", style=f"bold {COLOR[k]}"); t.append(f" — {meaning}\n")
            yield Static(t)
            yield Static(tr("02   /   SECURITY CENTER"), classes="chapter")
            yield Static(tr("Open X Center to review Findings. Select a row to read the evidence. "
                         "Filter by severity or tool. Press T to change status and V to verify a fix. "
                         "Audit History compares runs and distinguishes missing coverage from a verified fix.\n"))
            yield Static(tr("03   /   MALWARE & ROOTKITS"), classes="chapter")
            yield Static(tr("Choose Malware in X Center or run fahimos check malware. Rootkit Hunter and chkrootkit "
                         "inspect the host with administrator privileges. ClamAV scans /tmp and /var/tmp. "
                         "Review warnings locally. Check engine permissions and signature updates after an error. "
                         "Esc cancels an active scan. Set FAHIMOS_REDUCED_MOTION=1 for a still progress view.\n"))
            yield Static(tr("04   /   CHECKLISTS & REFERENCES"), classes="chapter")
            t = Text()
            t.append(tr("\nChecklists\n"), style=f"bold {SKY}")
            t.append(tr("Linux basics, backups, GDPR, NIS2, ISO 27001, incident response and access. Tick items with Space. "
                     "Items the server check can verify are ticked automatically when the check passes.\n\n"))
            t.append(tr("Review guidance\n"), style=f"bold {SKY}")
            t.append(GUIDE.get(self.app.lang, GUIDE["en"]) + "\n\n")
            t.append(tr("References\n"), style=f"bold {SKY}")
            for kind, name, url in REFS.values():
                t.append(f" {name}", style="bold"); t.append(f" · {kind}\n {url}\n", style=MUTED)
            t.append(tr("\nGuidance only: not legal advice and not a certification."), style=MUTED)
            yield Static(t)
        yield Footer()


class Desk(App):
    BINDINGS = [Binding(f"f{i}", f"section('{section}')", label, show=False)
                for i, (section, label) in enumerate(SECTIONS, 1)] + [Binding("f7", "language", "EN / DE", show=False)]

    async def action_language(self, language=None):
        from .cli import home, prefs
        from .runs import write_private
        from .security.tui import SecurityScreen
        from textual.widgets import TabbedContent
        lang = language or ("en" if self.lang == "de" else "de")
        if self.lang == lang or not self.screen.query(TopBar):
            return
        self.lang = lang
        try:
            home().mkdir(mode=0o700, parents=True, exist_ok=True)
            write_private(home() / "prefs.json", json.dumps({**prefs(), "lang": lang}))
        except OSError:
            self.notify(tr("Language changed for this session only."), severity="warning")

        for screen in list(self.screen_stack):
            if not isinstance(screen, Screen):
                continue
            if isinstance(screen, RunScreen):
                screen.localize_progress()
                continue
            if isinstance(screen, HomeScreen):
                profile = screen.query_one(RadioSet).pressed_index
                screen.selected_profile = max(0, profile)
            elif isinstance(screen, SecurityScreen):
                tab = screen.query_one(TabbedContent).active
                filters = {w.id: w.value for w in screen.query("Input, Select")}
            elif isinstance(screen, ComplianceManual):
                screen.language = lang
            elif isinstance(screen, ChecklistsScreen):
                index = screen.query_one("#cl-items", ListView).index
            await screen.recompose()
            if isinstance(screen, HomeScreen):
                await screen.on_screen_resume()
                screen.query_one("#nav-start").focus()
            elif isinstance(screen, SecurityScreen):
                screen.on_mount()
                for key, value in filters.items():
                    screen.query_one("#" + key).value = value
                screen.query_one(TabbedContent).active = tab
                screen.fill_findings()
            elif isinstance(screen, ComplianceManual):
                screen.load_guide()
            elif isinstance(screen, ChecklistsScreen):
                await screen.load_lists()
                await screen.load_items(keep=index)
                screen.query_one("#cl-items").focus()
            elif isinstance(screen, (ResultsScreen, ControlsScreen)):
                await screen.on_mount()
            screen.refresh_bindings()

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
    #host-title {{width:1fr;height:1}}
    #locale {{width:8;height:1}}
    #locale:hover, #locale:focus {{background:{DEEP};text-style:underline}}
    .topbar {{dock:top;height:1;background:{BG};color:#dbe7f5}}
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
    Button.-primary {{background:{BLUE};color:{BG};border:none}}
    Button.-primary:hover, Button.-primary:focus {{background:{SKY}}}
    .navigation Button {{min-width:1;width:100%;padding:0;border:none;background:{PANEL};color:{TEXT};height:3}}
    .navigation Button.selected {{background:{SOFT};color:{ORANGE};text-style:bold}}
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
        """Start audit also feeds the Security Center: problems become tracked, verifiable findings."""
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
            self.notify(tr("Security Center not updated") + " · " + str(exc), severity="warning")

    def on_mount(self):
        self.set_interval(1, self.metrics.sample)
        self.push_screen(HomeScreen())

    def update_controls(self):
        """Start audit also refreshes the compliance controls it can observe."""
        try:
            try:
                aid = self.ws.audit()["id"]
            except ValueError:
                aid = self.ws.create(socket.gethostname()[:160] or "Local Linux", "company", "en")
            collect(self.ws, aid)
        except (ValueError, OSError) as exc:
            self.notify(tr("Controls not updated") + " · " + str(exc), severity="warning")
