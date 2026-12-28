"""Security Center screen for the FahimOS terminal app."""
import json
import os
from pathlib import Path

from rich.text import Text
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from ..i18n import LocalScreen as Screen, tr
from textual.widgets import (Button, DataTable, Footer, Input, Label, ListItem, ListView, Select, Static, TabbedContent,
                             TabPane)

from . import lifecycle as L
from .catalog import TOOLS

from ..palette import BG, BLUE, LINE, MUTED, ORANGE, PANEL, RED, SKY, TEXT
SEV_COLOR = {"critical": "#ff4d6d", "high": RED, "medium": ORANGE, "low": SKY, "info": MUTED}
STATUS_COLOR = {L.OPEN: TEXT, L.CONFIRMED: TEXT, L.ASSIGNED: SKY, L.IN_PROGRESS: SKY, L.PENDING_REVIEW: ORANGE,
                L.PENDING_VERIFICATION: ORANGE, L.RESOLVED: SKY, L.REOPENED: RED, L.FALSE_POSITIVE: MUTED, L.ACCEPTED_RISK: MUTED}
SECTION_CATEGORIES = {
    "Network": ("network", "tls"),
    "API": ("api",),
    "Git": ("secret", "code", "dependency"),
    "Infrastructure": ("infrastructure", "container", "iac", "runtime", "supplychain", "other"),
}
TABS = ["Overview", "Malware", "Audit History", "Findings", "Remediation", "AI Agents", "Network", "API", "Git", "Infrastructure",
        "Compliance", "Reports"]


def sev(s):
    return Text(f" {tr(s).upper():<8}", style=f"bold {SEV_COLOR.get(s, MUTED)}")


def status_text(s):
    return Text(tr(s), style=STATUS_COLOR.get(s, TEXT))


class StatusModal(ModalScreen):
    """Change a finding's status as a person: only allowed transitions are offered."""
    DEFAULT_CSS = f"""
    StatusModal {{align:center middle}}
    StatusModal > Vertical {{width:70;height:auto;background:{PANEL};border:round {BLUE};padding:1 2}}
    StatusModal Button {{width:100%;margin-top:1}}
    """

    def __init__(self, finding):
        super().__init__()
        self.f = finding

    def compose(self):
        options = sorted(L.HUMAN.get(self.f["status"], set()))
        with Vertical():
            yield Label(Text(f"{self.f['id']} · {self.f['title'][:50]}", style=f"bold {SKY}"))
            yield Label(tr("Now") + " · " + tr(self.f["status"]))
            yield Select([(tr(o), o) for o in options], prompt=tr("New status"), id="target")
            yield Input(placeholder=tr("Reason (required for In Progress, False Positive, Accepted Risk, Reopened)"), id="reason")
            yield Input(placeholder=tr("Accepted risk expires (YYYY-MM-DD)"), id="expires")
            yield Label(tr("Resolved is set only by a verification audit."), classes="muted")
            yield Button(tr("Save"), id="save", variant="primary")
            yield Button(tr("Cancel"), id="cancel")

    def on_button_pressed(self, e):
        if e.button.id == "cancel":
            return self.dismiss(None)
        target = self.query_one("#target", Select).value
        if target in (None, Select.NULL, Select.BLANK):
            return self.app.notify(tr("Choose a status"), severity="warning")
        self.dismiss({"target": target, "reason": self.query_one("#reason", Input).value,
                      "expires": self.query_one("#expires", Input).value or None})


class SecurityScreen(Screen):
    BINDINGS = [Binding("escape,b", "app.pop_screen", "Back"), Binding("r", "refresh", "Refresh"),
                Binding("t", "status", "Change status"), Binding("v", "verify", "Verify"),
                Binding("e", "export_all", "Export all"), Binding("q", "app.quit", "Quit")]

    def __init__(self, store, folder):
        super().__init__()
        self.store, self.folder = store, folder
        self.rows = {}

    def compose(self):
        from ..ui import Navigation, TopBar
        from ..defense import SCANNERS, executable
        yield TopBar("Security Center")
        yield Navigation("security")
        with TabbedContent(id="sectabs"):
            with TabPane(tr("Overview"), id="t-overview"):
                with VerticalScroll():
                    yield Static(id="ov-main")
            with TabPane(tr("Malware"), id="t-malware"):
                with VerticalScroll(id="malware-panel"):
                    yield Static(tr("LOCAL DEFENSE   /   Malware & rootkits"), classes="chapter")
                    for key, (name, binary, _) in SCANNERS.items():
                        path = executable(key)
                        state = "Available" if path else tr("Missing")
                        if key != "clamav" and path and os.geteuid() != 0:
                            state = tr("Requires root")
                        scope = tr("Temporary files in /tmp and /var/tmp") if key == "clamav" else tr("Host rootkit indicators")
                        package = "clamav" if key == "clamav" else binary
                        yield Static(Text.assemble((name + "   ", "bold " + SKY), (tr(state), SKY if state == "Available" else ORANGE),
                                                   "\n" + scope + "  ·  " + (path or "Debian/Ubuntu: apt install " + package) + "\n"))
                    yield Button(tr("▶ Run malware audit"), id="run-malware", variant="primary")
                    yield Static(tr("Up to 10 minutes per engine. No automatic removal. Esc cancels the scan."), classes="muted")
                    yield Static(id="last-malware")
            with TabPane(tr("Audit History"), id="t-audits"):
                yield DataTable(id="audits", cursor_type="row", zebra_stripes=True)
                yield Static(id="audit-diff", classes="secdetail")
            with TabPane(tr("Findings"), id="t-findings"):
                with Horizontal(id="filters"):
                    yield Select([(tr(s), s) for s in L.SEVERITIES], prompt=tr("Severity"), id="f-sev")
                    yield Select([(tr(s), s) for s in L.STATES], prompt=tr("Status"), id="f-status")
                    yield Select([], prompt=tr("Tool"), id="f-tool")
                    yield Select([], prompt=tr("Server / repo / API"), id="f-asset")
                    yield Select([], prompt=tr("Owner"), id="f-owner")
                    yield Select([], prompt=tr("Project"), id="f-project")
                    yield Input(placeholder=tr("Seen since YYYY-MM-DD"), id="f-since")
                    yield Input(placeholder=tr("Search"), id="f-text")
                yield DataTable(id="findings", cursor_type="row", zebra_stripes=True)
                yield Static(id="finding-detail", classes="secdetail")
            with TabPane(tr("Remediation"), id="t-remediation"):
                yield DataTable(id="remediation", cursor_type="row", zebra_stripes=True)
                yield Static(tr("t: change status (approve a Pending Review → Pending Verification) · v: run verification"),
                             classes="muted")
            with TabPane(tr("AI Agents"), id="t-agents"):
                yield Static(id="agents")
            for sec in ("Network", "API", "Git", "Infrastructure"):
                with TabPane(tr(sec), id=f"t-{sec.lower()}"):
                    yield Static(id=f"tools-{sec.lower()}", classes="sectools")
                    yield DataTable(id=f"sec-{sec.lower()}", cursor_type="row", zebra_stripes=True)
            with TabPane(tr("Compliance"), id="t-compliance"):
                yield Button(tr("Compliance manual"), id="security-guide", classes="guide-link")
                with VerticalScroll():
                    yield Static(id="compliance")
            with TabPane(tr("Reports"), id="t-reports"):
                with VerticalScroll():
                    yield Static(tr("Export the current findings (sanitised). Files go to ~/fahimos-reports/security/."), classes="muted")
                    with Horizontal(id="reportbtns"):
                        for fmt in ("json", "md", "sarif", "pdf", "cyclonedx", "spdx", "defectdojo"):
                            yield Button(fmt.upper(), id=f"x-{fmt}")
                    yield Static(id="report-out")
        yield Footer()

    def on_mount(self):
        for tid, cols in (("audits", [tr("Audit"), tr("Kind"), tr("Status"), tr("Started"), tr("Duration"), tr("Seen"), tr("New"), tr("Errors"), tr("Tools")]),
                          ("findings", ["ID", tr("Severity"), tr("Status"), tr("Title"), tr("Tool"), tr("Asset"), tr("Owner"), tr("Last seen")]),
                          ("remediation", ["", "ID", tr("Severity"), tr("Status"), tr("Title"), tr("Owner"), tr("Lock"), tr("Blocked by")])):
            self.query_one(f"#{tid}", DataTable).add_columns(*cols)
        for sec in ("network", "api", "git", "infrastructure"):
            self.query_one(f"#sec-{sec}", DataTable).add_columns("ID", tr("Severity"), tr("Status"), tr("Title"), tr("Tool"), tr("Asset"))
        self.action_refresh()

    # ----------------------------------------------------------------- data
    def filters(self):
        def val(i):
            v = self.query_one(i, Select).value
            return None if v in (None, Select.NULL, Select.BLANK) else v
        since = self.query_one("#f-since", Input).value.strip() or None
        return dict(severity=val("#f-sev"), status=val("#f-status"), tool=val("#f-tool"), asset=val("#f-asset"),
                    owner=val("#f-owner"), project=val("#f-project"), since=since,
                    text=self.query_one("#f-text", Input).value.strip() or None, active_only=val("#f-status") is None)

    def on_screen_resume(self):
        if self.is_mounted:
            self.action_refresh()

    def action_refresh(self):
        latest = next((r for r in self.app.runs.list(100) if r["profile"] == "malware" and r["status"] == "completed"), None)
        if latest:
            lines = [f"{tr('Last audit')}  ·  {latest['finished']}"]
            lines.extend(f"{c['title']}  /  {tr(c['status']).upper()}  ·  {tr(c['evidence'])}"
                         for c in self.app.runs.checks(latest["id"]))
            self.query_one("#last-malware", Static).update(Text("\n".join(lines)))
        s = self.store
        allf = s.find(limit=5000)
        for sel, values in (("#f-tool", sorted({r["tool"] for r in s.rows("SELECT DISTINCT tool FROM sightings")})),
                            ("#f-asset", sorted({f["asset"] for f in allf})), ("#f-owner", sorted({f["owner"] for f in allf if f["owner"]})),
                            ("#f-project", sorted({f["project"] for f in allf if f["project"]}))):
            w = self.query_one(sel, Select)
            cur = w.value
            w.set_options([(v, v) for v in values])
            if cur in values:
                w.value = cur
        self.fill_overview()
        self.fill_audits()
        self.fill_findings()
        self.fill_remediation()
        self.fill_agents()
        self.fill_sections(allf)
        self.fill_compliance()

    def fill_overview(self):
        st = self.store.stats()
        t = Text()
        t.append(tr("Security Overview\n\n"), style=f"bold {SKY}")
        for s in L.SEVERITIES:
            n = st["active_by_severity"].get(s, 0)
            t.append(f" {n:>4} ", style=f"bold {BG} on {SEV_COLOR[s]}")
            t.append(f" {tr(s):<10}")
        t.append(f"\n\n{tr('Active findings')} {st['active']}   ·   {tr('audits')} {st['audits']}   ·   {tr('pending verifications')} "
                 f"{st['pending_verifications']}   ·   {tr('claimed by agents')} {st['claimed']}\n\n")
        t.append(tr("By status\n"), style=f"bold {SKY}")
        for s in L.STATES:
            if st["by_status"].get(s):
                t.append(f"  {tr(s):<22}", style=STATUS_COLOR[s]); t.append(f"{st['by_status'][s]}\n")
        last = self.store.list_audits(1)
        if last:
            a = last[0]
            t.append(f"\n{tr('Last audit')} {a['id']} · {tr(a['kind'])} · {tr(a['status'])} · {(a['duration'] or 0):.0f} s · "
                     f"{a['summary'].get('findings_seen', 0)} {tr('seen')}, {a['summary'].get('new', 0)} {tr('new')}\n", style=MUTED)
        else:
            t.append(tr("\nNo audit yet. Run `fahimos sec scan` or press Start check on the dashboard.\n"), style=MUTED)
        t.append(tr("\nEvery finding is a task: claim → fix → review → verification audit → Resolved. "
                 "A resolved finding that reappears is reopened automatically."), style=MUTED)
        self.query_one("#ov-main", Static).update(t)

    def fill_audits(self):
        dt_ = self.query_one("#audits", DataTable)
        dt_.clear()
        self.audit_ids = []
        for a in self.store.list_audits(200):
            self.audit_ids.append(a["id"])
            dt_.add_row(a["id"], tr(a["kind"]), tr(a["status"]), a["started"][:19].replace("T", " "), f"{(a['duration'] or 0):.0f}s",
                        str(a["summary"].get("findings_seen", 0)), str(a["summary"].get("new", 0)), str(len(a["errors"] or [])),
                        ", ".join(f"{k} {v}"[:24] for k, v in (a["tools"] or {}).items())[:60])

    def fill_table(self, tid, rows, cols):
        dt_ = self.query_one(f"#{tid}", DataTable)
        dt_.clear()
        self.rows[tid] = [r["id"] for r in rows]
        for f in rows:
            dt_.add_row(*cols(f))

    def fill_findings(self):
        rows = self.store.find(**self.filters(), limit=2000)
        self.fill_table("findings", rows, lambda f: (f["id"], sev(f["severity"]), status_text(f["status"]), tr(f["title"])[:70],
                                                     f["tool"], f["asset"][:34], f["owner"] or "—", f["last_seen"][:10]))
        if rows:
            self.show_finding(rows[0]["id"])
        else:
            self.query_one("#finding-detail", Static).update(Text(tr("No findings match the filters."), style=MUTED))

    def fill_remediation(self):
        rows = self.store.find(active_only=True, limit=2000)
        now = __import__("fahimos.security.store", fromlist=["now"]).now()

        def cols(f):
            g = self.store.get(f["id"])
            box = "[✓]" if f["status"] in (L.PENDING_REVIEW, L.PENDING_VERIFICATION) else "[ ]"
            lock = f"{f['lock_by']} {tr('until')} {f['lock_until'][11:16]}" if f["lock_until"] and f["lock_until"] > now else ""
            blocked = ", ".join(d for d in g["depends_on"] if self.store.get(d)["status"] not in L.CLOSED)
            return (box, f["id"], sev(f["severity"]), status_text(f["status"]), f["title"][:60], f["owner"] or "—", lock, blocked)
        self.fill_table("remediation", rows, cols)

    def fill_agents(self):
        t = Text()
        t.append(tr("AI Agents\n\n"), style=f"bold {SKY}")
        toks = self.store.tokens()
        if not toks:
            t.append(tr("No agent token yet. Create one with:  fahimos sec agent add claude-code   (or codex)\n"), style=MUTED)
        for k in toks:
            t.append(f"  {k['name']:<20}", style="bold"); t.append(f"{k['kind']:<7} {tr('created')} {k['created'][:10]}  {tr('last used')} {(k['last_used'] or '—')[:16]}"
                                                          + (tr("  REVOKED") if k["revoked"] else "") + "\n", style=MUTED if k["revoked"] else TEXT)
        t.append(tr("\nClaimed findings\n"), style=f"bold {SKY}")
        claimed = self.store.rows("SELECT id, title, lock_by, lock_until, status FROM findings WHERE lock_until > ? ORDER BY lock_until",
                                  __import__("fahimos.security.store", fromlist=["now"]).now())
        for c in claimed or []:
            t.append(f"  {c['id']}  {c['lock_by']:<16} {tr('until')} {c['lock_until'][11:16]}  {c['status']:<16} {c['title'][:50]}\n")
        if not claimed:
            t.append(tr("  none\n"), style=MUTED)
        t.append(tr("\nRecent agent activity\n"), style=f"bold {SKY}")
        for e in self.store.rows("SELECT at, actor, action, finding, note FROM events WHERE actor_kind='agent' ORDER BY seq DESC LIMIT 25"):
            t.append(f"  {e['at'][:16].replace('T', ' ')}  {e['actor']:<16} {e['action']:<22} {e['finding']}  {e['note'][:50]}\n")
        t.append(tr("\nAgents can claim, propose fixes, link commits/PRs and ask for review or verification. "
                 "They cannot approve, accept risk, mark false positives or resolve."), style=MUTED)
        self.query_one("#agents", Static).update(t)

    def fill_sections(self, allf):
        from .runner import detect
        det = detect()
        for sec, cats in SECTION_CATEGORIES.items():
            rows = [f for f in allf if f["category"] in cats and f["status"] in L.ACTIVE]
            self.fill_table(f"sec-{sec.lower()}", rows, lambda f: (f["id"], sev(f["severity"]), status_text(f["status"]),
                                                                   tr(f["title"])[:70], f["tool"], f["asset"][:34]))
            catalog_sec = {"Git": ("Git",), "Infrastructure": ("Infrastructure",), "Network": ("Network",), "API": ("API",)}[sec]
            t = Text()
            for name, d in det.items():
                if d["section"] in catalog_sec:
                    t.append("● " if d["installed"] else "○ ", style=SKY if d["installed"] else MUTED)
                    t.append(f"{name}  ", style=TEXT if d["installed"] else MUTED)
            t.append(f"\n{len(rows)} {tr('active findings')} · {tr('install')}: fahimos sec install <tool> · {tr('scope')}: fahimos sec scope add …", style=MUTED)
            self.query_one(f"#tools-{sec.lower()}", Static).update(t)

    def fill_compliance(self):
        from ..checklists import LISTS
        t = Text()
        t.append(tr("Compliance\n\n"), style=f"bold {SKY}")
        ticks = getattr(self.app, "ticks", None)
        if ticks:
            for l in LISTS:
                done, total = ticks.progress(l["id"])
                t.append(f"  {tr(l['title']):<32}", style=TEXT); t.append("▰" * round(12 * done / total), style=SKY)
                t.append("▱" * (12 - round(12 * done / total)), style=LINE); t.append(f" {done}/{total}\n", style=MUTED)
        crit = self.store.find(severity=["critical", "high"], active_only=True)
        t.append(f"\n{tr('Open critical/high findings')}: {len(crit)}. ", style=ORANGE if crit else SKY)
        t.append(tr("ISO 27001 A.8.8, NIS2 Art. 21(2)(e) and BSI OPS.1.1.3 expect known vulnerabilities to be handled in time; "
                 "this list and its verification history are the evidence.\n"), style=MUTED)
        self.query_one("#compliance", Static).update(t)

    # ------------------------------------------------------------- details
    def selected(self):
        tabs = self.query_one(TabbedContent).active
        tid = {"t-findings": "findings", "t-remediation": "remediation", "t-network": "sec-network", "t-api": "sec-api",
               "t-git": "sec-git", "t-infrastructure": "sec-infrastructure"}.get(tabs)
        if not tid:
            return None
        dt_ = self.query_one(f"#{tid}", DataTable)
        ids = self.rows.get(tid, [])
        return ids[dt_.cursor_row] if ids and 0 <= dt_.cursor_row < len(ids) else None

    def on_data_table_row_highlighted(self, e):
        if e.data_table.id == "audits":
            i = e.cursor_row
            if 0 <= i < len(getattr(self, "audit_ids", [])):
                aid = self.audit_ids[i]
                t = Text()
                a = self.store.audit(aid)
                t.append(f"{aid}\n", style=f"bold {SKY}")
                for c in a["coverage"]:
                    t.append(f"  {c['tool']:<12} {c['asset'][:40]:<40} {c['version'][:22]:<22} {c['status']:<8} {c['found']} {tr('found')} {c['error'][:60]}\n")
                if i + 1 < len(self.audit_ids):
                    d = self.store.diff(self.audit_ids[i + 1], aid)
                    t.append(f"\n{tr('Compared with')} {self.audit_ids[i + 1]}:  ", style=MUTED)
                    for k, col in (("new", RED), ("persistent", ORANGE), ("fixed", SKY), ("reopened", RED)):
                        t.append(f"{tr(k)} {len(d[k])}  ", style=col)
                self.query_one("#audit-diff", Static).update(t)
            return
        if e.data_table.id == "findings":
            fid = self.selected()
            if fid:
                self.show_finding(fid)

    def show_finding(self, fid):
        f = self.store.get(fid)
        t = Text()
        t.append(f"{f['id']} · {tr(f['title'])}\n", style=f"bold {SKY}")
        t.append_text(sev(f["severity"])); t.append("  "); t.append_text(status_text(f["status"]))
        t.append(f"   {tr('confidence')} {f['confidence']} · {tr('tools')} {', '.join(f['tools'])}\n", style=MUTED)
        ids = " · ".join(x for x in (f["cve"], f["cwe"], f"CVSS {f['cvss']}" if f["cvss"] else "", f"EPSS {f['epss']}" if f["epss"] else "") if x)
        loc = f"{f['file']}:{f['line']}" if f["file"] else ""
        for label, val in ((tr("Where"), f"{f['asset']} {loc} {('@' + f['commit_sha'][:10]) if f['commit_sha'] else ''}"), ("IDs", ids),
                           (tr("Seen"), f"{f['first_seen'][:10]} → {f['last_seen'][:10]}"), (tr("Fix"), tr(f["recommendation"])),
                           (tr("Done when"), f["acceptance"]), (tr("Evidence (untrusted)"), f["evidence"][:300]),
                           (tr("Owner"), f"{f['owner'] or '—'} {tr('(locked until ') + f['lock_until'][11:16] + ')' if f['locked'] else ''}"),
                           (tr("Depends on"), ", ".join(f["depends_on"])), (tr("Links"), ", ".join(f"{l['kind']} {l['ref']}" for l in f["links"])),
                           (tr("Last verification"), (f["verifications"][-1]["result"] + " · " + (f["verifications"][-1]["evidence"] or "")[:80]) if f["verifications"] else "")):
            if val and val.strip():
                t.append(f"{label:<20}", style=f"bold {ORANGE}"); t.append(f"{val}\n")
        self.query_one("#finding-detail", Static).update(t)

    def on_select_changed(self, e):
        if e.select.id and e.select.id.startswith("f-"):
            self.fill_findings()

    def on_input_submitted(self, e):
        if e.input.id in ("f-since", "f-text"):
            self.fill_findings()

    # ------------------------------------------------------------- actions
    def action_status(self):
        fid = self.selected()
        if not fid:
            return self.app.notify(tr("Select a finding first"), severity="warning")
        f = self.store.get(fid)

        def done(res):
            if not res:
                return
            try:
                self.store.transition(fid, res["target"], os.environ.get("USER", "operator"), "human", res["reason"],
                                      f["version"], res["expires"])
                self.app.notify(f"{fid} → {tr(res['target'])}")
            except Exception as exc:
                self.app.notify(str(exc), severity="error")
            self.action_refresh()
        self.app.push_screen(StatusModal(f), done)

    def action_verify(self):
        from .runner import verify
        fid = self.selected()
        try:
            res = verify(self.store, self.folder, [fid] if fid else None, requested_by=os.environ.get("USER", "operator"))
            self.app.notify(tr('Verification audit {} finished').format(res['id']) if res else tr("Nothing to verify"))
        except Exception as exc:
            self.app.notify(str(exc), severity="error")
        self.action_refresh()

    def export(self, fmt):
        from . import exports as X
        from .runner import local_target
        out = Path.home() / "fahimos-reports" / "security"
        out.mkdir(parents=True, exist_ok=True)
        fs = X.findings_for_export(self.store, active_only=False)
        ext = {"json": "json", "md": "md", "sarif": "sarif", "pdf": "pdf", "cyclonedx": "cdx.json", "spdx": "spdx.json", "defectdojo": "dojo.json"}[fmt]
        path = out / f"security-findings.{ext}"
        if fmt == "pdf":
            X.to_pdf(self.store, fs, path)
        else:
            data = {"json": lambda: X.to_json(self.store, fs), "md": lambda: X.to_markdown(self.store, fs), "sarif": lambda: X.to_sarif(fs),
                    "defectdojo": lambda: X.to_defectdojo(fs),
                    "cyclonedx": lambda: X.to_cyclonedx(X.inventory(local_target())[0], [f for f in fs if f["asset"] == local_target()], local_target()),
                    "spdx": lambda: X.to_spdx(X.inventory(local_target())[0], local_target())}[fmt]()
            path.write_text(data if isinstance(data, str) else json.dumps(data, ensure_ascii=False, indent=1, default=str))
        os.chmod(path, 0o600)
        return path

    def on_button_pressed(self, e):
        if e.button.id == "run-malware":
            from ..ui import RunScreen
            self.app.push_screen(RunScreen("malware"))
            return
        if e.button.id and e.button.id.startswith("x-"):
            try:
                p = self.export(e.button.id[2:])
                self.query_one("#report-out", Static).update(tr("Written") + " · " + str(p))
                self.app.notify(tr("Exported") + " · " + p.name)
            except Exception as exc:
                self.app.notify(str(exc), severity="error")

    def action_export_all(self):
        for fmt in ("json", "md", "sarif", "pdf"):
            self.export(fmt)
        self.app.notify(tr("JSON, Markdown, SARIF and PDF written to ~/fahimos-reports/security/"))


CSS = f"""
SecurityScreen TabbedContent {{height:1fr}}
SecurityScreen TabPane {{padding:0 1}}
SecurityScreen DataTable {{height:1fr;background:{PANEL}}}
SecurityScreen .secdetail {{height:12;background:{PANEL};border:round {LINE};padding:0 1;overflow-y:auto}}
SecurityScreen #malware-panel {{padding:1 2}}
SecurityScreen #last-malware {{margin-top:1;color:{SKY}}}
SecurityScreen #filters {{height:3;overflow-x:auto}}
SecurityScreen #filters Select {{width:1fr;min-width:14}}
SecurityScreen #filters Input {{width:1fr;min-width:14}}
SecurityScreen .sectools {{height:3}}
SecurityScreen #reportbtns {{height:3;margin:1 0}}
SecurityScreen #reportbtns Button {{margin-right:1}}
SecurityScreen #ov-main, SecurityScreen #agents, SecurityScreen #compliance {{padding:1 2}}
"""
