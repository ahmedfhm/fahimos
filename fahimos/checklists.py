"""Checklists: content from content/checklists.json, ticks stored next to the runs."""
import json
from pathlib import Path
from .runs import stamp

DATA = json.loads((Path(__file__).parent / "content" / "checklists.json").read_text())
LISTS = DATA["lists"]
BY_ID = {l["id"]: l for l in LISTS}


class Ticks:
    def __init__(self, runs):
        self.runs = runs
        self.db = runs.db
        self.db.execute("CREATE TABLE IF NOT EXISTS ticks(list TEXT, item TEXT, done INTEGER, at TEXT, PRIMARY KEY(list,item))")

    def manual(self):
        return {(r[0], r[1]): bool(r[2]) for r in self.db.execute("SELECT list,item,done FROM ticks")}

    def toggle(self, lid, iid):
        cur = next(i["done"] for i in self.state(lid) if i["id"] == iid)
        self.db.execute("INSERT INTO ticks VALUES(?,?,?,?) ON CONFLICT(list,item) DO UPDATE SET done=excluded.done, at=excluded.at",
                        (lid, iid, int(not cur), stamp()))
        return not cur

    def latest_checks(self):
        """Worst status per check title, taken from the newest completed run that has that title."""
        seen = {}
        order = ["fail", "error", "warn", "skip", "pass"]
        for run in self.runs.list(20):
            if run["status"] != "completed":
                continue
            found = {}
            for c in self.runs.checks(run["id"]):
                prev = found.get(c["title"])
                if prev is None or order.index(c["status"]) < order.index(prev):
                    found[c["title"]] = c["status"]
            for title, status in found.items():
                seen.setdefault(title, (status, run["started"]))
        return seen

    def state(self, lid):
        """Per item: done flag and its source ('check', 'manual' or None) plus the auto status."""
        manual, auto = self.manual(), self.latest_checks()
        out = []
        for item in BY_ID[lid]["items"]:
            status = auto.get(item.get("check"), (None, None))[0] if item.get("check") else None
            if (lid, item["id"]) in manual:
                done, source = manual[(lid, item["id"])], "manual"
            elif status == "pass":
                done, source = True, "check"
            else:
                done, source = False, None
            out.append({**item, "done": done, "source": source, "auto": status})
        return out

    def progress(self, lid):
        s = self.state(lid)
        return sum(i["done"] for i in s), len(s)
