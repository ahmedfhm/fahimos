"""Live server metrics from /proc, sampled once per second. Read-only, no network."""
import os
import time
from collections import deque
from pathlib import Path

HISTORY = 120
VIRTUAL_NET = ("lo", "veth", "docker", "br-", "virbr", "vnet", "tap", "cni", "flannel", "kube")


def human_rate(n):
    for unit in ("B/s", "KB/s", "MB/s", "GB/s"):
        if n < 1000 or unit == "GB/s":
            return f"{n:.0f} {unit}" if unit == "B/s" else f"{n:.1f} {unit}"
        n /= 1000


def human_size(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}"
        n /= 1024


def uptime_text(secs):
    d, rem = divmod(int(secs), 86400)
    h, m = rem // 3600, rem % 3600 // 60
    return f"{d}d {h}h" if d else f"{h}h {m}m"


class Metrics:
    def __init__(self, root=Path("/")):
        self.root = Path(root)
        self.cpu = deque([0.0] * HISTORY, HISTORY)
        self.mem = deque([0.0] * HISTORY, HISTORY)
        self.rx = deque([0.0] * HISTORY, HISTORY)
        self.tx = deque([0.0] * HISTORY, HISTORY)
        self.rd = deque([0.0] * HISTORY, HISTORY)
        self.wr = deque([0.0] * HISTORY, HISTORY)
        self.load = deque([0.0] * HISTORY, HISTORY)
        self.now = {}
        self._cpu = self._net = self._disk = None
        self._t = None
        self.sample()

    def read(self, rel):
        return (self.root / rel).read_text()

    def _cpu_times(self):
        parts = self.read("proc/stat").splitlines()[0].split()[1:]
        vals = list(map(int, parts))
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        return sum(vals[:8]), idle

    def _net_bytes(self):
        rx = tx = 0
        for line in self.read("proc/net/dev").splitlines()[2:]:
            name, _, data = line.partition(":")
            name = name.strip()
            if not data or name.startswith(VIRTUAL_NET):
                continue
            f = data.split()
            rx, tx = rx + int(f[0]), tx + int(f[8])
        return rx, tx

    def _disk_bytes(self):
        try:
            disks = {p.name for p in (self.root / "sys/block").iterdir() if not p.name.startswith(("loop", "ram", "zram", "dm-", "sr"))}
        except OSError:
            disks = None
        rd = wr = 0
        for line in self.read("proc/diskstats").splitlines():
            f = line.split()
            if len(f) < 10 or (disks is not None and f[2] not in disks):
                continue
            rd, wr = rd + int(f[5]) * 512, wr + int(f[9]) * 512
        return rd, wr

    def sample(self):
        t = time.monotonic()
        dt = (t - self._t) if self._t else None
        self._t = t
        n = self.now
        try:
            total, idle = self._cpu_times()
            if self._cpu and total > self._cpu[0]:
                n["cpu"] = 100 * (1 - (idle - self._cpu[1]) / (total - self._cpu[0]))
            self._cpu = (total, idle)
        except (OSError, ValueError, IndexError):
            pass
        try:
            mem = {l.split(":")[0]: int(l.split()[1]) * 1024 for l in self.read("proc/meminfo").splitlines() if l.split()[1:2]}
            n["mem_total"], n["mem_used"] = mem["MemTotal"], mem["MemTotal"] - mem["MemAvailable"]
            n["mem"] = 100 * n["mem_used"] / n["mem_total"]
            n["swap"] = 100 * (1 - mem.get("SwapFree", 0) / mem["SwapTotal"]) if mem.get("SwapTotal") else 0.0
        except (OSError, KeyError, ValueError, ZeroDivisionError):
            pass
        try:
            cur = self._net_bytes()
            if self._net and dt:
                n["rx"], n["tx"] = (max(0, cur[0] - self._net[0]) / dt, max(0, cur[1] - self._net[1]) / dt)
            self._net = cur
            n["rx_total"], n["tx_total"] = cur
        except (OSError, ValueError, IndexError):
            pass
        try:
            cur = self._disk_bytes()
            if self._disk and dt:
                n["rd"], n["wr"] = (max(0, cur[0] - self._disk[0]) / dt, max(0, cur[1] - self._disk[1]) / dt)
            self._disk = cur
        except (OSError, ValueError, IndexError):
            pass
        try:
            l1, l5, l15 = map(float, self.read("proc/loadavg").split()[:3])
            n["load"], n["load5"], n["load15"] = l1, l5, l15
            n["cpus"] = os.cpu_count() or 1
            n["uptime"] = float(self.read("proc/uptime").split()[0])
        except (OSError, ValueError):
            pass
        try:
            st = os.statvfs(self.root)
            n["disk_total"] = st.f_blocks * st.f_frsize
            n["disk_free"] = st.f_bavail * st.f_frsize
            n["disk"] = 100 * (1 - st.f_bavail / st.f_blocks) if st.f_blocks else 0.0
        except OSError:
            pass
        for key, series in (("cpu", self.cpu), ("mem", self.mem), ("rx", self.rx), ("tx", self.tx),
                            ("rd", self.rd), ("wr", self.wr), ("load", self.load)):
            series.append(float(n.get(key, 0.0)))
        return n


# Plain-language verdicts: (colour level, short word, sentence for someone with no IT background)
def cpu_word(p):
    if p < 50: return "ok", "Calm", "The processor has plenty of room."
    if p < 85: return "warn", "Busy", "The processor is working hard."
    return "bad", "Overloaded", "Too much work at once: things may get slow."


def mem_word(p):
    if p < 70: return "ok", "Comfortable", "Enough memory for the running programs."
    if p < 90: return "warn", "Getting full", "Memory is filling up; keep an eye on it."
    return "bad", "Almost full", "Programs may be killed when memory runs out."


def disk_word(p):
    if p < 85: return "ok", "Enough space", "The main disk has room to spare."
    if p < 95: return "warn", "Getting full", "Clean up soon: logs, old images, backups."
    return "bad", "Nearly full", "Free space now or services will stop writing."


def net_word(bps):
    if bps < 1_000_000: return "ok", "Quiet", "Little traffic in or out right now."
    if bps < 50_000_000: return "ok", "Active", "Normal traffic: visitors and updates."
    return "warn", "Very busy", "Heavy traffic: large downloads or many visitors."


def load_word(load, cpus):
    r = load / max(cpus, 1)
    if r < 0.7: return "ok", "Relaxed", "Few tasks are waiting for the processor."
    if r < 1.5: return "warn", "Queueing", "Some tasks have to wait their turn."
    return "bad", "Congested", "Many tasks are waiting: the server feels slow."
