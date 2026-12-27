"""Scan orchestration: scope control, isolated workers, concurrency and verification runs."""
import concurrent.futures as cf
import hashlib
import ipaddress
import io
import json
import os
import platform
import resource
import shutil
import signal
import socket
import subprocess
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import urlparse

from .adapters import ADAPTERS, IMPORTERS, check_rule, parse_cosign, parse_fahimos
from .catalog import INSTALLABLE, TOOLS
from .sanitize import clean

DEFAULT_SCOPE = {"hosts": [], "urls": [], "paths": [], "repos": [], "images": [],
                 "max_concurrency": 2, "timeout_s": 900, "cpu_seconds": 1800, "nice": 10, "rate_limit": 50,
                 "max_output_mb": 200}
TARGET_KINDS = ("local", "host", "url", "path", "repo", "image")


class OutOfScope(PermissionError):
    pass


# ---------------------------------------------------------------- scope
def load_scope(folder):
    p = Path(folder) / "scope.json"
    try:
        data = json.loads(p.read_text())
    except (OSError, ValueError):
        data = {}
    return {**DEFAULT_SCOPE, **data}


def save_scope(folder, scope):
    p = Path(folder) / "scope.json"
    p.write_text(json.dumps({**DEFAULT_SCOPE, **scope}, indent=2))
    os.chmod(p, 0o600)


def _host_allowed(host, scope):
    host = host.strip().lower().rstrip(".")
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    for entry in scope["hosts"]:
        entry = str(entry).strip().lower()
        if ip is not None:
            try:
                if ip in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                pass
        if host == entry or (entry.startswith("*.") and host.endswith(entry[1:])):
            return True
    return False


def _path_allowed(path, allowed):
    try:
        real = Path(path).resolve(strict=True)
    except OSError:
        return False
    for a in allowed:
        try:
            base = Path(a).resolve(strict=True)
        except OSError:
            continue
        if real == base or base in real.parents:
            return True
    return False


def check_scope(tool, target, scope):
    """Raise OutOfScope unless the tool may touch the target."""
    kind, _, value = target.partition(":")
    if kind not in TARGET_KINDS or not value:
        raise OutOfScope(f"Invalid target {target!r}; use kind:value with kind in {', '.join(TARGET_KINDS)}")
    info = TOOLS.get(tool, {})
    if info and kind not in info.get("targets", []) and not (tool == "fahimos" and kind == "local"):
        raise OutOfScope(f"{tool} does not scan {kind} targets")
    if kind == "local":
        return
    if kind == "host":
        hostpart = value.rsplit(":", 1)[0] if value.count(":") == 1 else value
        if not _host_allowed(hostpart.strip("[]"), scope):
            raise OutOfScope(f"Host {hostpart} is not in the authorised scope (fahimos sec scope add host {hostpart})")
    elif kind == "url":
        u = urlparse(value)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise OutOfScope("Only http(s) URLs can be scanned")
        if not (any(value.startswith(x.rstrip("/")) for x in scope["urls"]) or _host_allowed(u.hostname, scope)):
            raise OutOfScope(f"URL {value} is not in the authorised scope")
    elif kind in ("path", "repo"):
        if not _path_allowed(value, scope["paths"] + scope["repos"]):
            raise OutOfScope(f"{value} is not inside an authorised path or repository")
    elif kind == "image":
        if not any(value == i or value.startswith(i.rstrip(":") + ":") or value.startswith(i.rstrip("/") + "/") or value.split("@")[0] == i
                   for i in scope["images"]):
            raise OutOfScope(f"Image {value} is not in the authorised scope")


# ------------------------------------------------------------- tool paths
def tools_dir():
    d = Path(os.environ.get("FAHIMOS_HOME") or Path.home() / ".local/share/fahimos") / "tools"
    d.mkdir(parents=True, exist_ok=True)
    return d


def worker_home():
    d = Path(os.environ.get("FAHIMOS_HOME") or Path.home() / ".local/share/fahimos") / "worker-home"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    return d


def which(tool):
    info = TOOLS.get(tool, {})
    path = f"{tools_dir()}:{os.environ.get('PATH', '/usr/bin:/bin')}"
    for b in info.get("binaries", []):
        found = shutil.which(b, path=path)
        if found:
            return found
    return None


def worker_env():
    home = worker_home()
    return {"PATH": f"{tools_dir()}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": str(home), "XDG_CACHE_HOME": str(home / ".cache"), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
            "NO_COLOR": "1", "TERM": "dumb", "TRIVY_NO_PROGRESS": "true", "SEMGREP_SEND_METRICS": "off",
            "DO_NOT_TRACK": "1", "CHECKOV_RUN_SCA_PACKAGE_SCAN_V2": "false"}


def _limits(cpu_seconds, nice):
    def apply():
        os.setsid()
        try:
            os.nice(nice)
        except OSError:
            pass
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 30))
    return apply


def run_isolated(argv, timeout, cpu_seconds=1800, nice=10, max_bytes=200 * 2**20, cwd=None):
    """Run one tool: no shell, clean environment, private HOME, own process group, CPU limit,
    wall-clock timeout that kills the whole group, capped output."""
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            cwd=cwd, env=worker_env(), preexec_fn=_limits(cpu_seconds, nice))
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        raise TimeoutError(f"{argv[0]} exceeded {timeout} s and was stopped")
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)       # leftovers of the group
        except (ProcessLookupError, PermissionError):
            pass
    if len(out) > max_bytes:
        raise ValueError(f"{argv[0]} produced more than {max_bytes // 2**20} MB of output")
    return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


def tool_version(tool):
    info = TOOLS.get(tool, {})
    if tool == "fahimos":
        from .. import __version__
        return __version__
    if not info.get("version") or not which(tool):
        return ""
    argv = [which(tool)] + info["version"][1:]
    try:
        code, out, err = run_isolated(argv, timeout=30, cpu_seconds=30)
    except (OSError, TimeoutError, ValueError):
        return "unknown"
    text = (out or err).strip().splitlines()
    for line in text:
        if any(ch.isdigit() for ch in line):
            return clean(line.strip(), 120)
    return clean(text[0], 120) if text else "unknown"


def detect():
    """Installed / available state for every catalog tool."""
    out = {}
    for name, info in TOOLS.items():
        path = which(name) if info.get("binaries") else None
        out[name] = {**{k: info[k] for k in ("section", "licence", "latest", "mode", "active", "targets", "network", "decision", "install", "repo")},
                     "installed": bool(path) or name == "fahimos", "path": path or "", "runnable": name in ADAPTERS or name == "fahimos"}
    return out


# --------------------------------------------------------------- one job
def run_tool(tool, target, scope, cfg):
    """Run one tool against one target in a worker. Returns dict(tool, target, version, status, error,
    duration, findings). Never touches the database (the caller ingests on the main thread)."""
    t0 = time.monotonic()
    res = {"tool": tool, "target": target, "version": "", "status": "ok", "error": "", "findings": []}
    try:
        check_scope(tool, target, scope)
        res["version"] = tool_version(tool)
        if tool == "fahimos":
            from ..checks import PROFILE_STEPS, run_step
            checks = [c for step in PROFILE_STEPS["full"] for c in run_step(step)]
            res["passes"] = [check_rule(c) for c in checks if c["status"] == "pass"]
            res["findings"] = parse_fahimos(checks, target)
            return res
        ad = ADAPTERS.get(tool)
        if not ad:
            raise ValueError(f"{tool} has no runnable adapter (mode: {TOOLS.get(tool, {}).get('mode')}); import its report instead")
        binary = which(tool)
        if not binary:
            raise FileNotFoundError(f"{tool} is not installed. {TOOLS[tool]['install']}")
        with tempfile.TemporaryDirectory(prefix=f"fahimos-{tool}-") as tmp:
            argv, outfile = ad.build(target, tmp, {**scope, **cfg})
            argv = [binary] + argv[1:]
            code, out, err = run_isolated(argv, timeout=int(cfg.get("timeout_s", scope["timeout_s"])),
                                          cpu_seconds=int(scope["cpu_seconds"]), nice=int(scope["nice"]),
                                          max_bytes=int(scope["max_output_mb"]) * 2**20, cwd=tmp)
            if code not in ad.ok_codes:
                raise RuntimeError(f"{tool} exited with {code}: {clean(err or out, 600)}")
            if tool == "cosign":
                res["findings"] = parse_cosign(err or out, target, code)
            else:
                text = Path(outfile).read_text(errors="replace") if outfile and Path(outfile).exists() else out
                res["findings"] = ad.parse(text, target) if text.strip() else []
    except Exception as exc:          # one failing tool never stops an audit
        res.update(status="skipped" if isinstance(exc, (FileNotFoundError, OutOfScope)) else "error",
                   error=clean(f"{type(exc).__name__}: {exc}", 1000), findings=[])
    finally:
        res["duration"] = round(time.monotonic() - t0, 2)
    return res


# ----------------------------------------------------------------- audits
def local_target():
    return "local:" + socket.gethostname()


def default_plan(scope, tools=None):
    """Every installed runnable tool against every matching in-scope asset."""
    targets = [local_target()] + [f"host:{h}" for h in scope["hosts"] if "/" not in h and "*" not in h] + \
              [f"url:{u}" for u in scope["urls"]] + [f"path:{p}" for p in scope["paths"]] + \
              [f"repo:{r}" for r in scope["repos"]] + [f"image:{i}" for i in scope["images"]]
    avail = detect()
    plan = []
    skip_dupes = {"semgrep": "opengrep", "sslyze": "testssl", "kics": "checkov", "grype": "trivy", "trufflehog": "gitleaks"}
    for name, info in avail.items():
        if tools and name not in tools:
            continue
        if not info["installed"] or not info["runnable"]:
            continue
        if not tools and name in skip_dupes and avail.get(skip_dupes[name], {}).get("installed"):
            continue                       # avoid duplicate tools unless explicitly asked for
        for t in targets:
            kind = t.split(":", 1)[0]
            if kind in info["targets"] or (name == "fahimos" and kind == "local"):
                if kind == "local" and name not in ("fahimos", "lynis", "openscap", "docker-bench"):
                    continue
                plan.append((name, t))
    return plan


def run_audit(store, folder, plan=None, tools=None, cfg=None, kind="scan", requested_by="operator", verifies=None,
              progress=None):
    scope = load_scope(folder)
    cfg = cfg or {}
    plan = plan or default_plan(scope, tools)
    aid = store.start_audit(kind=kind, requested_by=requested_by, verifies=verifies,
                            scope={"plan": [list(p) for p in plan], "hosts": scope["hosts"], "urls": scope["urls"],
                                   "paths": scope["paths"], "repos": scope["repos"], "images": scope["images"]},
                            config={"max_concurrency": scope["max_concurrency"], "timeout_s": scope["timeout_s"],
                                    "rate_limit": scope["rate_limit"], **{k: v for k, v in cfg.items() if "key" not in k.lower()}})
    errors = []
    done = 0
    try:
        with cf.ThreadPoolExecutor(max_workers=max(1, min(int(scope["max_concurrency"]), 8))) as pool:
            futures = {pool.submit(run_tool, tool, target, scope, cfg): (tool, target) for tool, target in plan}
            for fut in cf.as_completed(futures):
                r = fut.result()
                store.record_tool(aid, r["tool"], r["target"], r["version"], r["status"], r["error"], r["duration"], len(r["findings"]))
                if r["status"] == "ok":
                    if r["tool"] == "fahimos":
                        store.record_builtin_passes(aid, r["target"], r.get("passes", []))
                    store.ingest(aid, r["findings"])
                else:
                    errors.append({"tool": r["tool"], "target": r["target"], "status": r["status"], "error": r["error"]})
                done += 1
                if progress:
                    progress(done, len(plan), r)
    except BaseException as exc:
        store.finish_audit(aid, status="interrupted", errors=errors + [{"error": clean(str(exc), 500)}])
        raise
    status = "completed" if any(1 for _ in plan) else "completed"
    return store.finish_audit(aid, status=status, errors=errors)


def verify(store, folder, finding_ids=None, requested_by="operator"):
    """Re-run exactly the tools that detected the given findings (or every pending verification
    request) against their assets. The audit's completion settles each finding."""
    if finding_ids is None:
        finding_ids = [v["finding"] for v in store.pending_verifications()]
    plan = set()
    for fid in finding_ids:
        f = store.get(fid)
        for tool in f["tools"]:
            if tool in ADAPTERS or tool == "fahimos":
                plan.add((tool, f["asset"]))
    if not plan:
        return None
    return run_audit(store, folder, plan=sorted(plan), kind="verification", requested_by=requested_by,
                     verifies=",".join(finding_ids))


def import_report(store, tool, path, asset, requested_by="operator"):
    if tool not in IMPORTERS:
        raise ValueError(f"No importer for {tool}. Available: {', '.join(sorted(IMPORTERS))}")
    text = Path(path).read_text(errors="replace")
    if len(text) > 200 * 2**20:
        raise ValueError("Report larger than 200 MB")
    findings = IMPORTERS[tool](text, asset)
    aid = store.start_audit(kind="import", requested_by=requested_by,
                            scope={"import": tool, "file": Path(path).name, "asset": asset})
    store.record_tool(aid, tool, asset, version="imported report", found=len(findings))
    store.ingest(aid, findings)
    return store.finish_audit(aid)


# ---------------------------------------------------------------- install
def install_tool(tool):
    """Download an official release binary from GitHub and verify its SHA-256 before installing."""
    if tool not in INSTALLABLE:
        raise ValueError(f"FahimOS cannot install {tool} itself. {TOOLS.get(tool, {}).get('install', '')}")
    repo, asset_pat, sums_pat, inner = INSTALLABLE[tool]
    m = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(m)
    if not arch:
        raise ValueError(f"Unsupported architecture {m}")
    names = {"arch": arch, "arch64": "64bit" if arch == "amd64" else "ARM64", "archx": "x64" if arch == "amd64" else "arm64"}

    def get(url):
        accept = "application/vnd.github+json" if "api.github.com" in url else "application/octet-stream"
        req = urllib.request.Request(url, headers={"User-Agent": "fahimos-installer", "Accept": accept})
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.read()
    rel = json.loads(get(f"https://api.github.com/repos/{repo}/releases/latest"))
    v = rel["tag_name"].lstrip("v")
    assets = {a["name"]: a["browser_download_url"] for a in rel["assets"]}
    asset = asset_pat.format(v=v, **names)
    sums = sums_pat.format(v=v, **names)
    if asset not in assets or sums not in assets:
        raise ValueError(f"Release {rel['tag_name']} of {repo} has no {asset} / {sums}")
    blob = get(assets[asset])
    expected = next((l.split()[0] for l in get(assets[sums]).decode().splitlines() if l.strip().endswith(asset)), None)
    actual = hashlib.sha256(blob).hexdigest()
    if expected != actual:
        raise ValueError(f"Checksum mismatch for {asset}; nothing installed")
    dest = tools_dir() / (TOOLS[tool]["binaries"][0])
    if inner is None:
        data = blob
    elif asset.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            data = z.read(next(n for n in z.namelist() if n.split("/")[-1] == inner))
    else:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as t:
            member = next(x for x in t.getmembers() if x.isfile() and x.name.split("/")[-1] == inner)
            data = t.extractfile(member).read()
    tmp = dest.with_suffix(".part")
    tmp.write_bytes(data)
    os.chmod(tmp, 0o755)
    tmp.replace(dest)
    return {"tool": tool, "version": rel["tag_name"], "path": str(dest), "sha256": actual}
