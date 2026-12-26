"""What `naseej up` does before and after the server starts: build the interface, check the links, open the browser."""
import contextlib
import hashlib
import os
import shutil
import socket
import subprocess
import threading
import time
import webbrowser
from pathlib import Path
from urllib.parse import urlparse

import httpx

from . import elastic
from .config import ROOT, Settings
from .engine import Engine, docker
from .replay import _Recorded

FRONTEND = ROOT / "frontend"
EVERY = 15  # seconds between slow checks
_failed: str | None = None  # why the last build did not work
_lock = threading.Lock()


# --- interface build ------------------------------------------------------------------------------------------------

def _source_hash() -> str:
    files = [FRONTEND / "index.html", FRONTEND / "package-lock.json", FRONTEND / "vite.config.ts",
             *FRONTEND.glob("tsconfig*.json"), *(FRONTEND / "src").rglob("*"), *(FRONTEND / "public").rglob("*")]
    h = hashlib.sha256()
    for f in sorted(files):
        if f.is_file() and ".test." not in f.name and ".spec." not in f.name:
            h.update(f.relative_to(FRONTEND).as_posix().encode() + b"\0" + f.read_bytes() + b"\0")
    return h.hexdigest()


def build_state() -> dict:
    dist = FRONTEND / "dist"
    stamp, index = dist / ".build", dist / "index.html"
    fresh = index.exists() and stamp.exists() and stamp.read_text() == _source_hash()
    built = (stamp if stamp.exists() else index).stat().st_mtime if index.exists() else None
    detail = "The interface is up to date." if fresh else (
        "The interface is older than its source files." if index.exists() else "The interface is not built yet.")
    if not fresh and _failed:
        detail = f"{detail} {_failed}"
    return {"fresh": fresh, "built": built, "detail": detail}


def _npm() -> list[str] | None:
    """npm as a list of arguments. npm.cmd goes through cmd.exe, whose AutoRun may change directory, so run node."""
    if not (npm := shutil.which("npm")):
        return None
    cli = Path(npm).parent / "node_modules/npm/bin/npm-cli.js"
    node = shutil.which("node")
    return [node, str(cli)] if node and cli.exists() else [npm]


def _run(argv: list[str]) -> None:
    p = subprocess.run(argv, cwd=FRONTEND, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=600)
    if p.returncode:
        print("\n".join((p.stdout + p.stderr).strip().splitlines()[-15:]))
        raise RuntimeError(f"npm ended with code {p.returncode}")


def ensure_build() -> bool:
    """True when the interface matches its sources. An old build is kept until the new one has succeeded."""
    global _failed
    _failed = None
    dist, new, old = FRONTEND / "dist", FRONTEND / "dist.new", FRONTEND / "dist.old"
    if old.exists() and not dist.exists():  # stopped between the two renames
        old.rename(dist)
    if build_state()["fresh"]:
        return True
    try:
        if not (npm := _npm()):
            raise RuntimeError("npm was not found. Install Node.js")
        print("Building the interface (this can take a minute)")
        installed, lock = FRONTEND / "node_modules/.package-lock.json", FRONTEND / "package-lock.json"
        if not installed.exists() or installed.stat().st_mtime < lock.stat().st_mtime:
            _run([*npm, "ci"])
        stamp = _source_hash()
        _run([*npm, "run", "build", "--", "--outDir", "dist.new", "--emptyOutDir"])
        (new / ".build").write_text(stamp)
        shutil.rmtree(old, ignore_errors=True)
        if dist.exists():
            dist.rename(old)
        try:
            new.rename(dist)
        except OSError:
            if old.exists():
                old.rename(dist)
            raise
        shutil.rmtree(old, ignore_errors=True)
        return True
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as e:
        shutil.rmtree(new, ignore_errors=True)
        why = str(e) if type(e) is RuntimeError else type(e).__name__  # other errors may name private folders
        _failed = f"The last build failed: {why}."
        kept = "Naseej continues with the old interface." if (dist / "index.html").exists() else "There is no interface."
        print(f"The interface could not be built: {e}. {kept}")
        return False


# --- checks ---------------------------------------------------------------------------------------------------------

def _slow(settings: Settings) -> dict:
    """The checks that wait for another program: {id: (ok, detail, fix)}, and what arrived per engine."""
    try:
        up = docker("info", check=False, timeout=5).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        up = False
    out = {"docker": (up, "Docker is running." if up else "Docker is not running.",
                      None if up else "Start Docker Desktop to test variations and preview rule changes."), "seen": {}}
    if settings.source != "security-onion":
        unused = (None, "Not used: Naseej reads from its own development pipeline.", None)
        return out | {"security-onion": unused, "elasticsearch": unused}
    try:
        url = urlparse(settings.es_url)
        with socket.create_connection((url.hostname or "", url.port or 443), timeout=3):
            pass
    except (OSError, ValueError):
        return out | {
            "security-onion": (False, "Security Onion does not answer.", "Start the Security Onion machine."),
            "elasticsearch": (None, "Not checked, because Security Onion does not answer.", None)}
    out["security-onion"] = (True, "Security Onion answers on the network.", None)
    (_, ok, fix), *engines = elastic.check(settings)
    out["elasticsearch"] = (ok, "Naseej can log in and read." if ok else "Naseej cannot read from Elasticsearch.",
                            None if ok else fix)
    out["seen"] = {name: found for name, (_, found, _fix) in zip(("suricata", "zeek"), engines, strict=False)}
    return out


def _engine_row(service, engine: str, now: float) -> tuple[bool | None, str, str | None]:
    fix = "Check that Security Onion is running, then run `sudo so-status` on it."
    if service.health is None:
        return None, "Not checked yet.", None
    heard, down = service.health.heard.get(engine), service.health.down[engine]
    if heard is None:
        return (False if down else None), "No test packet has arrived yet.", fix if down else None
    age = max(0, now - heard)
    ok = not down and age <= service.health.limit
    return ok, f"Last test packet {age:.0f} seconds ago.", None if ok else fix


def _rows(service, slow: dict, engines: dict) -> list[dict]:
    build, recorded = build_state(), isinstance(service.source, _Recorded)
    dev = service.settings.source != "security-onion"
    rows = [("backend", "Naseej server", True, True, "The server is running.", None),
            ("build", "Interface", build["fresh"], True, build["detail"],
             None if build["fresh"] else "Run `uv run naseej up` again and read what the build says.")]
    for key, name, needed in (("docker", "Docker", dev), ("security-onion", "Security Onion", not dev),
                              ("elasticsearch", "Elasticsearch login", not dev), ("suricata", "Suricata", True),
                              ("zeek", "Zeek", True)):
        if recorded:
            ok, detail, fix = None, "Not used in a recording.", None
        else:
            ok, detail, fix = (engines if key in engines else slow).get(key, (None, "Not checked yet.", None))
        rows.append((key, name, ok, needed, detail, fix))
    return [dict(zip(("id", "name", "ok", "needed", "detail", "fix"), r, strict=True)) for r in rows]


def _cache(service) -> dict:
    with _lock:
        if not hasattr(service, "_checked"):
            service._checked = {"slow": {}, "started": 0.0, "done": None, "busy": False}
    return service._checked


def _refresh(service, cache: dict) -> None:
    try:
        cache["slow"], cache["done"] = _slow(service.settings), time.time()
    finally:
        cache["busy"] = False


def report(service) -> dict:
    """The HealthReport. Never waits for another program: slow checks run in the background."""
    cache, now = _cache(service), time.time()
    recorded = isinstance(service.source, _Recorded)
    with _lock:
        if not recorded and not cache["busy"] and now - cache["started"] >= EVERY:
            cache["busy"], cache["started"] = True, now
            threading.Thread(target=_refresh, args=(service, cache), daemon=True).start()
    engines = {e: _engine_row(service, e, now) for e in ("suricata", "zeek")}
    slow = cache["slow"] if cache["done"] and now - cache["done"] < 4 * EVERY else {}  # an old answer is not the state now
    return {"mode": "recorded" if recorded else "live", "checked": cache["done"] or now, "folder": str(ROOT),
            "pid": os.getpid(), "build": build_state(), "checks": _rows(service, slow, engines)}


def print_checks(service) -> None:
    """The list `naseej up` shows. The server is not running yet, so what arrived comes from the source itself."""
    cache = _cache(service)
    cache["started"] = time.time()
    _refresh(service, cache)
    engines = {}
    for e in ("suricata", "zeek"):
        if service.settings.source == "security-onion":
            ok = cache["slow"]["seen"].get(e)
            detail = {True: "Something arrived in the last hour.", False: "Nothing arrived in the last hour.",
                      None: "Not checked."}[ok]
        else:
            try:
                ok = Engine().running(e)
            except (OSError, subprocess.TimeoutExpired):
                ok = False
            detail = "Running." if ok else "Not running."
        engines[e] = (ok, detail, "Wait a minute for test packets, then look at the dashboard." if ok is False else None)
    for r in _rows(service, cache["slow"], engines):
        mark = {True: "ok    ", False: "not ok", None: "-     "}[r["ok"]]
        fix = f"\n            {r['fix']}" if r["ok"] is False and r["fix"] else ""
        print(f"  {mark}  {r['name']}: {r['detail']}{fix}")


# --- server and browser ---------------------------------------------------------------------------------------------

def running(url: str, timeout: float = 5) -> dict | None:
    """The health report of the Naseej at `url`, or None when nothing there gives one."""
    with contextlib.suppress(httpx.HTTPError, ValueError):
        r = httpx.get(f"{url}/api/health", timeout=timeout, trust_env=False)
        if r.status_code == 200 and isinstance(found := r.json(), dict) and isinstance(found.get("folder"), str):
            return found
    return None


def here(found: dict) -> bool:
    return os.path.normcase(os.path.abspath(found["folder"])) == os.path.normcase(str(ROOT))


def open_browser(url: str) -> None:
    places = [Path(base) / "Mozilla Firefox/firefox.exe" for name in
              ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA") if (base := os.environ.get(name))]
    firefox = next((str(p) for p in places if p.exists()), None) or shutil.which("firefox")
    if firefox:
        with contextlib.suppress(OSError):
            subprocess.Popen([firefox, url])
            return
    webbrowser.open(url)


def open_when_ready(url: str, wait: float = 120) -> None:
    def body() -> None:
        end = time.monotonic() + wait
        while time.monotonic() < end:
            if (found := running(url)) and here(found):
                return open_browser(url)
            time.sleep(0.5)
        print(f"Open {url} in your browser.")
    threading.Thread(target=body, daemon=True).start()
