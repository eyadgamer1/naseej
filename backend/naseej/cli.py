"""naseej up | down | doctor | demo | sim list | sim run <id|all>"""
import argparse
import contextlib
import os
import secrets
import signal
import socket
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

from . import sim, startup
from .config import DATA, ROOT, Settings, read_env
from .db import DB
from .engine import Engine, docker, rules_path
from .lab import Lab

PORT = 8700
RULES_URL = "https://rules.emergingthreats.net/open/suricata-8.0/emerging-all.rules.tar.gz"


def ensure_env() -> None:
    env = ROOT / ".env"
    if "LAB_PASSWORD" not in read_env():
        with open(env, "a", encoding="utf-8") as f:
            f.write(f"LAB_PASSWORD={secrets.token_urlsafe(18)}\n")
        env.chmod(0o600)
        print("Created a lab password in .env")


def ensure_rules() -> None:
    if rules_path().exists():
        return
    import io
    import tarfile

    import httpx
    print("Downloading the open Suricata ruleset")
    data = httpx.get(RULES_URL, timeout=600, follow_redirects=True).raise_for_status().content
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        member = next(m for m in tar if m.name.endswith("emerging-all.rules"))
        rules_path().parent.mkdir(parents=True, exist_ok=True)
        rules_path().write_bytes(tar.extractfile(member).read())


def compose(*args: str) -> None:
    subprocess.run(["docker", "compose", "--env-file", str(ROOT / ".env"), "-f", str(ROOT / "lab/compose.yml"), *args],
                   check=True)


def make_service(settings: Settings, database: Path | None = None):
    from .service import Service
    from .sources import DevSource
    db = DB(database or DATA / f"{settings.source}.db")
    if settings.es_ca and not Path(settings.es_ca).exists():
        print(f"The certificate file {settings.es_ca} is missing, so Security Onion will show as disconnected.")
        settings = replace(settings, es_ca="")  # the certificate is still verified, with the system's authorities
    engine = Engine(threshold="\n".join(s["line"] for s in db.all("suppression") if s["active"]),
                    on_demand=settings.source == "security-onion")
    if settings.source == "security-onion":
        from .elastic import ElasticSource
        source = ElasticSource(db, settings, Lab())
    else:
        source = DevSource(db, engine)
    return Service(settings, db, source, engine, Lab())


def url() -> str:
    return f"http://127.0.0.1:{PORT}"


def browse(args) -> bool:
    return not (args.no_open or os.environ.get("NASEEJ_NO_OPEN") == "1")


def serve(app, open_page: bool = False) -> None:
    import uvicorn
    if answers():
        sys.exit(f"Another program, probably Naseej, is already using port {PORT}. Stop it first: uv run naseej down")
    pid = DATA / "naseej.pid"
    pid.parent.mkdir(parents=True, exist_ok=True)
    pid.write_text(str(os.getpid()))
    print(f"Naseej is at {url()}  (Ctrl+C stops it)")
    if open_page:
        startup.open_when_ready(url())
    try:
        uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="warning")
    finally:
        pid.unlink(missing_ok=True)


def already_running(args) -> None:
    """The port is taken: say by whom, and leave."""
    found = startup.running(url())
    if found and startup.here(found):
        print(f"Naseej is already running at {url()}")
        if browse(args):
            startup.open_browser(url())
        sys.exit(0)
    if found:
        sys.exit(f"Naseej from another folder is using port {PORT}: {found['folder']}\n"
                 f'Stop it first: uv run --directory "{found["folder"]}" naseej down')
    sys.exit(f"An older Naseej or another program is using port {PORT}.\n"
             "Stop it first: run `uv run naseej down` in the folder where you started it, "
             f"or find the program with `netstat -ano | findstr :{PORT}`.")


def up(args) -> None:
    if answers():
        already_running(args)
    if args.demo_times:
        os.environ["NASEEJ_DEMO"] = "1"
    ensure_env()
    try:
        ensure_rules()
    except Exception as e:  # offline or a bad download: the dashboard still starts
        print(f"The Suricata rules could not be downloaded: {e}. Run `naseej up` again when you are online.")
    startup.ensure_build()
    from .api import create_app  # after the build: the app serves the folder it finds
    settings = Settings.load()
    dev = settings.source == "dev-pipeline"
    ready = dev
    if dev:
        try:
            compose("up", "-d", "--build", "--quiet-pull")
        except (OSError, subprocess.CalledProcessError) as e:
            ready = False
            print(f"The lab could not start: {e}. Start Docker Desktop, then run `naseej up` again.")
    service = make_service(settings)
    if dev:  # with Security Onion they start when a fray test or preview needs them
        service.engine.work.mkdir(parents=True, exist_ok=True)
    if ready:
        print("Starting the engines (about 40 seconds the first time)")
        try:
            service.engine.start()
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as e:
            print(f"The engines could not start: {e}")
    startup.print_checks(service)
    serve(create_app(service), browse(args))


def answers() -> bool:
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", PORT)) == 0


def down(_) -> None:
    pid = DATA / "naseej.pid"
    number = pid.read_text().strip() if pid.exists() else None
    if answers():
        # A number left from a crash may belong to another program by now, so only the server itself can confirm it.
        found = startup.running(url())
        if found is None:
            sys.exit(f"Something answers on port {PORT} but does not say it is this Naseej, so nothing was stopped. "
                     f"If it is Naseej, press Ctrl+C in its window, or find it with `netstat -ano | findstr :{PORT}`.")
        elif not startup.here(found):
            sys.exit(f"Naseej on port {PORT} belongs to another folder, so nothing was stopped: {found['folder']}\n"
                     f'To stop it: uv run --directory "{found["folder"]}" naseej down')
        elif number is None or str(found.get("pid")) != number:
            sys.exit(f"Naseej is running as process {found.get('pid')}, but data/naseej.pid does not match, so nothing "
                     "was stopped. Press Ctrl+C in its window.")
        else:
            with contextlib.suppress(OSError, ValueError):
                os.kill(int(number), signal.SIGTERM)
            pid.unlink(missing_ok=True)
    else:
        pid.unlink(missing_ok=True)
    for name in ("naseej", "naseej-preview", "naseej-draft"):
        for engine in ("suricata", "zeek"):
            Engine(name).stop(engine)
    if (ROOT / ".env").exists() and Settings.load().source == "dev-pipeline":  # the lab machines keep running
        compose("down")
    print("Stopped. Your data is still in", DATA)


def demo(args) -> None:
    from .api import create_app
    from .replay import load
    service, recording = load()
    serve(create_app(service, monitor=False, replay=recording), browse(args))


def checks(settings: Settings) -> list[tuple[str, bool, str]]:
    """(what, ok, what to do) for everything Naseej needs."""
    out = []
    engine_up = docker("info", check=False).returncode == 0
    out.append(("Docker is running", engine_up, "Start Docker Desktop and wait until it says it is running."))
    out.append(("Lab password exists", "LAB_PASSWORD" in read_env(), "Run `naseej up`, which creates .env."))
    out.append(("Suricata rules are present", rules_path().exists(), "Run `naseej up`, which downloads them."))
    out.append(("Interface is built and up to date", startup.build_state()["fresh"], "Run `naseej up`, which builds it."))
    if engine_up:
        for e in ("suricata", "zeek"):
            out.append((f"Shadow {e.title()} is running", Engine().running(e), "Run `naseej up`."))
    out.append((f"Naseej answers on port {PORT}", answers(), "Run `naseej up`."))
    if settings.source == "security-onion":
        from .elastic import check
        out += check(settings)
    return out


def doctor(_) -> None:
    settings = Settings.load()
    print(f"Data source: {settings.source}")
    bad = 0
    for what, ok, fix in checks(settings):
        print(f"  {'ok  ' if ok else 'FIX '} {what}" + ("" if ok else f"\n         {fix}"))
        bad += not ok
    sys.exit(1 if bad else 0)


def sim_list(_) -> None:
    for s in sim.load_all().values():
        print(f"{s.id:16}{s.kind:8}{s.technique or '-':11}{s.title}")


def sim_run(args) -> None:
    scenarios = sim.load_all()
    if args.id != "all" and args.id not in scenarios:
        sys.exit(f"There is no scenario called {args.id!r}. Try `naseej sim list`.")
    service = make_service(Settings.load())
    if service.source.label == "dev-pipeline":
        service.engine.start()
    chosen = list(scenarios.values()) if args.id == "all" else [scenarios[args.id]]
    records = []
    for s in chosen:
        try:
            r = sim.run(s, service.lab, service.db, lambda f, i, a, b, s=s: service.source.observe(f, i, a, b, s))
        except sim.OutsideLab as e:
            sys.exit(str(e))
        records.append(r)
        sc = r["score"]
        verdict = f"{sc['false_alerts']} false alerts" if s.kind == "benign" else (
            "caught by " + ", ".join(map(str, sc["hits"])) if sc["detected"] else "MISSED")
        print(f"{s.id:16}{s.kind:8}{verdict}{'' if r['ok'] else '   (command failed: exit ' + str(r['exit_code']) + ')'}",
              flush=True)
    if args.id == "all":
        out = Path(DATA / "results" / f"{time.strftime('%Y%m%d-%H%M%S')}-{service.source.label}.csv")
        print("Results table:", sim.write_table(records, out))
    if not all(r["ok"] for r in records):
        sys.exit(1)


def main() -> None:
    sys.stdout.reconfigure(errors="replace")
    p = argparse.ArgumentParser(prog="naseej", description="Shows whether a quiet network can be trusted.")
    sub = p.add_subparsers(required=True)
    c = sub.add_parser("up", help="start the lab, the engines and the interface")
    c.add_argument("--demo-times", action="store_true", help="short time limits for a live demo, shown on screen")
    c.add_argument("--no-open", action="store_true", help="do not open the browser")
    c.set_defaults(run=up)
    sub.add_parser("down", help="stop everything").set_defaults(run=down)
    sub.add_parser("doctor", help="check what is missing").set_defaults(run=doctor)
    d = sub.add_parser("demo", help="replay recorded runs; needs no lab")
    d.add_argument("--no-open", action="store_true", help="do not open the browser")
    d.set_defaults(run=demo)
    s = sub.add_parser("sim", help="attack and benign scenarios").add_subparsers(required=True)
    s.add_parser("list").set_defaults(run=sim_list)
    r = s.add_parser("run")
    r.add_argument("id")
    r.set_defaults(run=sim_run)
    args = p.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
