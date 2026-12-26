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
from pathlib import Path

from . import sim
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
    engine = Engine(threshold="\n".join(s["line"] for s in db.all("suppression") if s["active"]),
                    on_demand=settings.source == "security-onion")
    if settings.source == "security-onion":
        from .elastic import ElasticSource
        source = ElasticSource(db, settings, Lab())
    else:
        source = DevSource(db, engine)
    return Service(settings, db, source, engine, Lab())


def serve(app) -> None:
    import uvicorn
    if answers():
        sys.exit(f"Another program, probably Naseej, is already using port {PORT}. Stop it first: uv run naseej down")
    pid = DATA / "naseej.pid"
    pid.parent.mkdir(parents=True, exist_ok=True)
    pid.write_text(str(os.getpid()))
    print(f"Naseej is at http://127.0.0.1:{PORT}  (Ctrl+C stops it)")
    try:
        uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="warning")
    finally:
        pid.unlink(missing_ok=True)


def up(args) -> None:
    from .api import create_app
    if args.demo_times:
        os.environ["NASEEJ_DEMO"] = "1"
    ensure_env()
    ensure_rules()
    settings = Settings.load()
    if settings.source == "dev-pipeline":
        compose("up", "-d", "--build", "--quiet-pull")
    service = make_service(settings)
    if settings.source == "dev-pipeline":  # with Security Onion they start when a fray test or preview needs them
        print("Starting the engines (about 40 seconds the first time)")
        service.engine.start()
    serve(create_app(service))


def answers() -> bool:
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", PORT)) == 0


def down(_) -> None:
    pid = DATA / "naseej.pid"
    if pid.exists():
        if answers():  # otherwise the file is left from a crash, and its number may belong to another program by now
            with contextlib.suppress(OSError, ValueError):
                os.kill(int(pid.read_text()), signal.SIGTERM)
        pid.unlink(missing_ok=True)
    for name in ("naseej", "naseej-preview", "naseej-draft"):
        for engine in ("suricata", "zeek"):
            Engine(name).stop(engine)
    if (ROOT / ".env").exists() and Settings.load().source == "dev-pipeline":  # the lab machines keep running
        compose("down")
    print("Stopped. Your data is still in", DATA)


def demo(_) -> None:
    from .api import create_app
    from .replay import load
    service, recording = load()
    serve(create_app(service, monitor=False, replay=recording))


def checks(settings: Settings) -> list[tuple[str, bool, str]]:
    """(what, ok, what to do) for everything Naseej needs."""
    out = []
    engine_up = docker("info", check=False).returncode == 0
    out.append(("Docker is running", engine_up, "Start Docker Desktop and wait until it says it is running."))
    out.append(("Lab password exists", "LAB_PASSWORD" in read_env(), "Run `naseej up`, which creates .env."))
    out.append(("Suricata rules are present", rules_path().exists(), "Run `naseej up`, which downloads them."))
    out.append(("Interface is built", (ROOT / "frontend/dist/index.html").exists(),
                "Run `npm ci` and `npm run build` in frontend."))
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
    c.set_defaults(run=up)
    sub.add_parser("down", help="stop everything").set_defaults(run=down)
    sub.add_parser("doctor", help="check what is missing").set_defaults(run=doctor)
    sub.add_parser("demo", help="replay recorded runs; needs no lab").set_defaults(run=demo)
    s = sub.add_parser("sim", help="attack and benign scenarios").add_subparsers(required=True)
    s.add_parser("list").set_defaults(run=sim_list)
    r = s.add_parser("run")
    r.add_argument("id")
    r.set_defaults(run=sim_run)
    args = p.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
