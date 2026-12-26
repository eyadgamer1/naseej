"""Attack and benign scenarios: loading, the lab guard, running and scoring."""
import csv
import ipaddress
import re
import time
import uuid
from collections import Counter
from collections.abc import Callable
from functools import cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel

from . import pcap
from .config import DATA, ROOT, host_ip, inventory, read_env
from .db import DB
from .model import Event


class OutsideLab(ValueError):
    pass


class Expect(BaseModel):
    suricata: list[int] = []
    zeek: list[str] = []


class Scenario(BaseModel):
    id: str
    title: str
    kind: Literal["attack", "benign"]
    technique: str | None = None
    description: str
    source: str
    target: str
    command: list[str]
    cleanup: list[str] = []
    ok_codes: list[int] = [0]
    expect: Expect = Expect()

    def argv(self, which: str = "command") -> list[str]:
        inv = inventory()
        names = inv["hosts"] | inv["others"]
        return [re.sub(r"\{([\w-]+)\}", lambda m: names[m[1]]["ip"], a) for a in getattr(self, which)]


@cache
def load_all() -> dict[str, Scenario]:
    files = sorted((ROOT / "scenarios").glob("*.yml"))
    return {f.stem: Scenario(id=f.stem, **yaml.safe_load(f.read_text(encoding="utf-8"))) for f in files}


FILE_NAMES = (".exe", ".zip", ".json", ".csv")


def _inside(ip: str, what: str) -> None:
    try:
        ok = ipaddress.ip_address(ip) in pcap.LAB
    except ValueError:
        ok = False
    if not ok:
        raise OutsideLab(f"Refused: {what!r} is not an address in the lab network {pcap.LAB}.")


def check_targets(argv: list[str]) -> None:
    """Refuse a command that names any destination other than a literal lab address."""
    ours = argv[1:2] == ["/opt/lab/act.py"]  # the only program that is given plain file names
    for arg in argv[1:]:
        if arg.startswith("-") and "=" in arg:
            arg = arg.split("=", 1)[1]
        if "://" in arg:
            _inside(urlsplit(arg).hostname or "", arg)
            continue
        found = re.findall(r"(\d{1,3}(?:\.\d{1,3}){3})(?:(/\d+)|-(\d+))?", arg)
        for ip, mask, last in found:
            _inside(ip, arg)
            if mask and not ipaddress.ip_network(ip + mask, strict=False).subnet_of(pcap.LAB):
                raise OutsideLab(f"Refused: {arg!r} is wider than the lab network {pcap.LAB}.")
            if last:
                _inside(f"{ip.rsplit('.', 1)[0]}.{last}", arg)
        if arg.startswith(("/", "-")) or found and re.fullmatch(r"([\w-]*@)?[\d.]+([/-]\d+)?(:\d+)?(/.*)?", arg):
            continue
        if found or re.fullmatch(r"0x.*|[\dx*,-]+(\.[\dx*,-]+){2,}", arg, re.I):
            raise OutsideLab(f"Refused: {arg!r} is not one plain lab address.")
        hostname = re.fullmatch(r"[\w-]+(\.[\w-]+)*\.[A-Za-z][\w-]*\.?", re.sub(r"^.*@|[:/].*$", "", arg))
        if (hostname and not (ours and arg.endswith(FILE_NAMES))) or (arg.isdigit() and int(arg) >= 2**24) or arg.count(":") > 1:
            raise OutsideLab(f"Refused: {arg!r} looks like a destination that is not a lab address.")


def score(s: Scenario, events: list[Event]) -> dict:
    alerts = [e for e in events if e.kind == "alert"]
    seen = {e.sid for e in alerts if e.sid} | {e.name for e in alerts if e.engine == "zeek"}
    wanted: list = [*s.expect.suricata, *s.expect.zeek]
    hits = [w for w in wanted if w in seen]
    others = Counter(e.name for e in alerts if e.sid not in wanted and e.name not in wanted)
    attack = s.kind == "attack"
    return {
        "hits": hits, "misses": [w for w in wanted if w not in seen], "detected": bool(hits) if attack else None,
        "by_suricata": sum(e.engine == "suricata" for e in alerts), "by_zeek": sum(e.engine == "zeek" for e in alerts),
        "false_alerts": 0 if attack else len(alerts), "other": dict(others),
    }


def run(s: Scenario, lab, db: DB, ingest: Callable[[Path, str, float, float], list[Event]] | None,
        step: Callable[[str], None] = lambda _: None) -> dict:
    """Run one scenario and store its ground truth, its capture and its score."""
    argv, cleanup = s.argv(), s.argv("cleanup")
    check_targets(argv)
    check_targets(cleanup)
    run_id = f"{time.strftime('%Y%m%d-%H%M%S')}-{s.id}-{uuid.uuid4().hex[:4]}"
    capture = DATA / "runs" / f"{run_id}.pcap"
    step(f"Running {s.title.lower()}")
    started = time.time()
    try:
        with lab.capture(capture):
            started = time.time()
            p = lab.exec(s.source, argv)
            ended = time.time()
    finally:
        if cleanup:
            lab.exec(s.source, cleanup)
    record = {"id": run_id, "scenario": s.id, "title": s.title, "kind": s.kind, "technique": s.technique,
              "source_host": s.source, "source_ip": host_ip(s.source), "target_host": s.target,
              "target_ip": host_ip(s.target), "start": started, "end": ended, "exit_code": p.returncode,
              "pcap": capture.name, "ok": p.returncode in s.ok_codes}
    if not record["ok"]:
        password = read_env().get("LAB_PASSWORD") or "\0"  # a timeout message repeats the whole command
        record["error"] = (p.stderr or p.stdout).replace(password, "***")[-400:]
    step("Waiting for the detections")
    events = ingest(capture, run_id, started, ended)
    record |= {"data_source": events[0].source if events else None, "events": len(events), "score": score(s, events),
               "alerts": [e.id for e in events if e.kind == "alert"]}
    db.put("run", run_id, record)
    return record


COLUMNS = ("scenario", "kind", "technique", "data_source", "detected", "hits", "misses", "by_suricata", "by_zeek",
           "false_alerts", "run_id", "exit_code")


def write_table(records: list[dict], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, COLUMNS)
        w.writeheader()
        for r in records:
            sc = r["score"]
            w.writerow({c: r.get(c, sc.get(c)) for c in COLUMNS} | {
                "run_id": r["id"], "hits": " ".join(map(str, sc["hits"])), "misses": " ".join(map(str, sc["misses"]))})
    return path
