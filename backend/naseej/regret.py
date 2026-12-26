"""Regret preview: replay the whole test set with and without a tuning change, before it is saved."""
import ipaddress
import json
import re
import threading
from collections import Counter
from functools import cached_property
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, model_validator

from . import fray, pcap, sim
from .config import DATA, PCAPS, ROOT, host_ip, host_name
from .engine import Engine, ruleset_hash, rules_path
from .model import Event


_REPLAYING = threading.Lock()  # the page and a job may both ask for a new baseline; the second then reads the stored one


class Scope(BaseModel):
    """A suppression, or a threshold change when `count` and `seconds` are given."""
    sid: int = Field(gt=0, lt=2**32)
    track: Literal["by_src", "by_dst"] | None = None
    ip: str | None = None
    count: int | None = Field(None, ge=1, le=1_000_000)
    seconds: int | None = Field(None, ge=1, le=7 * 86400)

    @model_validator(mode="after")
    def _complete(self) -> "Scope":
        if (self.count is None) != (self.seconds is None):
            raise ValueError("A threshold needs both a count and a number of seconds.")
        if self.count is not None:
            if not self.track or self.ip:
                raise ValueError("A threshold counts by source or by destination, for all addresses.")
        elif bool(self.track) != bool(self.ip):
            raise ValueError("Give both a direction and an address, or neither.")
        if self.ip:
            self.ip = str(ipaddress.ip_network(self.ip, strict=False)).removesuffix("/32")
        return self

    def line(self) -> str:
        if self.count is not None:
            return (f"threshold gen_id 1, sig_id {self.sid}, type threshold, track {self.track}, "
                    f"count {self.count}, seconds {self.seconds}")
        return f"suppress gen_id 1, sig_id {self.sid}" + (f", track {self.track}, ip {self.ip}" if self.ip else "")

    def words(self) -> str:
        side = {"by_src": "from", "by_dst": "to"}.get(self.track or "", "")
        if self.count is not None:
            who = "source" if self.track == "by_src" else "target"
            return f"alert once per {self.count} matches from one {who} within {self.seconds} seconds"
        if not self.ip:
            return "silence this rule everywhere"
        name = host_name(self.ip)
        return f"silence this rule for traffic {side} {self.ip}" + (f" ({name})" if name != self.ip else "")


def covers(scope_ip: str, ip: str) -> bool:
    return ipaddress.ip_address(ip) in ipaddress.ip_network(scope_ip, strict=False)


def _rules_for(sids: set[int], src: Path) -> str:
    keep = []
    with open(src, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("alert") and (m := re.search(r"\bsid:\s*(\d+)", line)) and int(m[1]) in sids:
                keep.append(line)
    return "".join(keep)


class Library:
    """The attack and benign captures, and what the current rules make of them."""

    def __init__(self, engine: Engine):
        self.engine = engine
        self.rules: str | None = None  # the rules the baseline was made with
        self.scenarios = sim.load_all()
        self.small = DATA / "library"
        self.small.mkdir(parents=True, exist_ok=True)

    @cached_property
    def baseline(self) -> dict[str, list[Event]]:
        with _REPLAYING:
            return self._baseline()

    def _baseline(self) -> dict[str, list[Event]]:
        self.rules = ruleset_hash()
        cache = self.small / f"baseline-{self.rules}.json"
        if cache.exists():
            stored = json.loads(cache.read_text(encoding="utf-8"))
            return {s: [Event(**e) for e in events] for s, events in stored.items()}
        # An active suppression would hide from the baseline exactly what a later test has to find missing.
        engine = Engine("naseej-preview", on_demand=True) if self.engine.threshold else self.engine
        try:
            result = {s: [e for e in engine.run(PCAPS / f"{s}.pcap") if e.kind == "alert"] for s in self.scenarios}
        finally:
            if engine is not self.engine:
                engine.stop("suricata")
                engine.stop("zeek")
        cache.write_text(json.dumps({s: [e.model_dump() for e in ev] for s, ev in result.items()}), encoding="utf-8")
        return result

    @cached_property
    def subset(self) -> Path:
        """Only the shared rules that matter here, so a preview takes seconds. Proven equal to the full set first."""
        sids = {e.sid for ev in self.baseline.values() for e in ev if e.sid}
        path = self.small / "subset.rules"
        path.write_text(_rules_for(sids, rules_path()), encoding="utf-8", newline="\n")
        self._path = path
        small, full = self.replay("", path), self.baseline
        for s in self.scenarios:
            if small[s] != Counter(self.key(e) for e in full[s] if e.sid):
                return rules_path()
        return path

    @staticmethod
    def key(e: Event) -> tuple:
        return (e.sid, e.src, e.dst)

    def replay(self, threshold: str, base: Path, step=lambda _: None) -> dict[str, Counter]:
        engine = Engine("naseej-preview", threshold=threshold, base=base)
        engine.stop("suricata")
        try:
            engine.start(("suricata",))
            out = {}
            for s, info in self.scenarios.items():
                step(f"Replaying: {info.title.lower()}")
                out[s] = Counter(self.key(e) for e in engine.run(PCAPS / f"{s}.pcap", ("suricata",)))
            return out
        finally:
            engine.stop("suricata")

    def close(self) -> None:
        Engine("naseej-preview").stop("suricata")


def _measure(lib: Library, scope: Scope, step, active: list[str], today: dict[str, Counter]) -> dict:
    after = lib.replay("\n".join([*active, scope.line()]), lib.subset, step)
    removed, hides, loses = Counter(), [], []
    for sid, s in lib.scenarios.items():
        events = lib.baseline[sid]
        gone = Counter({k: n for k, n in (today[sid] - after[sid]).items() if k[0] == scope.sid})
        if s.kind == "benign":
            removed[s.title] += sum(gone.values())
            continue
        # The attack has lost this alert only when none of it is left.
        if not gone or any(k[0] == scope.sid for k in after[sid]):
            continue
        still = {e.name for e in events if e.severity <= 2 and (e.engine == "zeek" or after[sid].get(lib.key(e)))}
        row = {"scenario": sid, "title": s.title, "technique": s.technique, "source_ip": host_ip(s.source),
               "source": s.source, "target_ip": host_ip(s.target), "target": s.target, "still_caught_by": sorted(still)}
        loses.append(row)
        if not still:
            hides.append(row)
    return {"scope": scope.model_dump(exclude_none=True), "words": scope.words(), "line": scope.line(),
            "benign_removed": sum(removed.values()), "benign_by_scenario": {k: v for k, v in removed.items() if v},
            "loses": loses, "hides": hides}


def preview(lib: Library, scope: Scope, step=lambda _: None, active: list[str] = ()) -> dict:
    """`active` holds the lines of suppressions already in force: together they can hide what none of them hides alone."""
    step("Replaying the test set with today's rules")
    today = (lib.replay("\n".join(active), lib.subset) if active else
             {s: Counter(lib.key(e) for e in events if e.sid) for s, events in lib.baseline.items()})
    everything = [(s, e) for s, events in lib.baseline.items() for e in events if e.sid == scope.sid and today[s][lib.key(e)]]
    result = _measure(lib, scope, step, active, today) | {
        "rule": everything[0][1].name if everything else None, "fires_in_test_set": bool(everything),
        "attacks": sum(s.kind == "attack" for s in lib.scenarios.values()),
        "benign": sum(s.kind == "benign" for s in lib.scenarios.values()),
        "ruleset": ruleset_hash(), "narrower": None}
    if not result["loses"] or not result["benign_removed"]:
        return result
    benign = [e for s, e in everything if lib.scenarios[s].kind == "benign"]
    options = {("by_src", e.src) for e in benign} | {("by_dst", e.dst) for e in benign}

    def removes(option: tuple[str, str]) -> int:
        return sum((e.src if option[0] == "by_src" else e.dst) == option[1] for e in benign)

    # Ties go to the source: silencing one trusted sender is easier to justify than silencing one target.
    for track, ip in sorted(options, key=lambda o: (-removes(o), o[0] != "by_src", o[1])):
        step(f"Trying a narrower version for {ip}")
        narrow = _measure(lib, Scope(sid=scope.sid, track=track, ip=ip), lambda _: None, active, today)
        if not narrow["loses"] and narrow["benign_removed"]:
            result["narrower"] = narrow
            break
    return result


def try_candidate(lib: Library, technique: str, variation: str, work: Path, step=lambda _: None) -> dict | None:
    """Test the drafted rule for one gap, alone, on the attack, the variation and every benign capture."""
    drafts = yaml.safe_load((ROOT / "detections/candidates/candidates.yml").read_text(encoding="utf-8"))
    draft = next((d for d in drafts if d["closes"] == {"technique": technique, "variation": variation}), None)
    if draft is None:
        return None
    scenario = next(s for s in lib.scenarios.values() if s.technique == technique)
    work.mkdir(parents=True, exist_ok=True)
    rules, empty, varied = work / "draft.rules", work / "empty.rules", work / "varied.pcap"
    rules.write_text(draft["rule"] + "\n", encoding="utf-8", newline="\n")
    empty.write_text("", encoding="utf-8")
    flows = fray.VARIATIONS[variation].make(pcap.parse(PCAPS / f"{scenario.id}.pcap"), technique)
    pcap.write(varied, pcap.render(flows))
    engine = Engine("naseej-draft", rules=rules, base=empty)
    engine.stop("suricata")
    try:
        engine.start(("suricata",))

        def count(file: Path) -> int:
            return len(engine.run(file, ("suricata",)))

        step("Testing the draft rule on the attack")
        original, gap = count(PCAPS / f"{scenario.id}.pcap"), count(varied)
        step("Testing the draft rule on benign traffic")
        false = {s.title: n for s in lib.scenarios.values()
                 if s.kind == "benign" and (n := count(PCAPS / f"{s.id}.pcap"))}
    finally:
        engine.stop("suricata")
    by_id = {s.title: s.id for s in lib.scenarios.values()}
    return {"technique": technique, "variation": variation, "idea": draft["idea"], "rule": draft["rule"],
            "fires_on_original": original > 0, "closes_gap": gap > 0,
            "false_alerts": {by_id[t]: n for t, n in false.items()}}
