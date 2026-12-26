"""Canaries: replay a small known attack against one host and wait for the real alert."""
import random
import re
import secrets
import subprocess
import time

from . import pcap, sim
from .config import PCAPS, Settings, inventory
from .db import DB
from .model import Event

# Addresses no lab machine uses. A fresh one per run also avoids Zeek's repeat-notice suppression.
PEERS = [f"10.77.0.{n}" for n in range(200, 250)]
HEARTBEAT_SID, HEARTBEAT_PORT, HEARTBEAT_PEER = 9000099, 47999, "10.77.0.251"
SKEW_LIMIT = 24 * 3600
LATE_NOTICE = 1900  # Zeek's counting rules may report only when their period ends, for SSH guessing after 30 minutes


class Labels:
    """Names the canary run an event belongs to, from our own ledger. It labels events; it never hides them."""

    def __init__(self, ledger: list[dict], tolerance: float):
        self.runs = [e["data"] for e in ledger if e["kind"] == "canary_sent"]
        for r in self.runs:
            r["set"] = {tuple(f) for f in r["flows"]}
        self.tolerance = tolerance

    def run_of(self, e: Event) -> str | None:
        return next((r["run"] for r in reversed(self.runs) if self.matches(r, e)), None)

    def matches(self, run: dict, e: Event, slack: float | None = None) -> bool:
        slack = self.tolerance if slack is None else slack
        late = LATE_NOTICE if e.sport is None and run["client"] in PEERS else 0
        if not run["start"] - slack <= e.ts <= run["end"] + slack + late:
            return False
        if e.sport is not None:
            ends = (e.src, e.sport, e.dst, e.dport)
            return (e.proto, *ends) in run["set"] or (e.proto, *ends[2:], *ends[:2]) in run["set"]
        # Some Zeek notices name only the source. The source is then a one-time peer, or the text holds a one-time name.
        if run["token"]:
            return e.src == run["client"] and run["token"] in str(e.raw.get("msg", ""))
        return e.src == run["client"] and e.src in PEERS and e.dst in ("", run["server"])


def expected(technique: str) -> sim.Expect:
    return sim.load_all()[inventory()["techniques"][technique]["scenario"]].expect


def is_expected(e: Event, want: sim.Expect) -> bool:
    return e.kind == "alert" and (e.sid in want.suricata if e.engine == "suricata" else e.name in want.zeek)


STAGES = {"preparing": "Preparing test", "sent": "Test event sent", "processing": "Sensor processing",
          "received": "Alert received", "confirmed": "Detection confirmed"}


def new_stages() -> list[dict]:
    return [{"key": k, "label": v, "state": "waiting", "ts": None, "detail": None} for k, v in STAGES.items()]


def mark(stages: list[dict], key: str, state: str, detail: str | None = None, ts: float | None = None) -> None:
    finished = state in ("done", "failed")
    next(s for s in stages if s["key"] == key).update(state=state, detail=detail,
                                                      ts=(ts or time.time()) if finished else None)


def fail(stages: list[dict], why: str, key: str | None = None) -> None:
    """One stage did not happen: say why, and skip the rest. A failure already recorded stays as it is."""
    if any(s["state"] == "failed" for s in stages):
        return
    left = [s for s in stages if s["state"] != "done"]
    if not left:
        return
    key = key or next((s["key"] for s in left if s["state"] == "running"), left[0]["key"])
    mark(stages, key, "failed", why)
    for s in left:
        if s["key"] != key:
            mark(stages, s["key"], "skipped")


def build(host: str, technique: str, live: bool) -> tuple[list[pcap.Flow], dict]:
    inv = inventory()
    if technique not in inv["hosts"].get(host, {}).get("techniques", []):
        raise ValueError(f"{technique} does not apply to {host}")
    flows = pcap.parse(PCAPS / "canary" / f"{technique}.pcap")
    ip, peer = inv["hosts"][host]["ip"], random.choice(PEERS)
    client_is_victim = inv["techniques"][technique]["victim"] == "src"
    client, server = (ip, peer) if client_is_victim else (peer, ip)
    addresses = {f.client[0]: client for f in flows} | {f.server[0]: server for f in flows}
    token = ""
    if technique == "T1071.004":
        # Zeek reports a tunnel once per domain, so each run gets a domain of its own (same length as the original).
        token = f"t{secrets.token_hex(3)}"[:6]
        for f in flows:
            for m in f.msgs:
                m.data = re.sub(rb"\x06tunnel", b"\x06" + token.encode(), m.data)
    first, last = min(f.start for f in flows), max([m.ts for f in flows for m in f.msgs] or [0])
    last = max([last] + [p[0] for f in flows for p in f.probes])
    # On a real wire the replay runs forward from now; the offline engines read traffic that has already happened.
    start = time.time() + 1 if live else time.time() - (last - first)
    flows = pcap.rewrite(flows, addresses, random.randint(20_000, 60_000 - len(flows)), start)
    run = {"run": f"canary-{secrets.token_hex(4)}", "start": start, "end": start + last - first, "client": client,
           "server": server, "token": token, "flows": [[f.proto, *f.client, *f.server] for f in flows]}
    return flows, run


def run(host: str, technique: str, source, db: DB, settings: Settings, poll: float = 1.0,
        step=lambda *_, **__: None, stages: list[dict] | None = None) -> dict:
    """`step(text)` adds a line to the job, `step()` saves it; `stages` is filled in as each fact is observed."""
    stages = new_stages() if stages is None else stages

    def stage(key: str, state: str, detail: str | None = None, ts: float | None = None) -> None:
        mark(stages, key, state, detail, ts)
        step()

    def reached(key: str) -> bool:
        return any(s["key"] == key and s["state"] == "done" for s in stages)

    def failed(key: str, why: str) -> None:
        fail(stages, why, key)
        step()

    stage("preparing", "running")
    want = expected(technique)
    flows, sent = build(host, technique, live=source.label == "security-onion")
    result = {"run": sent["run"], "host": host, "technique": technique, "seen": False, "error": None,
              "source": source.label}
    step(run=sent["run"])  # before the ledger entry, so the list of validations never sees it without its job
    db.log("canary_sent", ts=max(sent["start"], time.time()), host=host, technique=technique,
           data=sent | {"source": source.label})
    stage("preparing", "done", f"Test connections ready: {len(flows)}, between {sent['client']} and {sent['server']}.")

    def finish(kind: str, **data) -> dict:
        db.log(kind, host=host, technique=technique, data={"run": sent["run"], "source": source.label} | data)
        return result | data

    step("Replaying a known attack onto the lab wire")
    stage("sent", "running")
    try:
        source.wire(flows, sent["run"])
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as e:
        why = "The lab did not answer in time." if isinstance(e, subprocess.TimeoutExpired) else str(e)
        failed("sent", why or type(e).__name__)
        return finish("canary_error", error=why or type(e).__name__)
    stage("sent", "done", "The test traffic was sent.")
    stage("processing", "running")
    step("Waiting for the alert to arrive")
    labels = Labels([{"kind": "canary_sent", "data": sent}], settings.clock_tolerance)
    first_seen: dict[str, float] = {}

    def arrived(e: Event) -> float:
        return first_seen.setdefault(e.id, e.ingested or time.time())

    def after(e: Event) -> str:
        return f"{max(0.0, arrived(e) - sent['start']):.1f} seconds after the test traffic started"

    def handled(e: Event, note: str = "") -> None:
        name = e.engine.title()
        text = (f"The alert itself shows it: {name} handled the test traffic, {after(e)}." if e.kind == "alert"
                else f"{name} recorded the test traffic ({e.dataset}), {after(e)}.")
        stage("processing", "done", text + note, arrived(e))

    def received(e: Event) -> None:
        rule = f" (rule {e.sid})" if e.sid else ""
        stage("received", "done", f"{e.engine.title()} raised {e.name or 'an alert'}{rule}, {after(e)}.", arrived(e))
        stage("confirmed", "running")

    def sensors(names) -> str:
        return " and ".join(sorted(k.title() for k in names))

    need = {k for k in ("suricata", "zeek") if getattr(want, k)}
    deadline = time.time() + settings.canary_timeout
    while True:
        if not reached("processing"):
            mine = [e for e in db.events(since=sent["start"] - settings.clock_tolerance, host=sent["client"])
                    if labels.matches(sent, e)]
            if mine:
                handled(min(mine, key=lambda e: (arrived(e), e.kind == "alert")))
        recent = db.events(since=sent["start"] - SKEW_LIMIT, kind="alert")
        hits = [e for e in recent if is_expected(e, want) and labels.matches(sent, e)]
        if hits and not reached("received"):
            first = min(hits, key=arrived)
            if not reached("processing"):
                handled(first)
            received(first)
        engines = {e.engine for e in hits}
        if engines == need or time.time() > deadline:
            break
        time.sleep(poll)
    within = f"within {settings.canary_timeout:g} seconds"
    if not hits:
        skewed = [e for e in recent if e.sport and is_expected(e, want) and labels.matches(sent, e, SKEW_LIMIT)]
        if skewed:
            off = skewed[0].ts - sent["start"]
            error = f"The alert arrived, but the sensor clock is off by {off:.0f} seconds."
            if not reached("processing"):
                handled(skewed[0])
            received(skewed[0])
            failed("confirmed", error)
            return finish("canary_error", error=error)
        if not reached("processing"):
            late = [e for e in db.events(since=sent["start"] - SKEW_LIMIT, host=sent["client"])
                    if e.sport and labels.matches(sent, e, SKEW_LIMIT)]
            if late:
                handled(late[0], f" The sensor clock is off by {late[0].ts - sent['start']:.0f} seconds.")
        if reached("processing"):
            saw = {e.engine for e in db.events(since=sent["start"] - SKEW_LIMIT, host=sent["client"])
                   if labels.matches(sent, e, SKEW_LIMIT)}
            failed("received", f"{sensors(saw & need)} saw the traffic, but no alert came {within}." if saw & need else
                   f"No alert came {within}. {sensors(saw)} recorded the traffic, but {sensors(need)} must raise this "
                   f"alert, and we do not know if {sensors(need)} saw it.")
        else:
            failed("processing", "No sensor record of our test event arrived. Security Onion may be slow or a sensor "
                                 "may be off.")
        return finish("canary_missed")
    result["seen"] = True
    out = finish("canary_seen", sids=sorted({e.sid for e in hits if e.sid}), engines=sorted(engines),
                 events=[e.id for e in hits][:20],
                 latency=round(max(0.0, min(map(arrived, hits)) - sent["end"]), 2))
    names = " and ".join(sorted(k.title() for k in engines))
    silent = " and ".join(sorted(k.title() for k in need - engines))
    stage("confirmed", "done", f"Recorded as seen. {names} reported it."
          + (f" {silent} did not report it {within}." if silent else ""))
    return out


def heartbeat_flow(t: float) -> pcap.Flow:
    return pcap.Flow("tcp", (HEARTBEAT_PEER, random.randint(20_000, 60_000)), ("10.77.0.252", HEARTBEAT_PORT),
                     [pcap.Msg(t, True, b"NASEEJ-HB")])


def is_heartbeat(e: Event) -> bool:
    """Our own test packet. Any other alert from that address is shown: somebody else may have taken it."""
    ours = e.sid == HEARTBEAT_SID if e.kind == "alert" else e.engine == "zeek"
    return ours and e.src == HEARTBEAT_PEER and e.dport == HEARTBEAT_PORT


def shrink(engine, flows: list[pcap.Flow], want: sim.Expect, tmp) -> list[pcap.Flow]:
    """The shortest leading part of a recorded attack that every expected detection still catches."""
    flows = sorted(flows, key=lambda f: f.start)
    n = 1
    while True:
        part = flows[:n]
        pcap.write(tmp, pcap.render(part))
        seen = [e for e in engine.run(tmp) if is_expected(e, want)]
        if {e.sid for e in seen if e.sid} >= set(want.suricata) and {e.name for e in seen} >= set(want.zeek):
            return part
        if n >= len(flows):
            raise RuntimeError("The recorded attack is not detected, so no canary can be made from it")
        n = min(len(flows), max(n + 1, int(n * 1.3)))
