"""Canaries: replay a small known attack against one host and wait for the real alert."""
import random
import re
import secrets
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
        step=lambda _: None) -> dict:
    want = expected(technique)
    flows, sent = build(host, technique, live=source.label == "security-onion")
    result = {"run": sent["run"], "host": host, "technique": technique, "seen": False, "error": None,
              "source": source.label}
    db.log("canary_sent", ts=max(sent["start"], time.time()), host=host, technique=technique, data=sent)

    def finish(kind: str, **data) -> dict:
        db.log(kind, host=host, technique=technique, data={"run": sent["run"], "source": source.label} | data)
        return result | data

    step("Replaying a known attack onto the lab wire")
    try:
        source.wire(flows, sent["run"])
    except (RuntimeError, OSError, ValueError) as e:
        return finish("canary_error", error=str(e))
    step("Waiting for the alert to arrive")
    labels = Labels([{"kind": "canary_sent", "data": sent}], settings.clock_tolerance)
    deadline = time.time() + settings.canary_timeout
    hits: list[Event] = []
    while True:
        recent = db.events(since=sent["start"] - SKEW_LIMIT, kind="alert")
        hits = [e for e in recent if is_expected(e, want) and labels.matches(sent, e)]
        both = {e.engine for e in hits} == {k for k in ("suricata", "zeek") if getattr(want, k)}
        if both or time.time() > deadline:
            break
        time.sleep(poll)
    if not hits:
        skewed = [e for e in recent if e.sport and is_expected(e, want) and labels.matches(sent, e, SKEW_LIMIT)]
        if skewed:
            off = skewed[0].ts - sent["start"]
            return finish("canary_error", error=f"The alert arrived, but the sensor clock is off by {off:.0f} seconds.")
        return finish("canary_missed")
    result["seen"] = True
    arrived = min(e.ingested or time.time() for e in hits)
    return finish("canary_seen", sids=sorted({e.sid for e in hits if e.sid}), engines=sorted({e.engine for e in hits}),
                  events=[e.id for e in hits][:20], latency=round(max(0.0, arrived - sent["end"]), 2))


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
