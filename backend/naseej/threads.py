"""Threads: related alerts and Zeek records as one investigation, with evidence on both sides.

Every line of evidence comes from a rule written out below and names the events it rests on. There is no score.
"""
import hashlib
from collections import Counter, defaultdict

from .canary import Labels, is_heartbeat
from .config import host_name, inventory
from .model import Event

GAP = 600  # seconds of quiet that end a thread


def _line(text: str, events: list[Event]) -> dict:
    return {"text": text, "events": [e.id for e in events][:50]}


def _n(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def build(events: list[Event], ledger: list[dict], tolerance: float = 5) -> list[dict]:
    events = sorted((e for e in events if not is_heartbeat(e)), key=lambda e: e.ts)
    opener = {e.community_id: e.src for e in events if e.dataset == "conn" and e.community_id}
    labels = Labels(ledger, tolerance)
    groups: list[list[Event]] = []
    latest: dict[tuple, list[Event]] = {}
    for e in events:
        if e.kind != "alert":
            continue
        actor = opener.get(e.community_id or "", e.src)
        story = actor, labels.run_of(e)  # a real alert must never disappear into one of our own tests
        group = latest.get(story)
        if group is None or e.ts - group[-1].ts > GAP:
            group = latest[story] = []
            groups.append(group)
        group.append(e)

    by_uid, by_cid, by_pair = defaultdict(list), defaultdict(list), defaultdict(list)
    for e in events:
        if e.kind == "zeek":
            by_uid[e.uid].append(e)
            by_cid[e.community_id].append(e)
            by_pair[frozenset((e.src, e.dst))].append(e)
    gaps = [e for e in ledger if e["kind"] in ("gap_start", "gap_end")]
    built = [_thread(g, opener, by_uid, by_cid, by_pair, labels, gaps) for g in groups]
    return sorted(built, key=lambda t: -t["end"])


def _thread(alerts, opener, by_uid, by_cid, by_pair, labels, gaps) -> dict:
    first = alerts[0]
    actor = opener.get(first.community_id or "", first.src)
    start, end = alerts[0].ts, alerts[-1].ts
    records: dict[str, Event] = {}
    for a in alerts:
        linked = by_cid[a.community_id] if a.community_id else []
        for z in [*linked, *(by_uid[a.uid] if a.uid else [])]:
            records[z.id] = z
            records |= {r.id: r for r in by_uid[z.uid] if z.uid}
        for z in by_pair[frozenset((a.src, a.dst))]:
            if start - 60 <= z.ts <= end + 60:
                records[z.id] = z
    if not any(a.dst for a in alerts):  # some Zeek notices name only the source
        for pair, zs in by_pair.items():
            if actor in pair:
                records |= {z.id: z for z in zs if start - 60 <= z.ts <= end + 60}
    canary = next((r for a in alerts if (r := labels.run_of(a))), None)
    # The same two hosts can be busy with another test in the same minute. Its traffic is no evidence here.
    others = {z.uid for z in records.values() if z.dataset == "conn" and labels.run_of(z) not in (None, canary)
              and z.community_id not in {a.community_id for a in alerts}}
    zeek = sorted((z for z in records.values() if z.uid is None or z.uid not in others), key=lambda e: e.ts)
    targets = sorted({e.dst if e.src == actor else e.src for e in [*alerts, *zeek]} - {"", actor})
    worst = min(alerts, key=lambda a: (a.severity, a.ts))
    return {
        "id": hashlib.sha256(f"{actor}|{first.id}".encode()).hexdigest()[:12], "source": first.source, "actor": actor,
        "actor_name": host_name(actor) or "the sensor itself", "targets": targets, "target_names": [host_name(t) for t in targets],
        "start": start, "end": end, "title": worst.name, "severity": worst.severity, "canary": canary,
        "engines": sorted({a.engine for a in alerts}),
        "rules": sorted({f"{a.name} {a.sid or ''}".strip() for a in alerts}),
        "alerts": [a.id for a in alerts], "records": [z.id for z in zeek],
        "for": _for(alerts, zeek, actor, targets), "against": _against(alerts, zeek, actor, canary),
        "missing": _missing(alerts, zeek, start, end, gaps)}


def _for(alerts, zeek, actor, targets) -> list[dict]:
    out = []
    names = Counter(a.name for a in alerts if a.severity <= 2)
    for name, count in names.most_common(6):
        out.append(_line(f"{name}: raised {_n(count, 'time')}.", [a for a in alerts if a.name == name]))
    engines = {a.engine: a for a in alerts if a.severity <= 2}
    if len(engines) == 2:
        out.append(_line("Suricata and Zeek raised alerts independently.", list(engines.values())))
    inv = inventory()
    if actor and actor not in {h["ip"] for h in inv["hosts"].values()}:
        out.append(_line(f"{actor} is not one of the hosts we protect.", alerts[:1]))
    conns = [z for z in zeek if z.dataset == "conn" and z.src == actor]
    ports = {(c.dst, c.dport) for c in conns}
    if len(ports) > 20:
        out.append(_line(f"It tried {_n(len({p for _, p in ports}), 'different port')} on {_n(len({d for d, _ in ports}), 'host')}.",
                         conns))
    if len(targets) > 2:
        out.append(_line(f"It contacted {len(targets)} hosts.", [*conns, *alerts][:50]))
    failed = [z for z in zeek if z.dataset == "ssh" and z.raw.get("auth_success") is False]
    if len(failed) > 5:
        out.append(_line(f"{len(failed)} SSH connections ended without a login.", failed))
    heavy = [c for c in conns if (c.raw.get("orig_bytes") or 0) > 10_000
             and (c.raw.get("orig_bytes") or 0) > 10 * (c.raw.get("resp_bytes") or 0)]
    if heavy:
        total = sum(c.raw["orig_bytes"] for c in heavy)
        out.append(_line(f"It sent out {total / 1000:.0f} kB and received little back.", heavy))
    return out


def _against(alerts, zeek, actor, canary) -> list[dict]:
    out = []
    if canary:
        out.append(_line(f"This is Naseej's own test, {canary}: address, port and time match our ledger.", alerts))
    duty = next((h.get("duty") for h in inventory()["hosts"].values() if h["ip"] == actor), None)
    if duty:
        out.append(_line(f"{host_name(actor)} {duty}.", alerts))
    if all(a.severity > 2 for a in alerts):
        out.append(_line("Every alert here is informational.", alerts))
    ssh = [z for z in zeek if z.dataset == "ssh"]
    failed = [z for z in ssh if z.raw.get("auth_success") is False]
    if 0 < len(failed) <= 5 and any(z.raw.get("auth_success") and z.ts >= failed[-1].ts for z in ssh):
        out.append(_line(f"Only {_n(len(failed), 'login')} failed, then a login succeeded, as after a typo.", ssh))
    conns = [z for z in zeek if z.dataset == "conn"]
    if conns and not any((c.raw.get("orig_bytes") or 0) + (c.raw.get("resp_bytes") or 0) for c in conns):
        out.append(_line("No connection carried any data.", conns))
    return out


def _missing(alerts, zeek, start, end, gaps) -> list[dict]:
    out = []
    open_since: dict[str, float] = {}
    spans = []
    for g in gaps:
        engine = g["data"]["engine"]
        if g["kind"] == "gap_start":
            open_since[engine] = g["ts"]
        elif engine in open_since:
            spans.append((engine, open_since.pop(engine), g["ts"]))
    spans += [(engine, ts, float("inf")) for engine, ts in open_since.items()]
    for engine in sorted({s[0] for s in spans if s[1] <= end and s[2] >= start}):
        out.append(_line(f"{engine.title()} was not delivering for part of this time.", []))
    have = {z.community_id for z in zeek if z.dataset == "conn"}
    lone = [a for a in alerts if a.engine == "suricata" and a.community_id not in have]
    if lone:
        out.append(_line(f"{_n(len(lone), 'alert')} with no matching Zeek connection record.", lone))
    if any(a.dport == 22 or a.sport == 22 for a in alerts):
        out.append(_line("SSH is encrypted, so the network does not show what was typed.", []))
    out.append(_line("Naseej sees the network only. Logs from the hosts themselves are not included.", []))
    return out
