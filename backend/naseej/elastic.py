"""Security Onion as the source: reads its Elasticsearch as a read-only user and sends test traffic on the lab wire."""
import hashlib
import json
import logging
import re
import ssl
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from . import canary, pcap
from .config import DATA, Settings
from .db import DB
from .engine import ZEEK_LOGS, suricata_event, zeek_event
from .model import Event

log = logging.getLogger("naseej")
INDICES = "logs-suricata.alerts-so,logs-zeek-so"
PAGE = 10_000  # the most Elasticsearch returns for one search
OVERLAP = timedelta(minutes=2)  # documents become searchable late and out of order, so each search looks back this far
LATE = 30  # seconds a detection may trail the marker, for Zeek rules that count over time


def _time(iso: str) -> datetime:
    return datetime.fromisoformat(iso)


def parse(hit: dict, now: float) -> Event | None:
    """An event from one document. Security Onion keeps the sensor's own record, unchanged, in `message`."""
    try:
        doc = hit["_source"]
        record, kind = json.loads(doc["message"]), doc["event"]["dataset"].rsplit(".", 1)[-1]
        if doc["event"]["module"] == "suricata":
            e = suricata_event(record, source="security-onion")
        else:
            if isinstance(record["ts"], str):
                record["ts"] = _time(record["ts"]).timestamp()
            e = zeek_event(kind, record, source="security-onion")
        return e.model_copy(update={"id": hit["_id"], "ingested": now})
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


class ElasticSource:
    label = "security-onion"

    def __init__(self, db: DB, settings: Settings, lab, transport: httpx.BaseTransport | None = None):
        self.db, self.settings, self.lab = db, settings, lab
        self.unreadable: set[str] = set()
        self.http = httpx.Client(base_url=settings.es_url, auth=(settings.es_user, settings.es_password), timeout=30,
                                 verify=ssl.create_default_context(cafile=settings.es_ca or None), transport=transport)

    def search(self, indices: str, body: dict, timeout: float = 30) -> dict:
        r = self.http.post(f"/{indices}/_search", params={"ignore_unavailable": "true"}, json=body, timeout=timeout)
        if r.is_error:
            raise RuntimeError(f"Security Onion's Elasticsearch answered with error {r.status_code}.")  # its text may name the account
        found = r.json()
        if found.get("timed_out") or found.get("_shards", {}).get("failed"):
            raise RuntimeError("Security Onion's Elasticsearch gave an incomplete answer.")
        return found

    def detection(self, public_id: str) -> dict | None:
        """What Security Onion keeps about one rule, or None. Rule IDs are digits; anything else is never sent."""
        if not re.fullmatch("[0-9]+", public_id):
            return None
        try:
            hits = self.search("so-detection", {"size": 1, "query": {"bool": {"filter": [
                {"term": {"so_detection.publicId": public_id}}]}}}, timeout=5)["hits"]["hits"]
            return hits[0]["_source"]["so_detection"] if hits else None
        except (httpx.HTTPError, ValueError, KeyError) as e:
            raise RuntimeError(f"Security Onion's Elasticsearch could not be read: {e}") from e

    # --- traffic ----------------------------------------------------------------------------------------------------

    def wire(self, flows: list[pcap.Flow], run_id: str) -> None:
        file = DATA / "runs" / f"{run_id}.pcap"
        packets = pcap.render(flows)
        pcap.write(file, packets)
        self.lab.send(file.read_bytes(), max(0.0, packets[0][0] - time.time()))

    def observe(self, capture: Path, run_id: str, start: float, end: float, scenario) -> list[Event]:
        """What Security Onion reported about one captured run. A marker sent afterwards travels the same way as the
        run's own events, so once it has arrived a missing alert is a miss and not a slow alert."""
        marker = time.time()
        self.wire([canary.heartbeat_flow(marker)], f"{run_id}-marker")
        flows = {(f.proto, *f.client, *f.server) for f in pcap.parse(capture) if f.server[1] != canary.HEARTBEAT_PORT}
        addresses = {ip for _, a, _, b, _ in flows for ip in (a, b)}
        wanted = {*scenario.expect.suricata, *scenario.expect.zeek}
        tolerance = self.settings.clock_tolerance

        def ours(e: Event) -> bool:
            if e.sport is None:
                return e.src in addresses
            a, b = (e.src, e.sport), (e.dst, e.dport)
            return (e.proto, *a, *b) in flows or (e.proto, *b, *a) in flows

        deadline, arrived = marker + self.settings.canary_timeout, None
        while True:
            try:
                self.poll()
            except (httpx.HTTPError, RuntimeError, ValueError) as e:  # a short loss of connection is not the answer
                if time.time() > max(deadline, (arrived or 0) + LATE):
                    raise RuntimeError(f"Naseej could not read Security Onion, so this run cannot be scored: {e}") from e
                time.sleep(1)
                continue
            engines = {e.engine for e in self.db.events(since=marker - tolerance, host=canary.HEARTBEAT_PEER)
                       if canary.is_heartbeat(e)}
            events = [e for e in self.db.events(since=start - tolerance) if ours(e)]
            now = time.time()
            if engines == {"suricata", "zeek"}:
                arrived = arrived or now
                seen = {e.sid or e.name for e in events if e.kind == "alert"}
                if (wanted and wanted <= seen) or now > arrived + LATE:
                    return events
            elif now > deadline:
                if not engines:
                    raise RuntimeError("Security Onion reported nothing at all, not even Naseej's own marker. "
                                       "Run `naseej doctor`.")
                silent = "Zeek" if "suricata" in engines else "Suricata"
                raise RuntimeError(f"Security Onion reported nothing from {silent} after this run, so it cannot be scored.")
            time.sleep(1)

    # --- reading ----------------------------------------------------------------------------------------------------

    def poll(self) -> int:
        """Store what arrived since the last call. Each engine has its own position, because one may lag far behind."""
        return self._read("suricata") + self._read("zeek")

    def _read(self, module: str) -> int:
        """Documents already stored are ignored by their ID."""
        newest = (self.db.get("kv", "elastic") or {}).get(module) or (datetime.now(UTC) - timedelta(days=1)).isoformat()
        after, stored = _time(newest) - OVERLAP, 0
        while True:
            hits = self.search(INDICES, {
                "size": PAGE, "sort": [{"event.ingested": "asc"}],
                "_source": ["message", "event.module", "event.dataset", "event.ingested"],
                "query": {"bool": {"filter": [
                    {"range": {"event.ingested": {"gte": after.isoformat()}}},
                    {"term": {"event.module": module}},
                    {"terms": {"event.dataset": ["alert", "suricata.alert",
                                                 *(p + name for name in ZEEK_LOGS for p in ("", "zeek."))]}}]}}})["hits"]["hits"]
            now = time.time()
            events = {h["_id"]: parse(h, now) for h in hits}
            stored += self.db.add_events([e for e in events.values() if e])
            broken = {i for i, e in events.items() if e is None} - self.unreadable
            if broken:
                self.unreadable |= broken
                log.warning("%d %s records could not be read, for example %s", len(broken), module, min(broken))
                self.db.log("unreadable", data={"engine": module, "count": len(broken)})
            if not hits:
                return stored
            last = hits[-1]["_source"]["event"]["ingested"]
            if _time(last) > _time(newest):
                newest = last
                self.db.put("kv", "elastic", (self.db.get("kv", "elastic") or {}) | {module: newest})
            # shortcut: more than 10,000 documents in one second would be cut short; page with a point in time if ever seen
            if len(hits) < PAGE or _time(last) <= after:
                return stored
            after = _time(last)

    def ruleset(self) -> str:
        """Changes whenever a Suricata detection is added, switched, tuned or updated in Security Onion."""
        r = self.search("so-detection", {
            "size": 0, "track_total_hits": True,
            "query": {"bool": {"filter": [{"term": {"so_detection.engine": "suricata"}}]}},
            "aggs": {"on": {"filter": {"term": {"so_detection.isEnabled": True}}},
                     "changed": {"max": {"field": "@timestamp"}}}})
        state = (r["hits"]["total"]["value"], r["aggregations"]["on"]["doc_count"], r["aggregations"]["changed"]["value"])
        return hashlib.sha256(repr(state).encode()).hexdigest()[:16]

    def restarts(self) -> dict[str, str]:
        """Security Onion does not report restarts, so they are inferred: a test packet that one engine saw and the other
        did not means the other was away. When both miss packets, the missing heartbeats show it."""
        now, seen = time.time(), {}
        for e in self.db.events(since=now - 86400, host=canary.HEARTBEAT_PEER):
            if canary.is_heartbeat(e) and e.ts < now - self.settings.canary_timeout - 60:
                seen.setdefault(e.sport, {})[e.engine] = e.ts
        return {engine: str(max((ts for by in seen.values() if engine not in by for ts in by.values()), default=""))
                for engine in ("suricata", "zeek")}

    def apply_tuning(self, lines: list[str]) -> str | None:
        """Naseej never writes to Security Onion, so a person makes the change there."""
        return ("Naseej cannot change Security Onion. In its console open Detections, find the rule, choose Tuning, and make "
                "the active suppressions match: " + ("; ".join(lines) or "none") + ".")


def check(settings: Settings) -> list[tuple[str, bool, str]]:
    """(what, ok, what to do) for each link between Naseej and Security Onion."""
    connected = "Naseej can read from Security Onion"
    try:
        found = ElasticSource(None, settings, None).search(INDICES, {
            "size": 0, "query": {"range": {"event.ingested": {"gte": "now-1h"}}},
            "aggs": {"by": {"terms": {"field": "event.module"}}}})
    except (OSError, ValueError, RuntimeError, httpx.HTTPError) as e:
        return [(connected, False, f"{e}. Start the so machine, then run `uv run python lab/vm/deploy.py reader`.")]
    counts = {b["key"]: b["doc_count"] for b in found["aggregations"]["by"]["buckets"]}
    return [(connected, True, "")] + [
        (f"Security Onion received something from {engine.title()} in the last hour", counts.get(engine, 0) > 0,
         "Start Naseej so that it sends test packets, or run `sudo so-status` on Security Onion.")
        for engine in ("suricata", "zeek")]
