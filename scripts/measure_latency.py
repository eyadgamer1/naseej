"""How long an alert takes to appear in Naseej: uv run python scripts/measure_latency.py data/<database>.db

Security Onion stamps `event.ingested` when its agent reads the sensor's log, just before the record travels to
Elasticsearch. The time from that stamp until Naseej stored the alert is therefore an upper bound for the target "visible
within 10 seconds of reaching Elasticsearch". Writes docs/results/latency.json.
"""
import json
import sys
import time
from datetime import datetime
from pathlib import Path

from naseej.config import ROOT, Settings
from naseej.db import DB
from naseej.elastic import INDICES, ElasticSource

path = Path(sys.argv[1])
db = DB(path)
source = ElasticSource(db, Settings.load(), None)
# What was stored when Naseej started is history that it read later, not live traffic.
began = min(e["ts"] for e in db.ledger())
alerts = {e.id: e for e in db.events(since=began, kind="alert") if e.source == "security-onion"}
ids, stamps = list(alerts), {}
for i in range(0, len(ids), 1000):
    found = source.search(INDICES, {"size": 1000, "_source": ["event.ingested"], "query": {"ids": {"values": ids[i:i + 1000]}}})
    stamps |= {h["_id"]: datetime.fromisoformat(h["_source"]["event"]["ingested"]).timestamp() for h in found["hits"]["hits"]}


def spread(values: list[float]) -> dict:
    v = sorted(values)
    return {"median": round(v[len(v) // 2], 2), "p95": round(v[int(len(v) * 0.95)], 2), "max": round(v[-1], 2)}


result = {"database": path.name, "measured": time.strftime("%Y-%m-%d %H:%M"), "alerts": len(stamps),
          "read_by_agent_to_naseej_s": spread([alerts[i].ingested - stamps[i] for i in stamps]),
          "packet_to_naseej_s": spread([alerts[i].ingested - alerts[i].ts for i in stamps]),
          "within_10_s_percent": round(100 * sum(alerts[i].ingested - stamps[i] <= 10 for i in stamps) / len(stamps), 1)}
out = ROOT / "docs/results/latency.json"
out.write_text(json.dumps(result, indent=1), encoding="utf-8")
print(json.dumps(result, indent=1))
