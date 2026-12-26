"""Record every scenario in the container lab, then cut one small canary per technique.

Writes pcaps/<scenario>.pcap (the attack and benign test set) and pcaps/canary/<technique>.pcap.
"""
import shutil

from naseej import canary, pcap, sim
from naseej.config import DATA, PCAPS
from naseej.db import DB
from naseej.engine import Engine
from naseej.lab import Lab

engine, lab, db = Engine(), Lab(), DB(DATA / "record.db")
engine.start()
for s in sim.load_all().values():
    r = sim.run(s, lab, db, lambda f, run_id, *_: engine.run(f, prefix=run_id))
    if not r["ok"]:
        raise SystemExit(f"{s.id} failed: {r['error']}")
    PCAPS.mkdir(exist_ok=True)
    shutil.copyfile(DATA / "runs" / r["pcap"], PCAPS / f"{s.id}.pcap")
    print(s.id, r["score"], flush=True)
    if s.kind == "attack":
        # Whole-lab scans become a scan of one host; the canary tests one host at a time.
        flows = [f for f in pcap.parse(PCAPS / f"{s.id}.pcap") if s.id != "scan" or f.server[0] == r["target_ip"]]
        part = canary.shrink(engine, flows, s.expect, DATA / "shrink.pcap")
        pcap.write(PCAPS / "canary" / f"{s.technique}.pcap", pcap.render(part))
        print("  canary", s.technique, len(part), "of", len(flows), "flows", flush=True)
