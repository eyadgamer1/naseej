"""Record the guided demo from real runs: uv run python scripts/record_demo.py  (about 25 minutes)

Tests the cells, stops and restores the sensor, attacks, frays one alert and previews one suppression. Every number in the
step texts is read from the results. Writes recordings/demo, which `naseej demo` replays.
"""
import sys
import time
from datetime import UTC, datetime

from naseej import replay
from naseej.cli import make_service
from naseej.config import DATA, ROOT, Settings
from naseej.engine import docker
from naseej.regret import Scope

sys.path.insert(0, str(ROOT / "lab/vm"))
settings = Settings.load()
settings.canary_every = 0  # the script decides what is tested
service = make_service(settings, DATA / f"demo-{int(time.time())}.db")
db, steps = service.db, []


def say(*text) -> None:
    print(time.strftime("%H:%M:%S"), *text, flush=True)


def mark(text: str, place: str, hours: int = 1, **more: str) -> None:
    steps.append({"at": time.time(), "text": text, "hash": place, "hours": hours} | more)
    say(text)
    time.sleep(1)


def finish(job: dict) -> dict:
    while (now := db.get("job", job["id"]))["state"] == "running":
        time.sleep(0.5)
    say(now["title"], now["state"], now["error"] or "")
    if now["state"] == "failed":
        raise SystemExit(now["error"])
    return now


def wait(what: str, ready, limit: float = 600) -> None:
    say("waiting until", what)
    end = time.time() + limit
    while not ready():
        if time.time() > end:
            raise SystemExit(f"Gave up waiting until {what}")
        time.sleep(1)


def states() -> dict:
    return {(c["host"], c["technique"]): c for c in service.cells(time.time())}


def sensor(run: bool) -> None:
    if settings.source == "security-onion":
        from onion import root
        root("so-suricata-start" if run else "so-suricata-stop")
    elif run:
        service.engine.start(("suricata",))
    else:
        docker("stop", "-t", "2", f"{service.engine.name}-suricata")


if settings.source == "dev-pipeline":
    service.engine.start()
began = time.time()
# Earlier tests are not in this new ledger, so their alerts would look like attacks. Read from now on.
db.put("kv", "elastic", dict.fromkeys(("suricata", "zeek"), datetime.fromtimestamp(began, UTC).isoformat()))
service.start()
wait("both engines deliver test packets", lambda: min(service.health.last.values()) > began + 5)
for host, technique in states():
    if host != "inventory":  # left untested on purpose, so that the cloth shows an honest gap
        finish(service.prove(host, technique))
now = states()
proven = sum(c["state"] == "proven" for c in now.values())
mark(f"A quiet network. {proven} of {len(now)} places are proven: a test attack was sent there and its alert arrived. "
     "Nobody has tested the inventory server yet, so its silence proves nothing.", "/")

# A gap begins at the last test packet that arrived. One more has to arrive, or the replay of this moment shows the gap.
quiet = time.time()
wait("one more test packet arrives", lambda: min(service.health.last.values()) > quiet)
sensor(False)
stopped = time.time()
wait("the silence is noticed", lambda: states()["web-01", "T1190"]["state"] == "down")
mark(f"Suricata was stopped. {time.time() - stopped:.0f} seconds later its test packets are missed, and every place that "
     "only Suricata watches has lost its thread. There is no alert, and that is the point: this silence is not safe.",
     "/at/web-01/T1190")

sensor(True)
wait("the sensor is back", lambda: states()["web-01", "T1190"]["state"] != "down")
mark("Suricata runs again, but the proof does not come back by itself. Nobody watched during the gap.", "/at/web-01/T1190")
r = finish(service.prove("web-01", "T1190"))["result"]
mark(f"One test attack later this place is proven again. The alert took {r['latency']} seconds.", "/at/web-01/T1190")

finish(service.simulate("backup"))
finish(service.simulate("scan"))
run = finish(service.simulate("web-inject"))["result"]
alert = next(i for i in run["alerts"] if db.event(i).sid in run["score"]["hits"])
found = next(t for t in service.threads(time.time() - 3600, time.time()) if alert in t["alerts"])
mark(f"A real attack, mostly on web-01, left {len(found['alerts'])} alerts, pulled together as one thread. On one side what makes "
     "it an attack, on the other what would make it harmless.", f"/thread/{found['id']}")

f = finish(service.fray(alert))["result"]
if f["parity"] == "differs":
    raise SystemExit(f"The shadow engine differs from the sensor: {f}")
missed = f["total"] - f["held"]
mark(f"The fray test repeats the attack in {f['total']} small variations. This rule still caught {f['held']}. " + (
    f"{len(f['escaped'])} would have escaped every rule." if f["escaped"] else
    f"{missed} got past it, and only other rules caught that." if missed else ""), f"/thread/{found['id']}", show=".held")

p = finish(service.preview(Scope(sid=9000006)))
q = p["result"]
mark(f"Silencing the scan rule looks tempting. False alerts removed: {q['benign_removed']}. Recorded attacks this rule would "
     f"no longer report: {len(q['loses'])}. Hidden completely: {len(q['hides'])}."
     + (" A narrower version removes the same noise and loses no attack." if q["narrower"] else ""), f"/tuning/{p['id']}")

rules: dict = {}
for t in service.library.scenarios.values():
    for e in service.library.baseline.get(t.id, []):
        if e.sid:
            row = rules.setdefault(e.sid, {"sid": e.sid, "name": e.name, "attack": 0, "benign": 0, "live": 0})
            row[t.kind] += 1
service.stop()
replay.save(db, replay.DEFAULT, settings.source, steps, list(rules.values()), {"proof_ttl": settings.proof_ttl})
say("saved", replay.DEFAULT)
