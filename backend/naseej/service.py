"""The running application: monitoring, background jobs and the views the interface reads."""
import contextlib
import logging
import threading
import time
import uuid
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict

from . import canary, fray, regret, sim, threads
from .config import DATA, Settings, inventory
from .db import DB
from .engine import rules_path
from .model import Event
from .proof import state_at

log = logging.getLogger("naseej")
ENGINES = ("suricata", "zeek")
STEP = 300  # seconds per row of cloth


class Health:
    """Turns missing heartbeats into gaps in the ledger, one engine at a time."""

    def __init__(self, db: DB, limit: float, now: float | None = None):
        self.db, self.limit = db, limit
        now = time.time() if now is None else now
        self.down = {e: False for e in ENGINES}
        for entry in db.ledger():
            if entry["kind"] in ("gap_start", "gap_end"):
                self.down[entry["data"]["engine"]] = entry["kind"] == "gap_start"
        stored = db.get("kv", "heartbeat") or {}
        self.heard = {e: ts for e, ts in stored.items() if e in ENGINES}
        self.last = {e: self.heard.get(e, now) for e in ENGINES}  # an engine never heard from gets one time limit
        for e, ts in self.last.items():
            if not self.down[e] and now - ts > limit:
                self._gap(e, "Naseej was not running, so nothing was watched.")

    def _gap(self, engine: str, why: str) -> None:
        self.down[engine] = True
        self.db.log("gap_start", ts=self.last[engine], data={"engine": engine, "why": why})

    def seen(self, engine: str, ts: float) -> None:
        self.last[engine] = max(ts, self.last[engine])
        self.heard[engine] = self.last[engine]
        self.db.put("kv", "heartbeat", self.heard)
        if self.down[engine]:
            self.down[engine] = False
            self.db.log("gap_end", ts=ts, data={"engine": engine})

    def check(self, now: float) -> None:
        for engine in ENGINES:
            if not self.down[engine] and now - self.last[engine] > self.limit:
                self._gap(engine, "Test packets stopped arriving.")


class Refused(ValueError):
    """A request that makes no sense right now; the text says what to do instead."""


class Service:
    def __init__(self, settings: Settings, db: DB, source, engine, lab=None):
        self.settings, self.db, self.source, self.engine, self.lab = settings, db, source, engine, lab
        self.inv = inventory()
        self._library = regret.Library(engine)
        self.worker = ThreadPoolExecutor(1, thread_name_prefix="job")
        self.stopping = threading.Event()
        self.health: Health | None = None
        self._cloth: tuple | None = None
        self.detects = {}  # detection (sid or Zeek notice) to the technique it is meant to catch
        for t in self.inv["techniques"]:
            want = canary.expected(t)
            self.detects |= {k: t for k in [*want.suricata, *want.zeek]}

    @property
    def library(self) -> regret.Library:
        if self._library.rules not in (None, regret.ruleset_hash()):
            self._library = regret.Library(self.engine)
        return self._library

    # --- monitoring -------------------------------------------------------------------------------------------------

    def start(self) -> None:
        for job in self.db.all("job"):
            if job["state"] == "running" and job.get("stages"):
                canary.fail(job["stages"], "Naseej restarted while this was running.")
                self.db.put("job", job["id"], job)
        self.db.fail_orphans()
        self.health = Health(self.db, limit=self.settings.heartbeat_every * 2.5 + 15)
        self._apply()
        for loop, every in ((self._beat, self.settings.heartbeat_every), (self._watch, 5), (self._poll, 2),
                            (self._test_due, 30)):
            threading.Thread(target=self._forever, args=(loop, every), daemon=True, name=loop.__name__).start()

    def stop(self) -> None:
        self.stopping.set()
        self.worker.shutdown(wait=False, cancel_futures=True)

    def _forever(self, loop: Callable[[], None], every: float) -> None:
        while not self.stopping.is_set():
            try:
                loop()
            except Exception:  # monitoring must outlive any single failure; the gap logic reports lasting ones
                log.exception("%s failed", loop.__name__)
            self.stopping.wait(every)

    def _beat(self) -> None:
        self.source.wire([canary.heartbeat_flow(time.time())], "heartbeat")

    def _poll(self) -> None:
        try:
            self.source.poll()
            since = min(self.health.last.values()) - 1
            # A sensor whose clock runs ahead gives no sign of life here, or it would look healthy long after it stopped.
            for e in self.db.events(since=since, until=time.time() + self.settings.clock_tolerance,
                                    host=canary.HEARTBEAT_PEER):
                if canary.is_heartbeat(e) and e.ts > self.health.last[e.engine]:
                    self.health.seen(e.engine, e.ts)
        finally:
            self.health.check(time.time())  # a source that cannot be read is silent too

    def _watch(self) -> None:
        """Notice rule changes, restarts and expired suppressions."""
        now, known = time.time(), self.db.get("kv", "watch") or {}
        rules, started = self.source.ruleset(), self.source.restarts()
        if known.get("rules") and rules != known["rules"]:
            self.db.log("ruleset_change", ts=now, data={"from": known["rules"], "to": rules})
            for s in self.db.all("suppression"):
                if s["active"]:
                    self._retest(s)
        for s in self.db.all("suppression"):  # a retest that waited for a fresh copy of the rules
            if s["active"] and (s.get("retest") or {}).get("waiting"):
                with contextlib.suppress(Refused):
                    self._need_current_rules()
                    self._retest(s)
        for engine, ts in started.items():
            # An outage that is already recorded as a gap needs no second entry.
            if ts and known.get("started", {}).get(engine, ts) != ts and not self._down(
                    [e for e in self.db.ledger() if e["ts"] <= float(ts)], engine):
                self.db.log("sensor_restart", ts=float(ts), data={"engine": engine})
        fresh = {"rules": rules, "started": known.get("started", {}) | started}
        if fresh != known:
            self.db.put("kv", "watch", fresh)
        for s in self.db.all("suppression"):
            if s["active"] and s["expires"] <= now:
                self.unsuppress(s["id"], why="expired")
        self._apply()  # again and again, in case the sensor did not take it the last time

    def _test_due(self) -> None:
        """Retest one cell at a time, the one that waited longest first."""
        every, now = self.settings.canary_every, time.time()
        sent = {(e["host"], e["technique"]): e["ts"] for e in self.db.ledger() if e["kind"] == "canary_sent"}
        if not every or now - max(sent.values(), default=0) < every:
            return
        if any(j["state"] == "running" for j in self.db.all("job")):
            return
        waiting = [(c["host"], c["technique"]) for c in self.cells(now) if c["state"] != "down"]
        if waiting:
            self.prove(*min(waiting, key=lambda cell: sent.get(cell, 0)))

    # --- jobs -------------------------------------------------------------------------------------------------------

    def submit(self, kind: str, title: str, work: Callable[[Callable[..., None]], dict],
               stages: list[dict] | None = None) -> dict:
        job = {"id": uuid.uuid4().hex[:12], "kind": kind, "title": title, "state": "running", "steps": [],
               "result": None, "error": None, "started": time.time(), "ended": None}
        if stages:
            job["stages"] = stages
        self.db.put("job", job["id"], job)

        def step(text: str | None = None, **keys) -> None:
            if text:
                job["steps"].append({"text": text, "ts": time.time()})
            job.update(keys)
            self.db.put("job", job["id"], job)

        def body() -> None:
            try:
                job["result"], job["state"] = work(step), "done"
            except Exception as e:
                log.exception("job %s failed", kind)
                job["error"], job["state"] = str(e) or type(e).__name__, "failed"
                if stages:
                    canary.fail(stages, f"The test stopped: {job['error']}")
            job["ended"] = time.time()
            self.db.put("job", job["id"], job)

        with contextlib.suppress(RuntimeError):  # the pool refuses work only while the app is closing
            self.worker.submit(body)
        return job

    def prove(self, host: str, technique: str) -> dict:
        if technique not in self.inv["hosts"].get(host, {}).get("techniques", []):
            raise Refused("That technique does not apply to that host.")
        cell = self._cell(self.db.ledger(), host, technique, time.time())
        if cell.state == "down":
            raise Refused(f"{cell.reason} Bring the sensor back first, then test again.")
        name = self.inv["techniques"][technique]["name"]
        stages = canary.new_stages()
        return self.submit("canary", f"Testing {name} on {host}", lambda step: canary.run(
            host, technique, self.source, self.db, self.settings, step=step, stages=stages), stages)

    def simulate(self, scenario_id: str) -> dict:
        s = sim.load_all().get(scenario_id)
        if s is None:
            raise Refused("There is no scenario with that name.")
        sim.check_targets(s.argv())
        return self.submit("sim", f"Running {s.title.lower()}", lambda step: sim.run(
            s, self.lab, self.db, lambda f, i, a, b: self.source.observe(f, i, a, b, s), step))

    def _capture_of(self, alert: Event) -> tuple[str, str, str]:
        """The capture, technique and host behind an alert."""
        for r in self.db.all("run"):
            if alert.id in r["alerts"] and r["technique"]:
                victim = self.inv["techniques"][r["technique"]]["victim"]
                return r["pcap"], r["technique"], r["source_host"] if victim == "src" else r["target_host"]
        for e in self.db.ledger():
            if e["kind"] == "canary_seen" and alert.id in e["data"]["events"]:
                return f"{e['data']['run']}.pcap", e["technique"], e["host"]
        raise Refused("Naseej has no packet capture for this alert, so it cannot make variations of it.")

    def fray(self, alert_id: str) -> dict:
        alert = self.db.event(alert_id)
        if alert is None or alert.kind != "alert":
            raise Refused("There is no alert with that ID.")
        file, technique, host = self._capture_of(alert)
        run = next((r for r in self.db.all("run") if r["pcap"] == file), None)

        def work(step):
            sensor = None
            if alert.source == "security-onion" and run:
                sensor = {e.sid for i in run["alerts"] if (e := self.db.event(i)) and e.sid}
            r = fray.test_alert(self.engine, DATA / "runs" / file, technique, alert, DATA / "fray" / alert_id, sensor,
                                step)
            r |= {"host": host, "source": alert.source, "ts": time.time(), "drafts": []}
            self.db.put("fray", alert_id, r)  # the score and its gap stay, even if testing a draft rule fails below
            if r["escaped"] and technique in self.inv["hosts"].get(host, {}).get("techniques", []):
                self.db.log("fray_gap", host=host, technique=technique, data={
                    "held": r["total"] - len(r["escaped"]), "total": r["total"], "alert": alert_id})
            for v in r["variations"]:
                if v["applies"] and not v["held"]:
                    draft = regret.try_candidate(self.library, technique, v["id"], DATA / "fray" / alert_id, step)
                    r["drafts"] += [draft] if draft else []
            self.db.put("fray", alert_id, r)
            return r
        return self.submit("fray", f"Fray test: {alert.name}", work)

    def fray_result(self, alert_id: str) -> dict | None:
        """The fray test of this alert, or of the same rule's alert in the same recorded traffic."""
        if found := self.db.get("fray", alert_id):
            return found
        alert = self.db.event(alert_id)
        for f in self.db.all("fray") if alert else []:
            with contextlib.suppress(Refused):
                if f["signature"] == alert.name and self._capture_of(self.db.event(f["alert"])) == self._capture_of(alert):
                    return f
        return None

    def _touched(self, scope: regret.Scope) -> list[dict]:
        """Cells whose proof rests on the rule being changed; the cloth loosens these while the change is edited."""
        out = []
        for host, h in self.inv["hosts"].items():
            for technique in h["techniques"]:
                want = canary.expected(technique)
                if scope.sid in want.suricata and (not scope.ip or regret.covers(scope.ip, h["ip"])):
                    out.append({"host": host, "technique": technique, "left": want.zeek})
        return out

    def _need_current_rules(self) -> None:
        """Previews replay rules that a person exported from Security Onion; old ones would answer for the new."""
        if self.source.label != "security-onion":
            return
        file = rules_path()
        changed = max((e["ts"] for e in self.db.ledger() if e["kind"] == "ruleset_change"), default=0)
        if file.name != "security-onion.rules" or not file.exists() or file.stat().st_mtime < changed:
            raise Refused("The rules in Security Onion changed after Naseej got its copy. Run "
                          "`uv run python lab/vm/deploy.py rules`, then try again.")

    def preview(self, scope: regret.Scope) -> dict:
        self._need_current_rules()

        def work(step):
            rules = self.source.ruleset()
            active = [s["line"] for s in self.db.all("suppression") if s["active"]]
            r = regret.preview(self.library, scope, step, active) | {"cells": self._touched(scope), "ts": time.time(),
                                                             "ruleset": rules}
            r["id"] = uuid.uuid4().hex[:12]
            self.db.put("preview", r["id"], r)
            return r
        return self.submit("preview", f"Preview: {scope.words()}", work)

    def suppress(self, preview_id: str, owner: str, reason: str, days: int) -> dict:
        p = self.db.get("preview", preview_id)
        if p is None or p["ruleset"] != self.source.ruleset():
            raise Refused("The preview is missing or the rules changed since. Run the preview again.")
        s = {"id": uuid.uuid4().hex[:12], "active": True, "owner": owner, "reason": reason, "created": time.time(),
             "expires": time.time() + days * 86400, "scope": p["scope"], "words": p["words"], "line": p["line"],
             "rule": p["rule"], "preview": preview_id, "hides": p["hides"], "retest": None}
        self.db.put("suppression", s["id"], s)
        scope = regret.Scope(**p["scope"])
        self.db.log("suppression_added", data={"id": s["id"], "sid": scope.sid, "track": scope.track, "ip": scope.ip})
        return s | {"manual": self._apply()}

    def unsuppress(self, sid: str, why: str = "undone") -> dict:
        s = self.db.get("suppression", sid)
        if s is None:
            raise Refused("There is no suppression with that ID.")
        s |= {"active": False, "ended": time.time(), "ended_why": why}
        self.db.put("suppression", sid, s)
        self.db.log("suppression_removed", data={"id": sid, "why": why})
        return s | {"manual": self._apply()}

    def _apply(self) -> str | None:
        """Bring the sensor in line with the active suppressions, or keep the text that asks a person to do it."""
        known = self.db.all("suppression")
        text = self.source.apply_tuning([s["line"] for s in known if s["active"]])
        if known and text and self.db.get("kv", "manual") != {"text": text}:
            self.db.put("kv", "manual", {"text": text})
        return text

    def _retest(self, s: dict) -> None:
        def store(worse: list[str], error: str | None = None, waiting: bool = False) -> None:
            with self.db.lock:
                current = self.db.get("suppression", s["id"])
                self.db.put("suppression", s["id"], current | {"retest": {
                    "ts": time.time(), "worse": worse, "error": error, "waiting": waiting}})

        store([], "The rules changed and this has not been tested with the new ones yet.")
        try:
            self._need_current_rules()
        except Refused as e:
            return store([], str(e), waiting=True)

        def work(step):
            others = [o["line"] for o in self.db.all("suppression") if o["active"] and o["id"] != s["id"]]
            r = regret.preview(self.library, regret.Scope(**s["scope"]), step, others)
            before = {h["scenario"] for h in s["hides"]}
            worse = [h["title"] for h in r["hides"] if h["scenario"] not in before]
            store(worse)
            return {"worse": worse}
        self.submit("retest", f"Retesting: {s['words']}", work)

    # --- views ------------------------------------------------------------------------------------------------------

    def validations(self, limit: int) -> list[dict]:
        """Every test packet run in the ledger with its outcome, newest first."""
        ledger = self.db.ledger()
        ended = {e["data"]["run"]: e for e in ledger if e["kind"] in ("canary_seen", "canary_missed", "canary_error")}
        running = {j.get("run") for j in self.db.all("job") if j["state"] == "running"}
        out = []
        for sent in [e for e in reversed(ledger) if e["kind"] == "canary_sent"][:max(0, limit)]:
            run, technique = sent["data"]["run"], sent["technique"]
            end = ended.get(run)
            data = end["data"] if end else {}
            result = end["kind"].removeprefix("canary_") if end else "running" if run in running else "error"
            out.append({
                "run": run, "host": sent["host"], "technique": technique,
                "name": self.inv["techniques"].get(technique, {}).get("name", technique), "sent": sent["ts"],
                "result": result, "latency": data.get("latency"),
                "received": sent["data"]["end"] + data["latency"] if "latency" in data and "end" in sent["data"] else None,
                "engines": data.get("engines", []),
                "events": data.get("events", []),
                "error": data.get("error") if end else None if result == "running" else
                "Naseej stopped before the result was known.",
                # entries written before the source was kept with them came from the source this database belongs to
                "source": data.get("source") or sent["data"].get("source") or self.source.label})
        return out

    def _cell(self, ledger: list[dict], host: str, technique: str, t: float):
        return state_at(ledger, host, technique, t, self.inv["techniques"][technique]["engines"],
                        self.settings.proof_ttl, self.inv["hosts"][host]["ip"])

    def sentence(self, host: str, technique: str, cell) -> str:
        name = self.inv["techniques"][technique]["name"]
        name = name[0].upper() + name[1:]
        return {
            "proven": f"{name} on {host} would be caught.",
            "stale": f"{name} on {host} may no longer be caught. {cell.reason}",
            "untested": f"Nobody has tested whether {name[0].lower() if name[1].islower() else name[0]}{name[1:]} on "
                        f"{host} would be caught.",
            "blind": f"{name} on {host} would be missed. {cell.reason}",
            "down": f"{name} on {host} cannot be seen right now. {cell.reason}",
        }[cell.state]

    def cells(self, now: float) -> list[dict]:
        ledger = self.db.ledger()
        last_fray = {}
        for f in reversed(self.db.all("fray")):
            if f["ts"] <= now:
                last_fray[(f["host"], f["technique"])] = {k: f[k] for k in ("held", "total", "escaped", "alert", "parity")}
        silenced = {}
        for e in ledger:
            if e["kind"] == "suppression_added" and e["ts"] <= now:
                silenced[e["data"]["id"]] = e["data"]
            elif e["kind"] == "suppression_removed" and e["ts"] <= now:
                silenced.pop(e["data"]["id"], None)
        out = []
        for host, h in self.inv["hosts"].items():
            for technique in h["techniques"]:
                c = self._cell(ledger, host, technique, now)
                want, victim = canary.expected(technique), self.inv["techniques"][technique]["victim"]
                attacker = "by_src" if victim == "dst" else "by_dst"
                holes = sorted({s["ip"] for s in silenced.values() if s.get("ip") and s["track"] == attacker
                                and s["sid"] in want.suricata and not want.zeek})
                sentence = self.sentence(host, technique, c)
                if c.state == "proven" and holes:
                    sentence = (f"{sentence[:-1]}, except {'from' if victim == 'dst' else 'towards'} {', '.join(holes)}, "
                                "where the rule is silenced.")
                out.append(asdict(c) | {"host": host, "technique": technique,
                                        "name": self.inv["techniques"][technique]["name"], "sentence": sentence,
                                        "fray": last_fray.get((host, technique))})
        return out

    def threads(self, since: float, until: float) -> list[dict]:
        frays = {f["alert"]: f for f in self.db.all("fray") if f["ts"] <= until}
        # Asked for separately, so that a flood of connections cannot push an alert out.
        events = [e for kind in ("alert", "zeek") for e in self.db.events(since=since, until=until, kind=kind)]
        built = threads.build(events, self.db.ledger(), self.settings.clock_tolerance)
        hosts = {h["ip"]: n for n, h in self.inv["hosts"].items()}
        for t in built:
            on = [hosts[ip] for ip in t["targets"] if ip in hosts]
            t["hosts"] = on or ([hosts[t["actor"]]] if t["actor"] in hosts else [])
            t["marks"] = self._marks(t)
            t["escaped"] = max((len(frays[a]["escaped"]) for a in t["alerts"] if a in frays), default=0)
        return built

    def _marks(self, thread: dict) -> list[dict]:
        """Where a thread's knots sit: on the strand each alert concerns, or on the host when no technique matches."""
        hosts, marks = self.inv["hosts"], {}
        for a in filter(None, map(self.db.event, thread["alerts"])):
            on = [n for ip in (a.dst, a.src) for n, h in hosts.items() if h["ip"] == ip]
            technique = self.detects.get(a.sid or a.name)
            place = next(((n, technique) for n in on if technique in hosts[n]["techniques"]), (on[0], None) if on else None)
            if place:
                m = marks.setdefault(place, {"host": place[0], "technique": place[1], "end": a.ts, "severity": a.severity,
                                             "count": 0})
                m |= {"end": max(m["end"], a.ts), "severity": min(m["severity"], a.severity), "count": m["count"] + 1}
        known = {host for host, technique in marks if technique}
        return [m for (host, technique), m in marks.items() if technique or host not in known]

    def cloth(self, hours: float, now: float) -> dict:
        live = abs(time.time() - now) < 60
        key = (self.db.version, hours, int(now // 10) if live else now)
        if self._cloth and self._cloth[0] == key:
            return self._cloth[1]
        last = (int(now // STEP) + 1) * STEP
        times = [last - i * STEP for i in range(int(hours * 3600 / STEP))]  # newest first
        since = times[-1] - STEP
        ledger = [e for e in self.db.ledger() if e["ts"] <= now]
        volume = {h["ip"]: defaultdict(int) for h in self.inv["hosts"].values()}
        for e in self.db.events(since=since, until=now, kind="zeek"):
            if e.dataset == "conn" and not canary.is_heartbeat(e):
                size = (e.raw.get("orig_bytes") or 0) + (e.raw.get("resp_bytes") or 0)
                for ip in {e.src, e.dst} & volume.keys():
                    volume[ip][int((last - e.ts) // STEP)] += size
        hosts = []
        for name, h in self.inv["hosts"].items():
            states = {t: self._history(ledger, name, t, times, now) for t in h["techniques"]}
            hosts.append({"name": name, "ip": h["ip"], "volume": [volume[h["ip"]][i] for i in range(len(times))],
                          "states": states})
        found = self.threads(since, now)
        knots = [{k: t[k] for k in ("id", "title", "severity", "start", "end", "canary", "escaped", "actor_name", "hosts",
                                    "source", "marks")} | {"count": len(t["alerts"])} for t in found]
        result = {"now": now, "step": STEP, "times": times, "hosts": hosts, "knots": knots, "cells": self.cells(now),
                  "source": self.source.label, "demo": self.settings.demo, "proof_ttl": self.settings.proof_ttl,
                  "techniques": self.inv["techniques"], "down": [e for e in ENGINES if self._down(ledger, e)]}
        self._cloth = (key, result)
        return result

    @staticmethod
    def _down(ledger: list[dict], engine: str) -> bool:
        last = [e["kind"] for e in ledger if e["kind"] in ("gap_start", "gap_end") and e["data"]["engine"] == engine]
        return bool(last) and last[-1] == "gap_start"

    def _history(self, ledger: list[dict], host: str, technique: str, times: list[float], now: float) -> str:
        """One letter per row. The state can only change at a ledger entry or when a proof runs out. A finished row with
        an outage anywhere in it is a hole; the newest row shows the present."""
        mine = [e for e in ledger if e["host"] in (None, host) and e["technique"] in (None, technique)]
        turns = {e["ts"] for e in mine}
        turns |= {e["ts"] + self.settings.proof_ttl for e in mine if e["kind"] == "canary_seen"}
        silent = {e["ts"] for e in mine if e["kind"] == "gap_start"}
        ordered, out, i, letter = sorted(turns), [], -1, None
        for t in reversed(times):
            hole, begin, t = letter == "d", t - STEP, min(t, now)
            j = i
            while j + 1 < len(ordered) and ordered[j + 1] < t:
                j += 1
                if ordered[j] in silent and ordered[j] >= begin and not hole:
                    hole = self._cell(mine, host, technique, ordered[j]).state == "down"
            if letter is None or j != i:
                letter, i = self._cell(mine, host, technique, t).state[0], j
            out.append("d" if hole and t < now else letter)
        return "".join(reversed(out))
