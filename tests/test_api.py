"""The HTTP surface: who may call it, what it refuses, and hostile content."""
import os
import time

import pytest
from fastapi.testclient import TestClient

from naseej.api import create_app
from naseej.config import Settings
from naseej.model import Event
from naseej.proof import state_at
from naseej.regret import Scope
from naseej.service import STEP, Health, Refused, Service


class Source:
    label = "dev-pipeline"

    def __init__(self):
        self.lines, self.sent, self.answer = None, [], lambda flows: []

    def wire(self, flows, run_id):
        self.sent.append(run_id)
        self.db.add_events(self.answer(flows))

    def poll(self): return 0
    def ruleset(self): return "r1"
    def restarts(self): return {}

    def apply_tuning(self, lines):
        self.lines = lines


@pytest.fixture
def svc(db):
    source = Source()
    source.db = db
    return Service(Settings(canary_timeout=0.2), db, source, engine=None)


@pytest.fixture
def client(svc):
    return TestClient(create_app(svc, monitor=False), base_url="http://127.0.0.1:8000", headers={"X-Naseej": "1"})


def finish(client, job):
    for _ in range(100):
        got = client.get(f"/api/jobs/{job['id']}").json()
        if got["state"] != "running":
            return got
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def alert(i="a1", **kw):
    base = dict(id=i, ts=time.time() - 60, source="dev-pipeline", kind="alert", engine="suricata", dataset="alert",
                src="10.77.0.10", sport=1, dst="10.77.0.20", dport=80, proto="tcp", sid=1, name="x", severity=1, raw={})
    return Event(**(base | kw))


def test_foreign_host_header_is_refused(svc):
    evil = TestClient(create_app(svc, monitor=False), base_url="http://evil.example")
    assert evil.get("/api/cloth").status_code == 400


def test_changes_need_our_own_header(svc):
    other_site = TestClient(create_app(svc, monitor=False), base_url="http://127.0.0.1:8000")
    assert other_site.post("/api/canary", json={"host": "web-01", "technique": "T1046"}).status_code == 403


def test_cloth_starts_untested_everywhere(client):
    c = client.get("/api/cloth?hours=1").json()
    assert {x["state"] for x in c["cells"]} == {"untested"}
    assert len(c["times"]) == 12 and c["times"][0] > c["times"][-1]
    assert all(set(s) == {"u"} for h in c["hosts"] for s in h["states"].values())
    assert c["source"] == "dev-pipeline"


def test_cloth_history_equals_the_state_function_at_every_row(svc, db):
    now = time.time()
    svc.settings.proof_ttl = 3000
    seen = {"sids": [9000002], "engines": ["suricata"], "events": []}
    db.log("canary_seen", ts=now - 9000, host="web-01", technique="T1190", data=seen)
    db.log("gap_start", ts=now - 5000, data={"engine": "suricata"})
    db.log("gap_end", ts=now - 4000, data={"engine": "suricata"})
    db.log("canary_seen", ts=now - 3500, host="web-01", technique="T1190", data=seen)
    db.log("ruleset_change", ts=now - 1000)
    db.log("canary_missed", ts=now - 500, host="web-01", technique="T1190")
    c = svc.cloth(4, now)
    got = next(h for h in c["hosts"] if h["name"] == "web-01")["states"]["T1190"]
    # A finished row that contains any part of the outage is a hole; the newest row shows the present.
    want = "".join("d" if t < now and t - STEP < now - 4000 and t > now - 5000 else state_at(
        db.ledger(), "web-01", "T1190", min(t, now), ["suricata"], 3000, "10.77.0.20").state[0] for t in c["times"])
    assert got == want
    assert set(got) == set("upsdb") and len(got) == 4 * 3600 / STEP


def test_canary_job_reports_steps_and_blind_result(client):
    job = client.post("/api/canary", json={"host": "web-01", "technique": "T1190"}).json()
    done = finish(client, job)
    assert done["state"] == "done" and done["result"]["seen"] is False and len(done["steps"]) == 2
    cell = next(x for x in client.get("/api/cloth?hours=1").json()["cells"]
                if (x["host"], x["technique"]) == ("web-01", "T1190"))
    assert cell["state"] == "blind" and "would be missed" in cell["sentence"]


def test_proving_through_a_dead_sensor_is_refused_with_advice(client, db):
    db.log("gap_start", data={"engine": "suricata"})
    r = client.post("/api/canary", json={"host": "web-01", "technique": "T1190"})
    assert r.status_code == 409 and "Bring the sensor back" in r.json()["detail"]


@pytest.mark.parametrize("path,body", [
    ("/api/canary", {"host": "nope", "technique": "T1190"}), ("/api/sim", {"scenario": "../../etc/passwd"}),
    ("/api/fray", {"alert": "missing"}), ("/api/suppressions", {"preview": "none", "owner": "a", "reason": "bbbbb", "days": 3}),
])
def test_nonsense_requests_are_refused_in_plain_words(client, path, body):
    r = client.post(path, json=body)
    assert r.status_code == 409 and r.json()["detail"].endswith((".", "again."))


@pytest.mark.parametrize("body", [
    {"sid": 1, "track": "by_src", "ip": "10.77.0.20\nsuppress gen_id 1, sig_id 2"}, {"sid": "x"}, {"sid": 1, "extra": 1}])
def test_injection_into_tuning_lines_is_refused(client, body):
    assert client.post("/api/preview", json=body).status_code == 422


def test_hostile_strings_come_back_as_json_text_only(client, db):
    evil = "<img src=x onerror=alert(1)>\u202e\x00"
    db.add_events([alert(name=evil, raw={"http": {"hostname": evil}})])
    r = client.get("/api/threads?hours=1")
    assert r.headers["content-type"].startswith("application/json")
    assert r.json()[0]["title"] == evil
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "script-src 'self'" in r.headers["content-security-policy"]


def save_preview(db, **kw):
    p = {"id": "p1", "ruleset": "r1", "scope": {"sid": 9000002}, "words": "w", "line": "suppress gen_id 1, sig_id 9000002",
         "rule": "R", "hides": []} | kw
    db.put("preview", "p1", p)


def test_suppression_needs_owner_reason_and_expiry(client, db):
    save_preview(db)
    ok = {"preview": "p1", "owner": "Eyad", "reason": "Known scanner", "days": 7}
    for bad in ({"owner": ""}, {"reason": ""}, {"days": 0}, {"days": 4000}):
        assert client.post("/api/suppressions", json=ok | bad).status_code == 422
    assert client.post("/api/suppressions", json=ok).status_code == 200


def test_suppression_loosens_the_cloth_and_can_be_undone(client, svc, db):
    save_preview(db)
    db.log("canary_seen", ts=time.time() - 9, host="web-01", technique="T1190",
           data={"sids": [9000002], "engines": ["suricata"], "events": []})
    s = client.post("/api/suppressions", json={"preview": "p1", "owner": "E", "reason": "test it", "days": 7}).json()
    assert svc.source.lines == ["suppress gen_id 1, sig_id 9000002"]
    cell = next(x for x in svc.cells(time.time()) if (x["host"], x["technique"]) == ("web-01", "T1190"))
    assert cell["state"] == "stale" and "suppression" in cell["reason"]
    client.delete(f"/api/suppressions/{s['id']}")
    assert svc.source.lines == []
    # Undoing it does not bring proof back by itself: only a new test does.
    assert next(x for x in svc.cells(time.time()) if x["technique"] == "T1190")["state"] == "stale"


def test_preview_from_before_a_rule_change_cannot_be_saved(client, db):
    save_preview(db, ruleset="older")
    r = client.post("/api/suppressions", json={"preview": "p1", "owner": "E", "reason": "test it", "days": 7})
    assert r.status_code == 409 and "Run the preview again" in r.json()["detail"]


def test_rule_change_and_restart_are_noticed_and_expired_suppressions_end(svc, db):
    svc._watch()
    svc.source.ruleset = lambda: "r2"
    svc.source.restarts = lambda: {"zeek": "2"}
    db.put("kv", "watch", {"rules": "r1", "started": {"zeek": "1"}})
    db.put("suppression", "s1", {"id": "s1", "active": True, "expires": 1, "line": "x", "scope": {"sid": 1},
                                 "words": "w", "hides": []})
    svc._retest = lambda s: None
    svc._watch()
    assert sorted(e["kind"] for e in db.ledger()) == ["ruleset_change", "sensor_restart", "suppression_removed"]
    assert db.get("suppression", "s1")["ended_why"] == "expired"


def test_stream_announces_changes(client, svc, db):
    with client.stream("GET", "/api/stream?once=1") as r:
        assert r.headers["content-type"].startswith("text/event-stream")
        assert '"version"' in "".join(r.iter_text())


def test_a_knot_is_tied_to_the_strand_it_concerns(svc, db):
    now = time.time()
    db.add_events([
        alert("k1", ts=now - 30, sid=9000001, src="10.77.0.10", dst="10.77.0.21"),  # SSH guessing on ssh-01
        alert("k2", ts=now - 20, sid=9000002, src="10.77.0.10", dst="10.77.0.20"),  # web injection on web-01
        alert("k3", ts=now - 10, sid=2000000, src="10.77.0.10", dst="10.77.0.20"),  # unknown rule, same host
        alert("k4", ts=now - 5, sid=2000000, src="10.77.0.10", dst="10.77.0.22"),   # unknown rule only, on dns-01
    ])
    [knot] = svc.cloth(1, now)["knots"]
    marks = {(m["host"], m["technique"]): m["count"] for m in knot["marks"]}
    assert marks == {("ssh-01", "T1110"): 1, ("web-01", "T1190"): 1, ("dns-01", None): 1}


def test_schedule_tests_the_cell_that_waited_longest(svc, db, monkeypatch):
    asked = []
    monkeypatch.setattr(svc, "prove", lambda host, technique: asked.append((host, technique)))
    now = time.time()
    cells = [(c["host"], c["technique"]) for c in svc.cells(now)]
    for age, (host, technique) in enumerate(reversed(cells)):
        db.log("canary_sent", ts=now - svc.settings.canary_every - 5000 + age, host=host, technique=technique,
               data={"start": 0, "end": 0, "flows": []})
    svc._test_due()
    assert asked == [cells[-1]]
    db.log("canary_sent", ts=now - 5, host=cells[-1][0], technique=cells[-1][1], data={"start": 0, "end": 0, "flows": []})
    svc._test_due()
    assert len(asked) == 1  # too soon for the next one


def test_schedule_waits_while_a_sensor_is_silent_or_a_job_runs(svc, db, monkeypatch):
    asked = []
    monkeypatch.setattr(svc, "prove", lambda *a: asked.append(a))
    db.put("job", "j", {"id": "j", "state": "running"})
    svc._test_due()
    db.put("job", "j", {"id": "j", "state": "done"})
    for engine in ("suricata", "zeek"):
        db.log("gap_start", ts=time.time() - 9, data={"engine": engine, "why": "silent"})
    svc._test_due()
    assert asked == []
    db.log("gap_end", ts=time.time() - 1, data={"engine": "suricata"})
    svc._test_due()
    assert len(asked) == 1 and "suricata" in svc.inv["techniques"][asked[0][1]]["engines"]


def test_tuning_says_what_to_do_when_the_test_set_cannot_be_replayed(client, svc):
    class Broken:
        rules = None
        scenarios = {}

        @property
        def baseline(self):
            raise RuntimeError("docker inspect failed")
    svc._library = Broken()
    r = client.get("/api/tuning")
    assert r.status_code == 409 and "Start Docker Desktop" in r.json()["detail"]


def test_a_failing_source_ends_in_a_gap_not_in_a_healthy_sensor(svc, db):
    def broken():
        raise RuntimeError("Elasticsearch is away")
    svc.health = Health(db, limit=30, now=time.time() - 100)
    svc.source.poll = broken
    with pytest.raises(RuntimeError):
        svc._poll()
    assert {e["kind"] for e in db.ledger()} == {"gap_start"}


def test_a_test_packet_from_the_future_does_not_count_as_a_sign_of_life(svc, db):
    now = time.time()
    svc.health = Health(db, limit=30, now=now - 100)
    db.add_events([alert("hb", ts=now + 3600, src="10.77.0.251", dst="10.77.0.252", dport=47999, sid=9000099)])
    svc._poll()
    assert svc.health.down == {"suricata": True, "zeek": True}


def test_a_flood_of_connections_does_not_push_an_alert_out(svc, db, monkeypatch):
    now = time.time()
    db.add_events([alert("a1", ts=now - 60)] + [
        alert(f"c{i}", ts=now - 5, kind="zeek", engine="zeek", dataset="conn", sid=None) for i in range(9)])
    real = db.events
    monkeypatch.setattr(db, "events", lambda *a, **k: real(*a, **{"limit": 5} | k))
    assert [t["alerts"] for t in svc.threads(now - 3600, now)] == [["a1"]]


def test_an_outage_inside_one_row_leaves_a_hole(svc, db):
    now = (int(time.time()) // STEP) * STEP + 10.0
    for engine in ("suricata", "zeek"):
        db.log("gap_start", ts=now - 2 * STEP + 20, data={"engine": engine})
        db.log("gap_end", ts=now - 2 * STEP + 90, data={"engine": engine})
    web = next(h for h in svc.cloth(1, now)["hosts"] if h["name"] == "web-01")["states"]["T1190"]
    assert web == "uud" + "u" * 9


def test_two_moments_of_a_replay_are_never_mixed_up(svc, db):
    db.log("canary_seen", ts=1002.0, host="web-01", technique="T1190",
           data={"sids": [9000002], "engines": ["suricata"], "events": []})

    def state(now):
        return next(c["state"] for c in svc.cloth(1, now)["cells"] if (c["host"], c["technique"]) == ("web-01", "T1190"))
    assert [state(1001.0), state(1003.0), state(1001.5)] == ["untested", "proven", "untested"]


def test_a_proven_place_names_the_address_that_is_silenced(svc, db):
    now = time.time()
    db.log("suppression_added", ts=now - 20, data={"id": "s", "sid": 9000002, "track": "by_src", "ip": "10.77.0.5"})
    db.log("canary_seen", ts=now - 9, host="web-01", technique="T1190",
           data={"sids": [9000002], "engines": ["suricata"], "events": []})

    def sentence(t):
        return next(c["sentence"] for c in svc.cells(t) if (c["host"], c["technique"]) == ("web-01", "T1190"))
    assert "except from 10.77.0.5" in sentence(now)
    db.log("suppression_removed", ts=now + 1, data={"id": "s", "why": "undone"})
    assert "except" not in sentence(now + 2)


def test_rules_changed_since_the_export_block_a_preview_and_mark_the_retest(svc, db, monkeypatch, tmp_path):
    exported = tmp_path / "security-onion.rules"
    exported.write_text("")
    os.utime(exported, (time.time() - 60, time.time() - 60))
    monkeypatch.setattr("naseej.service.rules_path", lambda: exported)
    svc.source.label = "security-onion"
    db.put("suppression", "s1", {"id": "s1", "active": True, "expires": time.time() + 99, "line": "x", "scope": {"sid": 1},
                                 "words": "w", "hides": [], "retest": {"ts": 1, "worse": []}})
    db.put("kv", "watch", {"rules": "r0", "started": {}})
    svc._watch()
    assert "deploy.py rules" in db.get("suppression", "s1")["retest"]["error"]
    with pytest.raises(Refused, match="deploy.py rules"):
        svc.preview(Scope(sid=5))
    # A fresh export is enough: the waiting retest then runs by itself, once.
    monkeypatch.setattr("naseej.regret.preview", lambda *a: {"hides": []})
    os.utime(exported, (time.time() + 1, time.time() + 1))
    for _ in range(2):
        svc._watch()
        while any(j["state"] == "running" for j in db.all("job")):
            time.sleep(0.02)
    assert db.get("suppression", "s1")["retest"]["error"] is None
    assert len([j for j in db.all("job") if j["kind"] == "retest"]) == 1


def test_what_a_person_must_still_change_in_security_onion_stays_on_the_page(svc, db):
    svc.source.apply_tuning = lambda lines: f"Make it match: {lines}"
    db.put("suppression", "s1", {"id": "s1", "active": True, "expires": 1, "line": "x", "scope": {"sid": 1},
                                 "words": "w", "hides": []})
    svc._watch()
    assert db.get("kv", "manual") == {"text": "Make it match: []"}


def test_another_website_cannot_make_the_server_work(client):
    assert client.get("/api/lab", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert client.get("/api/lab", headers={"Sec-Fetch-Site": "same-origin"}).status_code == 200


def test_a_restart_inside_a_recorded_gap_is_not_recorded_again(svc, db):
    db.log("gap_start", ts=100.0, data={"engine": "zeek"})
    db.log("gap_end", ts=200.0, data={"engine": "zeek"})
    for ts, entries in (("150.0", 2), ("250.0", 3)):
        db.put("kv", "watch", {"rules": "r1", "started": {"zeek": "1"}})
        svc.source.restarts = lambda ts=ts: {"zeek": ts}
        svc._watch()
        assert len(db.ledger()) == entries


def test_a_fray_result_is_found_from_any_alert_of_the_same_rule_and_run(client, db):
    db.add_events([alert("a1"), alert("a2"), alert("other", name="y"), alert("later")])
    run = {"technique": "T1190", "source_host": "attacker", "target_host": "web-01"}
    db.put("run", "r1", run | {"id": "r1", "pcap": "r1.pcap", "alerts": ["a1", "a2", "other"]})
    db.put("run", "r2", run | {"id": "r2", "pcap": "r2.pcap", "alerts": ["later"]})
    db.put("fray", "a1", {"alert": "a1", "signature": "x", "held": 8})
    got = {i: client.get(f"/api/fray/{i}").json() for i in ("a1", "a2", "other", "later", "none")}
    assert got["a1"]["held"] == got["a2"]["held"] == 8
    assert got["other"] is got["later"] is got["none"] is None


def test_a_failed_draft_keeps_the_score_and_the_gap(svc, db, monkeypatch):
    db.add_events([alert("a1")])
    monkeypatch.setattr(svc, "_capture_of", lambda a: ("r1.pcap", "T1190", "web-01"))
    gone = {"id": "v", "applies": True, "held": False}
    monkeypatch.setattr("naseej.fray.test_alert", lambda *a: {"alert": "a1", "variations": [gone], "escaped": ["v"], "total": 9})

    def broken(*_):
        raise RuntimeError("no memory")
    monkeypatch.setattr("naseej.regret.try_candidate", broken)
    job = svc.fray("a1")
    while db.get("job", job["id"])["state"] == "running":
        time.sleep(0.02)
    assert db.get("job", job["id"])["state"] == "failed" and db.get("fray", "a1")["total"] == 9
    assert [e["data"]["held"] for e in db.ledger() if e["kind"] == "fray_gap"] == [8]
