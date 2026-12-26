"""The five stages of a validation, the list of past validations, and reading from Security Onion."""
import subprocess
from dataclasses import replace

import httpx
import pytest
from test_canary import Wire, alert
from test_elastic import SETTINGS, observe

from naseej import canary
from naseej.config import Settings
from naseej.elastic import ElasticSource
from naseej.model import Event
from naseej.service import Service


def record(flow, ts=None, i="z"):
    return Event(id=i, ts=ts or flow.start, source="dev-pipeline", kind="zeek", engine="zeek", dataset="conn",
                 src=flow.client[0], sport=flow.client[1], dst=flow.server[0], dport=flow.server[1], proto=flow.proto,
                 raw={})


def go(db, answer, **kw):
    stages = canary.new_stages()
    r = canary.run("client-01", "T1105", Wire(db, answer), db, Settings(canary_timeout=0.2), poll=0.05, stages=stages, **kw)
    return r, {s["key"]: s for s in stages}


def states(stages):
    return [s["state"] for s in stages.values()]


def test_all_five_stages_are_done_when_the_alert_arrives(db):
    _, s = go(db, lambda f: [record(f[0]), alert(f[0])])
    assert list(s) == ["preparing", "sent", "processing", "received", "confirmed"]
    assert states(s) == ["done"] * 5 and all(x["ts"] and x["detail"] for x in s.values())
    assert "Zeek recorded" in s["processing"]["detail"] and "9000003" in s["received"]["detail"]


def test_an_alert_before_any_record_also_proves_processing(db):
    _, s = go(db, lambda f: [alert(f[0])])
    assert "alert itself" in s["processing"]["detail"] and s["processing"]["ts"] == s["received"]["ts"]


def test_an_engine_that_did_not_report_is_named(db, monkeypatch):
    want = canary.expected("T1105")
    monkeypatch.setattr(canary, "expected", lambda t: want.model_copy(update={"zeek": ["Naseej::Beaconing"]}))
    _, s = go(db, lambda f: [alert(f[0])])
    assert s["confirmed"]["state"] == "done" and "Zeek did not report" in s["confirmed"]["detail"]


def test_a_lab_that_cannot_send_fails_the_sent_stage(db):
    def broken(flows):
        raise subprocess.TimeoutExpired(["ssh"], 300)
    r, s = go(db, broken)
    assert states(s) == ["done", "failed", "skipped", "skipped", "skipped"] and r["error"] == s["sent"]["detail"]
    assert [e["kind"] for e in db.ledger()] == ["canary_sent", "canary_error"]


def test_traffic_seen_without_an_alert(db):
    _, s = go(db, lambda f: [record(f[0])])
    assert states(s) == ["done", "done", "done", "failed", "skipped"]
    assert s["received"]["detail"] == ("No alert came within 0.2 seconds. Zeek recorded the traffic, but Suricata must raise "
                                       "this alert, and we do not know if Suricata saw it.")


def test_no_sensor_record_at_all(db):
    _, s = go(db, lambda f: [])
    assert states(s) == ["done", "done", "failed", "skipped", "skipped"]
    assert s["processing"]["detail"].startswith("No sensor record of our test event arrived.")


def test_a_skewed_clock_fails_confirmation(db):
    _, s = go(db, lambda f: [alert(f[0], ts=f[0].start - 900)])
    assert states(s) == ["done", "done", "done", "done", "failed"] and "clock" in s["confirmed"]["detail"]


def service(db, answer):
    return Service(Settings(canary_timeout=0.2), db, Wire(db, answer), None)


def finished(app, job):
    app.worker.shutdown(wait=True)
    return app.db.get("job", job["id"])


def test_a_canary_job_stores_its_stages_and_other_jobs_have_none(db):
    app = service(db, lambda f: [alert(f[0])])
    job = app.prove("client-01", "T1105")
    assert len(job["stages"]) == 5
    other = app.submit("preview", "p", lambda step: {})
    assert [s["state"] for s in finished(app, job)["stages"]] == ["done"] * 5
    assert "stages" not in other


def test_an_unexpected_failure_leaves_no_stage_running(db):
    def bug(flows):
        raise KeyError("boom")
    app = service(db, bug)
    job = finished(app, app.prove("client-01", "T1105"))
    assert [s["state"] for s in job["stages"]] == ["done", "failed", "skipped", "skipped", "skipped"]
    [v] = app.validations(10)
    assert v["result"] == "error" and v["error"] == "Naseej stopped before the result was known."


def test_a_restart_leaves_no_stage_running(db, monkeypatch):
    stages = canary.new_stages()
    canary.mark(stages, "preparing", "done")
    canary.mark(stages, "sent", "running")
    db.put("job", "j", {"id": "j", "kind": "canary", "state": "running", "stages": stages})
    app = service(db, lambda f: [])
    monkeypatch.setattr("naseej.service.threading.Thread.start", lambda self: None)
    monkeypatch.setattr(app, "_apply", lambda: None)
    app.start()
    app.stop()
    job = db.get("job", "j")
    assert job["state"] == "failed"
    assert [s["state"] for s in job["stages"]] == ["done", "failed", "skipped", "skipped", "skipped"]


def test_validations_list_newest_first_and_running_only_with_a_live_job(db):
    def log(run, ts, kind=None, **data):
        db.log("canary_sent", ts=ts, host="client-01", technique="T1105", data={"run": run, "end": 10, "source": "security-onion"})
        if kind:
            db.log(kind, ts=ts + 1, host="client-01", technique="T1105", data={"run": run} | data)
    log("seen", 1, "canary_seen", latency=2.5, engines=["suricata"], events=["a"], sids=[1])
    log("missed", 2, "canary_missed")
    log("error", 3, "canary_error", error="no wire")
    log("dead", 4)
    log("live", 5)
    db.put("job", "j", {"state": "running", "run": "live"})
    app = service(db, lambda f: [])
    got = app.validations(10)
    assert [(v["run"], v["result"]) for v in got] == [
        ("live", "running"), ("dead", "error"), ("error", "error"), ("missed", "missed"), ("seen", "seen")]
    assert got[-1] == {"run": "seen", "host": "client-01", "technique": "T1105",
                       "name": app.inv["techniques"]["T1105"]["name"], "sent": 1, "result": "seen", "latency": 2.5, "received": 12.5,
                       "engines": ["suricata"], "events": ["a"], "error": None, "source": "security-onion"}
    assert got[2]["error"] == "no wire" and len(app.validations(2)) == 2


def onion(db, handler):
    return ElasticSource(db, SETTINGS, None, transport=httpx.MockTransport(handler))


def test_detection_is_one_read_only_search_by_public_id(db):
    asked = []

    def answer(request):
        asked.append((request.url.path, request.content, request.extensions["timeout"]["read"]))
        return httpx.Response(200, json={"hits": {"hits": [{"_source": {"so_detection": {"publicId": "2100498"}}}]}})
    assert onion(db, answer).detection("2100498") == {"publicId": "2100498"}
    [(path, body, timeout)] = asked
    assert path == "/so-detection/_search" and b"so_detection.publicId" in body and timeout == 5


def test_detection_of_an_unknown_or_malformed_id_is_none(db):
    s = onion(db, lambda r: httpx.Response(200, json={"hits": {"hits": []}}))
    assert s.detection("1") is None
    s = onion(db, lambda r: pytest.fail("a bad id was sent"))
    assert s.detection("1 OR *") is None and s.detection("Naseej::Beaconing") is None


@pytest.mark.parametrize("failure", [httpx.ConnectError("refused"), httpx.Response(500, text="x"),
                                     httpx.Response(200, text="<html>")])
def test_detection_failure_is_a_runtime_error(db, failure):
    def answer(request):
        if isinstance(failure, Exception):
            raise failure
        return failure
    with pytest.raises(RuntimeError, match="Security Onion"):
        onion(db, answer).detection("1")


def test_a_short_loss_of_connection_does_not_end_a_run(db, tmp_path, monkeypatch):
    monkeypatch.setattr("naseej.elastic.DATA", tmp_path)
    monkeypatch.setattr("naseej.elastic.LATE", 0)
    poll, calls = ElasticSource.poll, []

    def flaky(self):
        calls.append(1)
        if len(calls) == 1:
            raise httpx.ConnectError("refused")
        return poll(self)
    monkeypatch.setattr(ElasticSource, "poll", flaky)
    monkeypatch.setattr("test_elastic.SETTINGS", replace(SETTINGS, canary_timeout=5))
    assert observe(db, tmp_path, start=-1)[1]


def test_a_lasting_loss_of_connection_is_said_in_words(db, tmp_path, monkeypatch):
    monkeypatch.setattr("naseej.elastic.DATA", tmp_path)

    def down(self):
        raise httpx.ConnectError("refused")
    monkeypatch.setattr(ElasticSource, "poll", down)
    with pytest.raises(RuntimeError, match="could not read Security Onion"):
        observe(db, tmp_path, start=-1)
