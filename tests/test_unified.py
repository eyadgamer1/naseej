"""The unified dashboard's routes: explanations, the recording inside the live app, caching and a fast tuning page."""
import sys
import threading
import time
from functools import cached_property
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import naseej
from naseej import api
from naseej.config import Settings
from naseej.db import DB
from naseej.model import Event
from naseej.replay import save
from naseej.service import Service


@pytest.fixture
def svc(db):
    return Service(Settings(), db, SimpleNamespace(label="dev-pipeline"), engine=None)


@pytest.fixture
def recording(tmp_path):
    db = DB(tmp_path / "rec-live.db")
    db.add_events([event("r1")])
    save(db, tmp_path / "rec", source="security-onion", steps=[{"at": 1500, "text": "Calm", "hash": "/"}], rules=[],
         settings={})
    db.close()
    return tmp_path / "rec"


def event(i, kind="alert"):
    return Event(id=i, ts=1000, source="dev-pipeline", kind=kind, engine="suricata", dataset=kind, src="10.77.0.10",
                 sport=1, dst="10.77.0.20", dport=80, proto="tcp", sid=1, name="x", severity=1, raw={})


def browser(app, **headers):
    return TestClient(app, base_url="http://127.0.0.1:8000", headers=headers)


def client(svc, tmp_path, **kw):
    kw.setdefault("recorded", tmp_path / "no-recording")
    return browser(api.create_app(svc, monitor=False, **kw), **{"X-Naseej": "1"})


def fake(monkeypatch, name, **functions):
    module = SimpleNamespace(**functions)
    monkeypatch.setitem(sys.modules, f"naseej.{name}", module)
    monkeypatch.setattr(naseej, name, module, raising=False)


def test_explain_uses_the_lookup_of_the_source_and_survives_its_failure(svc, db, tmp_path, monkeypatch):
    def explain(db, alert, *, now, lookup=None):
        return {"id": alert.id, "now": now, "rule": lookup("2001") if lookup else "no lookup"}
    fake(monkeypatch, "explain", explain=explain, rules=lambda db, *, now, lookup=None: [{"now": now, "has": bool(lookup)}])
    db.add_events([event("a1"), event("z1", "zeek")])
    c = client(svc, tmp_path)
    assert c.get("/api/explain/a1?now=5").json() == {"id": "a1", "now": 5, "rule": "no lookup"}
    assert c.get("/api/explain/nope").status_code == 404
    assert c.get("/api/explain/z1").status_code == 409
    assert c.get("/api/rules?now=7").json() == [{"now": 7, "has": False}]
    svc.source.detection = lambda public_id: {"publicId": public_id}
    assert c.get("/api/explain/a1").json()["rule"] == {"publicId": "2001"}

    def broken(public_id):
        raise RuntimeError("Elasticsearch is away")
    svc.source.detection = broken
    r = c.get("/api/explain/a1")
    assert r.status_code == 200 and r.json()["rule"] is None


def test_validations_and_health_come_from_their_modules(svc, tmp_path, monkeypatch):
    monkeypatch.setattr(svc, "validations", lambda limit: [{"limit": limit}], raising=False)
    fake(monkeypatch, "startup", report=lambda service: {"mode": "live"})
    c = client(svc, tmp_path)
    assert c.get("/api/validations").json() == [{"limit": 50}]
    assert c.get("/api/validations?limit=3").json() == [{"limit": 3}]
    assert c.get("/api/validations?limit=0").status_code == 422
    assert c.get("/api/health").json() == {"mode": "live"}


def test_the_recording_is_served_inside_the_live_app_and_cannot_be_changed(svc, db, recording, monkeypatch):
    fake(monkeypatch, "startup", report=lambda service: {"mode": "live"})
    before = db.version
    c = client(svc, recording.parent, recorded=recording)
    assert c.get("/api/replay").json() is None
    assert c.get("/recorded/api/replay").json()["steps"][0]["at"] == 1500
    cloth = c.get("/recorded/api/cloth").json()
    assert cloth["replay"] and cloth["source"] == "security-onion"
    assert c.get("/recorded/api/events?id=r1").json()[0]["id"] == "r1"
    assert c.get("/recorded/api/health").json() == {"mode": "recorded"}
    assert c.get("/recorded/api/stream?once=true").status_code == 200
    for write in (c.post("/recorded/api/canary", json={}), c.delete("/recorded/api/suppressions/x")):
        assert write.status_code == 409 and "replay" in write.json()["detail"]
    assert db.version == before and c.get("/recorded/api/nothing").status_code == 404


def test_the_guard_holds_for_the_recording(svc, recording):
    app = api.create_app(svc, monitor=False, recorded=recording)
    assert browser(app).get("/recorded/api/cloth", headers={"sec-fetch-site": "cross-site"}).status_code == 403
    assert browser(app).get("/api/cloth", headers={"sec-fetch-site": "cross-site"}).status_code == 403
    assert browser(app).post("/recorded/api/canary", json={}).status_code == 403
    assert TestClient(app, base_url="http://evil.example").get("/recorded/api/cloth").status_code == 400
    assert "script-src 'self'" in browser(app).get("/recorded/api/cloth").headers["content-security-policy"]


def test_a_missing_recording_is_a_sentence_and_a_replay_serves_itself(svc, tmp_path):
    r = client(svc, tmp_path).get("/recorded/api/cloth")
    assert r.status_code == 404 and r.json()["detail"].endswith(".")
    replay = {"steps": [{"at": 1500}], "rules": [], "source": "dev-pipeline"}
    c = client(svc, tmp_path, replay=replay)
    assert c.get("/recorded/api/replay").json() == replay


def test_pages_are_checked_again_and_assets_are_kept(svc, tmp_path, monkeypatch):
    dist = tmp_path / "frontend/dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html>page")
    (dist / "assets/app-abc123.js").write_text("1")
    monkeypatch.setattr(api, "ROOT", tmp_path)
    c = client(svc, tmp_path)
    assert c.get("/").headers["cache-control"] == "no-cache"
    assert c.get("/index.html").headers["cache-control"] == "no-cache"
    assert "immutable" in c.get("/assets/app-abc123.js").headers["cache-control"]
    assert "immutable" not in c.get("/assets/gone.js").headers.get("cache-control", "")
    for path in ("/api/nothing", "/api/nothing/at/all"):
        r = c.get(path)
        assert r.status_code == 404 and r.headers["content-type"] == "application/json"


def test_threads_are_built_once_per_database_version_and_minute(svc, db, tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(svc, "threads", lambda since, until: calls.append(1) or [])
    c = client(svc, tmp_path)
    monkeypatch.setattr(api.time, "time", lambda: 6000.0)
    c.get("/api/threads"), c.get("/api/threads")
    assert len(calls) == 1
    c.get("/api/threads?hours=3")
    db.add_events([event("a1")])
    c.get("/api/threads")
    monkeypatch.setattr(api.time, "time", lambda: 6060.0)
    c.get("/api/threads")
    assert len(calls) == 4


class Slow:
    """A library whose baseline takes as long as the test likes."""
    rules, scenarios = None, {}

    def __init__(self, fail=0):
        self.ready, self.fail, self.runs = threading.Event(), fail, 0

    @cached_property
    def baseline(self):
        self.runs += 1
        assert self.ready.wait(5)
        if self.fail:
            self.fail -= 1
            raise RuntimeError("Docker is not running")
        return {}


def until(client, ok):
    for _ in range(200):
        r = client.get("/api/tuning")
        if ok(r):
            return r
        time.sleep(0.01)
    raise AssertionError(r.text)


def test_the_tuning_page_answers_while_the_test_set_is_replayed_once(svc, tmp_path, monkeypatch):
    monkeypatch.setattr(api, "PREPARE_WAIT", 0.01)
    svc._library = lib = Slow()
    c = client(svc, tmp_path)
    assert lib.runs == 0  # nothing starts with the app
    for _ in range(3):
        got = c.get("/api/tuning").json()
        assert got["preparing"] is True and got["rules"] == [] and got["suppressions"] == []
    assert lib.runs == 1
    lib.ready.set()
    assert until(c, lambda r: not r.json()["preparing"]).json()["rules"] == []
    assert lib.runs == 1


def test_a_failed_preparation_is_told_once_and_tried_again(svc, tmp_path, monkeypatch):
    monkeypatch.setattr(api, "PREPARE_WAIT", 0.01)
    svc._library = lib = Slow(fail=1)
    c = client(svc, tmp_path)
    assert c.get("/api/tuning").json()["preparing"]
    lib.ready.set()
    r = until(c, lambda r: r.status_code != 200 or not r.json()["preparing"])
    assert r.status_code == 409 and "Docker" in r.json()["detail"]
    assert until(c, lambda r: r.status_code == 200 and not r.json()["preparing"])
    assert lib.runs == 2
