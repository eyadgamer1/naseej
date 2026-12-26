import json

import pytest
from fastapi.testclient import TestClient
from naseej.api import create_app
from naseej.db import DB
from naseej.replay import load, save


@pytest.fixture
def recording(tmp_path):
    db = DB(tmp_path / "live.db")
    db.log("canary_seen", ts=1000, host="web-01", technique="T1190",
           data={"run": "canary-1", "source": "dev-pipeline", "sids": [9000002], "engines": ["suricata"], "events": []})
    db.log("gap_start", ts=2000, data={"engine": "suricata", "why": "Test packets stopped arriving."})
    steps = [{"at": 1500, "text": "Calm", "hash": "/"}, {"at": 2500, "text": "Silent", "hash": "/"}]
    save(db, tmp_path / "rec", source="dev-pipeline", steps=steps, rules=[], settings={"proof_ttl": 86400})
    return tmp_path / "rec"


def client(recording):
    service, rec = load(recording)
    return TestClient(create_app(service, monitor=False, replay=rec), base_url="http://127.0.0.1"), rec


def state(c, now=None):
    d = c.get("/api/cloth", params={"now": now} if now else {}).json()
    return d["replay"], next(x["state"] for x in d["cells"] if (x["host"], x["technique"]) == ("web-01", "T1190"))


def test_each_step_shows_the_state_of_its_own_moment(recording):
    c, rec = client(recording)
    assert state(c) == (True, "proven")  # without a time it opens on the first step, not on today
    assert state(c, rec["steps"][1]["at"])[1] == "down"


def test_a_replay_needs_no_engine_and_changes_nothing(recording):
    before = (recording / "naseej.db").read_bytes()
    c, _ = client(recording)
    assert c.get("/api/tuning").json()["rules"] == []
    r = c.post("/api/canary", json={"host": "web-01", "technique": "T1190"}, headers={"X-Naseej": "1"})
    assert r.status_code == 409 and "replay" in r.json()["detail"]
    assert (recording / "naseej.db").read_bytes() == before


def test_a_replay_keeps_its_source_label(recording):
    c, _ = client(recording)
    assert c.get("/api/cloth").json()["source"] == "dev-pipeline"
    assert json.loads((recording / "recording.json").read_text())["source"] == "dev-pipeline"
