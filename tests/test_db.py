from naseej.model import Event


def ev(i="a", **kw):
    base = dict(id=i, ts=10.0, source="dev-pipeline", kind="alert", engine="suricata", dataset="alert",
                src="10.77.0.10", dst="10.77.0.20", name="x", raw={})
    return Event(**(base | kw))


def test_same_event_twice_is_stored_once(db):
    assert db.add_events([ev(), ev()]) == 1
    assert db.add_events([ev()]) == 0
    assert len(db.events()) == 1


def test_events_filter_by_time_host_and_kind(db):
    db.add_events([ev("a", ts=1), ev("b", ts=5, dst="10.77.0.21"), ev("c", ts=9, kind="zeek")])
    assert [e.id for e in db.events(since=2, until=8)] == ["b"]
    assert [e.id for e in db.events(host="10.77.0.21")] == ["b"]
    assert [e.id for e in db.events(kind="zeek")] == ["c"]


def test_ledger_round_trip(db):
    db.log("ruleset_change", ts=3, data={"hash": "x"})
    assert db.ledger()[0] | {"n": 0} == {"n": 0, "ts": 3, "kind": "ruleset_change", "host": None,
                                        "technique": None, "data": {"hash": "x"}}


def test_jobs_left_running_are_failed_on_restart(db):
    db.put("job", "j1", {"state": "running", "steps": []})
    db.fail_orphans()
    job = db.get("job", "j1")
    assert job["state"] == "failed" and "restarted" in job["error"]
