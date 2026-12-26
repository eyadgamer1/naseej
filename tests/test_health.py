from naseej.service import Health


def test_silence_becomes_a_gap_that_starts_at_the_last_heartbeat(db):
    h = Health(db, limit=30, now=99)
    h.seen("suricata", 100)
    h.down["zeek"] = True  # only Suricata is under test here
    h.check(120)
    assert db.ledger() == []
    h.check(131)
    h.check(140)
    [gap] = db.ledger()
    assert (gap["kind"], gap["ts"], gap["data"]["engine"]) == ("gap_start", 100, "suricata")
    h.seen("suricata", 200)
    h.check(220)
    assert [e["kind"] for e in db.ledger()] == ["gap_start", "gap_end"]


def test_engine_never_heard_from_becomes_a_gap(db):
    h = Health(db, limit=30, now=100)
    h.check(131)
    assert {e["data"]["engine"] for e in db.ledger()} == {"suricata", "zeek"}


def test_time_while_naseej_was_off_is_a_gap(db):
    h = Health(db, limit=30, now=100)
    h.seen("zeek", 100)
    later = Health(db, limit=30, now=5000)
    later.seen("zeek", 5001)
    kinds = [(e["kind"], e["ts"]) for e in db.ledger() if e["data"]["engine"] == "zeek"]
    assert kinds == [("gap_start", 100), ("gap_end", 5001)]


def test_open_gap_survives_a_restart_without_being_logged_twice(db):
    h = Health(db, limit=30, now=100)
    h.check(200)
    Health(db, limit=30, now=300).check(400)
    assert [e["kind"] for e in db.ledger()].count("gap_start") == 2  # one per engine


def test_an_engine_never_heard_from_is_not_reported_as_heard(db):
    h = Health(db, limit=30, now=100)
    h.seen("zeek", 100)
    assert h.heard == {"zeek": 100}
    assert Health(db, limit=30, now=110).heard == {"zeek": 100}
