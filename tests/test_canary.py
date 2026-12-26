"""Canaries: rewriting, exact matching against our own ledger, and what counts as seen."""
import pytest

from naseej import canary
from naseej.config import Settings
from naseej.model import Event

NOW = 1_800_000_000.0


class Wire:
    """A source whose sensor answers with whatever the test chooses."""
    label = "dev-pipeline"

    def __init__(self, db, answer):
        self.db, self.answer, self.sent = db, answer, []

    def wire(self, flows, run_id):
        self.sent.append(flows)
        self.db.add_events(self.answer(flows))


def alert(flow, sid=9000003, engine="suricata", name="x", ts=None, i="a"):
    return Event(id=i, ts=ts or flow.start, source="dev-pipeline", kind="alert", engine=engine, dataset="alert",
                 src=flow.client[0], sport=flow.client[1], dst=flow.server[0], dport=flow.server[1], proto=flow.proto,
                 sid=sid, name=name, raw={})


def go(db, answer, host="client-01", tech="T1105", **kw):
    return canary.run(host, tech, Wire(db, answer), db, Settings(canary_timeout=0.3), poll=0.05, **kw)


def kinds(db):
    return [e["kind"] for e in db.ledger()]


def test_seen_only_when_the_expected_alert_arrives(db):
    r = go(db, lambda f: [alert(f[0])])
    assert r["seen"] and kinds(db) == ["canary_sent", "canary_seen"]
    assert db.ledger()[1]["data"]["engines"] == ["suricata"]


def test_silence_is_recorded_as_missed(db):
    assert not go(db, lambda f: [])["seen"]
    assert kinds(db) == ["canary_sent", "canary_missed"]


def test_another_signature_does_not_count(db):
    assert not go(db, lambda f: [alert(f[0], sid=1)])["seen"]


def test_same_alert_from_other_traffic_does_not_count(db):
    def other(flows):
        a = alert(flows[0])
        return [a.model_copy(update={"sport": a.sport - 5000})]
    assert not go(db, other)["seen"]


def test_canary_flows_use_the_host_under_test_and_lab_addresses_only(db):
    w = Wire(db, lambda f: [])
    canary.run("files-01", "T1105", w, db, Settings(canary_timeout=0.1), poll=0.05)
    assert {f.client[0] for f in w.sent[0]} == {"10.77.0.23"}
    assert all(f.server[0].startswith("10.77.0.") for f in w.sent[0])


def test_technique_that_does_not_apply_is_refused(db):
    with pytest.raises(ValueError, match="does not apply"):
        go(db, lambda f: [], host="dns-01", tech="T1110")


def test_failure_to_send_is_an_error_not_a_miss(db):
    def broken(flows):
        raise RuntimeError("no wire")
    r = go(db, broken)
    assert r["error"] == "no wire" and kinds(db) == ["canary_sent", "canary_error"]


def test_label_matches_exact_flow_and_window_only(db):
    r = go(db, lambda f: [alert(f[0])])
    mine = db.events()[0]
    labels = canary.Labels(db.ledger(), tolerance=5)
    assert labels.run_of(mine) == r["run"]
    copies = [mine.model_copy(update=u) for u in (
        {"sport": mine.sport + 100}, {"src": "10.77.0.99"}, {"ts": mine.ts + 3600}, {"ts": mine.ts - 60},
        {"dport": mine.dport + 1})]
    assert [labels.run_of(c) for c in copies] == [None] * 5


def test_detection_with_a_skewed_clock_is_named_as_such(db):
    r = go(db, lambda f: [alert(f[0], ts=f[0].start - 900)])
    assert not r["seen"] and "clock" in r["error"]
    assert kinds(db)[-1] == "canary_error"
