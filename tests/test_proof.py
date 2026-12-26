"""Every way a cell can change state, and the ways it must not."""
import pytest

from naseej.proof import state_at

H, T = "ssh-01", "T1110"
ENGINES = ["suricata", "zeek"]
TTL = 1000


def seen(ts, host=H, tech=T, sids=(2001219,), engines=("suricata", "zeek")):
    return {"ts": ts, "kind": "canary_seen", "host": host, "technique": tech,
            "data": {"sids": list(sids), "engines": list(engines)}}


def e(ts, kind, host=None, tech=None, **data):
    return {"ts": ts, "kind": kind, "host": host, "technique": tech, "data": data}


def cell(ledger, t):
    return state_at(ledger, H, T, t, ENGINES, TTL, ip="10.77.0.21")


def test_never_tested_is_untested():
    assert cell([], 10).state == "untested"


def test_seen_canary_proves():
    c = cell([seen(100)], 200)
    assert (c.state, c.proven_at) == ("proven", 100)


def test_future_entries_do_not_count():
    assert cell([seen(100)], 50).state == "untested"


def test_canary_for_another_host_or_technique_does_not_prove():
    assert cell([seen(100, host="web-01"), seen(100, tech="T1046")], 200).state == "untested"


def test_age_makes_proof_stale():
    c = cell([seen(100)], 1101)
    assert (c.state, c.since) == ("stale", 1100)
    assert "older than" in c.reason


@pytest.mark.parametrize("change,word", [
    (e(150, "ruleset_change"), "rules"),
    (e(150, "sensor_restart", engine="zeek"), "restarted"),
    (e(150, "suppression_added", sid=2001219, track="by_dst", ip="10.77.0.0/24", id="s1"), "suppression"),
    (e(150, "suppression_added", sid=2001219, track=None, ip=None, id="s1"), "suppression"),
    (e(150, "fray_gap", H, T, held=5, total=9), "5 of 9"),
])
def test_changes_remove_proof_even_when_it_is_fresh(change, word):
    c = cell([seen(100), change], 160)
    assert (c.state, c.since) == ("stale", 150)
    assert word in c.reason


@pytest.mark.parametrize("change", [
    e(150, "suppression_added", sid=999, track=None, ip=None, id="s1"),
    e(150, "suppression_added", sid=2001219, track="by_dst", ip="10.77.0.99", id="s1"),
    e(150, "sensor_restart", engine="other"),
    e(150, "fray_gap", "web-01", T, held=1, total=9),
])
def test_unrelated_changes_leave_proof_alone(change):
    assert cell([seen(100), change], 160).state == "proven"


def test_new_canary_restores_proof_after_a_change():
    assert cell([seen(100), e(150, "ruleset_change"), seen(170)], 180).state == "proven"


def test_missed_canary_is_blind_until_one_is_seen():
    missed = e(200, "canary_missed", H, T)
    assert cell([seen(100), missed], 210).state == "blind"
    assert cell([seen(100), missed, seen(300)], 310).state == "proven"


GAP_BOTH = [e(150, "gap_start", engine="suricata"), e(151, "gap_start", engine="zeek")]


def test_stopped_sensor_is_down_then_leaves_stale_proof():
    ledger = [seen(100), *GAP_BOTH, e(180, "gap_end", engine="suricata"), e(181, "gap_end", engine="zeek")]
    assert cell(ledger, 160).state == "down"
    assert cell(ledger, 190).state == "stale"


def test_losing_one_of_two_detectors_costs_the_proof_but_is_not_down():
    ledger = [seen(100), GAP_BOTH[0]]
    c = cell(ledger, 160)
    assert (c.state, c.since) == ("stale", 150)
    assert "Suricata" in c.reason
    assert cell([*ledger, seen(170, engines=["zeek"])], 175).state == "proven"


def test_gap_in_an_engine_that_did_not_supply_the_proof_is_ignored():
    assert cell([seen(100, engines=["suricata"]), GAP_BOTH[1]], 160).state == "proven"


def test_only_detector_down_means_down():
    c = state_at([seen(100), GAP_BOTH[0]], H, T, 160, ["suricata"], TTL, ip="10.77.0.21")
    assert c.state == "down" and "Suricata" in c.reason


def test_down_wins_over_untested_and_blind():
    assert cell(GAP_BOTH, 160).state == "down"
    assert cell([e(100, "canary_missed", H, T), *GAP_BOTH], 160).state == "down"


def test_ledger_order_does_not_matter():
    ledger = [e(150, "ruleset_change"), seen(100)]
    assert cell(ledger, 160).state == "stale"


def test_canary_that_could_not_run_changes_nothing():
    assert cell([seen(100), e(150, "canary_error", H, T, error="no wire")], 160).state == "proven"


def sent_and_seen(sent, at):
    """A test that left at one time and whose alert was noticed later."""
    return [e(sent, "canary_sent", H, T, run="r1"), seen(at) | {"data": seen(at)["data"] | {"run": "r1"}}]


@pytest.mark.parametrize("gap", [90, 110])
def test_a_sensor_that_stops_around_the_proof_takes_it_away(gap):
    # A gap starts at the last heartbeat, which can lie before the proof although the sensor stopped after it.
    ledger = [*sent_and_seen(100, 120), e(gap, "gap_start", engine="zeek")]
    assert cell(ledger, 150).state == "stale" and "Zeek" in cell(ledger, 150).reason
    ledger += [e(gap, "gap_start", engine="suricata")]
    assert cell(ledger, 150).state == "down"
    ledger += [e(200, "gap_end", engine="zeek"), e(200, "gap_end", engine="suricata")]
    assert cell(ledger, 250).state == "stale"


@pytest.mark.parametrize("change", [e(110, "ruleset_change"), e(110, "sensor_restart", engine="zeek"),
                                    e(110, "suppression_added", sid=2001219, track=None, ip=None, id="s1")])
def test_a_change_while_the_test_was_on_its_way_takes_the_proof_away(change):
    ledger = [*sent_and_seen(100, 120), change]
    assert cell(ledger, 150).state == "stale"
    assert cell([*ledger, seen(160)], 170).state == "proven"
