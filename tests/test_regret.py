"""Suppression preview, on real captures and a real engine."""
from collections import Counter
from types import SimpleNamespace

import pytest

from naseej import regret
from naseej.engine import Engine
from naseej.model import Event

HYDRA = 9000001
SCAN = 9000006


@pytest.mark.parametrize("bad", [
    {"sid": 9000001, "track": "by_src", "ip": "10.77.0.20\nsuppress gen_id 1, sig_id 1"},
    {"sid": 9000001, "track": "by_src; x", "ip": "10.77.0.20"},
    {"sid": -1}, {"sid": 9000001, "ip": "10.77.0.20"}, {"sid": 9000001, "track": "by_src"},
    {"sid": 9000001, "track": "by_src", "ip": "nonsense"},
])
def test_unsafe_or_incomplete_scopes_are_refused(bad):
    with pytest.raises(ValueError):
        regret.Scope(**bad)


def test_scope_becomes_one_suricata_line():
    assert regret.Scope(sid=SCAN).line() == "suppress gen_id 1, sig_id 9000006"
    assert regret.Scope(sid=SCAN, track="by_src", ip="10.77.0.5").line() == (
        "suppress gen_id 1, sig_id 9000006, track by_src, ip 10.77.0.5")


def test_plain_words():
    assert "from 10.77.0.5" in regret.Scope(sid=SCAN, track="by_src", ip="10.77.0.5").words()


@pytest.fixture(scope="module")
def lib():
    engine = Engine("naseej-test")
    engine.start()
    library = regret.Library(engine)
    yield library
    engine.stop("suricata")
    engine.stop("zeek")
    library.close()


@pytest.mark.engine
def test_broad_suppression_hides_the_scan_and_a_narrow_one_does_not(lib):
    r = regret.preview(lib, regret.Scope(sid=SCAN))
    assert r["benign_removed"] == 1
    assert [h["scenario"] for h in r["loses"]] == ["scan"]
    assert r["loses"][0]["source_ip"] == "10.77.0.10"
    n = r["narrower"]
    assert n["scope"] == {"sid": SCAN, "track": "by_src", "ip": "10.77.0.5"}
    assert n["benign_removed"] == 1 and n["loses"] == [] and n["hides"] == []


@pytest.mark.engine
def test_attack_still_caught_by_zeek_is_reported_as_covered_not_lost(lib):
    r = regret.preview(lib, regret.Scope(sid=9000004))
    assert "smb-lateral" not in [x["scenario"] for x in r["hides"]]
    [c] = [x for x in r["loses"] if x["scenario"] == "smb-lateral"]
    assert "Naseej::Admin_Share" in c["still_caught_by"]


@pytest.mark.engine
def test_only_detection_suppressed_means_hidden(lib):
    r = regret.preview(lib, regret.Scope(sid=9000005))
    assert [h["scenario"] for h in r["hides"]] == ["exfil"]
    assert r["narrower"] is None  # it never fires on benign traffic, so there is nothing worth keeping


@pytest.mark.engine
def test_unknown_rule_changes_nothing_and_says_so(lib):
    r = regret.preview(lib, regret.Scope(sid=123456))
    assert r["benign_removed"] == 0 and r["loses"] == [] and r["fires_in_test_set"] is False


def test_threshold_change_is_one_line_and_needs_both_numbers():
    assert regret.Scope(sid=5, track="by_src", count=100, seconds=60).line() == (
        "threshold gen_id 1, sig_id 5, type threshold, track by_src, count 100, seconds 60")
    with pytest.raises(ValueError):
        regret.Scope(sid=5, track="by_src", count=100)


@pytest.mark.engine
def test_raising_a_threshold_too_far_loses_the_attack(lib):
    r = regret.preview(lib, regret.Scope(sid=9000002, track="by_src", count=5000, seconds=60))
    assert "web-inject" in [x["scenario"] for x in r["loses"]]


@pytest.mark.engine
def test_candidate_rule_is_judged_on_attack_and_benign_traffic(lib, tmp_path):
    good = regret.try_candidate(lib, "T1190", "sql-comments", tmp_path)
    assert good["closes_gap"] and good["fires_on_original"] and good["false_alerts"] == {}
    noisy = regret.try_candidate(lib, "T1071.001", "jitter", tmp_path)
    assert noisy["closes_gap"] and "update-client" in noisy["false_alerts"]
    assert regret.try_candidate(lib, "T1105", "port", tmp_path) is None


def test_the_baseline_ignores_suppressions_that_are_active_now(monkeypatch, tmp_path):
    asked = []

    class Fake:
        def __init__(self, name="live", threshold="", **_):
            self.name, self.threshold = name, threshold

        def run(self, *_):
            asked.append(self.threshold)
            return []

        def stop(self, _):
            pass
    monkeypatch.setattr(regret, "DATA", tmp_path)
    monkeypatch.setattr(regret, "Engine", Fake)
    monkeypatch.setattr(regret, "ruleset_hash", lambda: "h")
    assert regret.Library(Fake(threshold="suppress gen_id 1, sig_id 1")).baseline
    assert set(asked) == {""}


def test_a_preview_counts_the_suppressions_that_are_already_active(monkeypatch):
    monkeypatch.setattr(regret, "ruleset_hash", lambda: "h")
    alerts = [Event(id=str(n), ts=1, source="dev-pipeline", kind="alert", engine="suricata", dataset="alert", src="10.77.0.10", sport=1,
                    dst="10.77.0.21", dport=22, proto="tcp", community_id=None, uid=None, sid=n, name=f"Rule {n}", severity=1,
                    raw={}) for n in (1, 2)]
    attack = SimpleNamespace(id="a", title="A", kind="attack", technique="T1110", source="attacker", target="ssh-01")

    def replay(threshold, *_):
        return {"a": Counter(regret.Library.key(e) for e in alerts if f"sig_id {e.sid}" not in threshold)}
    lib = SimpleNamespace(baseline={"a": alerts}, scenarios={"a": attack}, subset=None, key=regret.Library.key, replay=replay)
    scope = regret.Scope(sid=2)
    assert not regret.preview(lib, scope)["hides"]
    assert regret.preview(lib, scope, active=[regret.Scope(sid=1).line()])["hides"]
    # What an active suppression already removed is not the effect of the new one.
    assert not regret.preview(lib, scope, active=[scope.line()])["loses"]
