"""Variations: what they change, when they apply, and how the score is counted."""
import pytest

from naseej import fray, pcap
from naseej.config import PCAPS
from naseej.model import Event


def flows(name):
    return pcap.parse(PCAPS / f"{name}.pcap")


def variation(vid, technique, name):
    return fray.VARIATIONS[vid].make(flows(name), technique)


def alert(sid=9000002, severity=1, name="n", engine="suricata"):
    return Event(id=f"{sid}{name}", ts=1, source="dev-pipeline", kind="alert", engine=engine, dataset="alert",
                 sid=sid, name=name, severity=severity, raw={})


def test_there_are_at_most_twelve():
    assert 9 <= len(fray.VARIATIONS) <= 12


@pytest.mark.parametrize("vid,technique,name", [
    ("agent", "T1110", "scan"), ("sql-comments", "T1105", "tool-download"), ("dns-labels", "T1190", "web-inject"),
    ("port", "T1110", "ssh-guess"), ("jitter", "T1105", "tool-download")])
def test_inapplicable_variations_give_a_reason(vid, technique, name):
    got = variation(vid, technique, name)
    assert isinstance(got, str) and len(got) > 10


def test_sql_comment_variation_keeps_the_query_meaning():
    before = b"".join(m.data for f in flows("web-inject") for m in f.msgs if m.out)
    after = b"".join(m.data for f in variation("sql-comments", "T1190", "web-inject") for m in f.msgs if m.out)
    assert b"UNION%20ALL%20SELECT" in before
    assert b"UNION/**/ALL/**/SELECT" in after and b"UNION%20ALL%20SELECT" not in after


def test_user_agent_variation_changes_only_that_header():
    [f] = variation("agent", "T1105", "tool-download")
    assert b"curl/" not in f.msgs[0].data and b"GET /tools/agent.bin" in f.msgs[0].data


def test_header_order_keeps_every_header():
    [a], [b] = flows("tool-download"), variation("header-order", "T1105", "tool-download")
    lines = lambda f: f.msgs[0].data.split(b"\r\n")  # noqa: E731
    assert lines(a) != lines(b) and sorted(lines(a)) == sorted(lines(b)) and lines(a)[0] == lines(b)[0]


def test_slow_variation_stretches_time_and_keeps_order():
    a, b = flows("beacon"), variation("slow", "T1071.001", "beacon")
    span = lambda fs: max(f.start for f in fs) - min(f.start for f in fs)  # noqa: E731
    assert span(b) > 10 * span(a)


def test_variations_do_not_change_the_original():
    original = flows("web-inject")
    copy = [[m.data for m in f.msgs] for f in original]
    for v in fray.VARIATIONS.values():
        v.make(original, "T1190")
    assert [[m.data for m in f.msgs] for f in original] == copy


class FakeEngine:
    """Answers per capture in call order: the original first, then each variation that applies."""

    def __init__(self, answers):
        self.answers = iter(answers)

    def run(self, path, **_):
        return next(self.answers, [])


def test_skipped_variations_are_listed_and_never_counted(tmp_path):
    base = alert()
    r = fray.test_alert(FakeEngine([[base]] + [[base]] * 12), PCAPS / "web-inject.pcap", "T1190", base, tmp_path)
    applied = [v for v in r["variations"] if v["applies"]]
    assert r["total"] == len(applied) == r["held"]
    assert len(r["variations"]) == len(fray.VARIATIONS) > r["total"]
    assert all(v["reason"] for v in r["variations"] if not v["applies"])


def test_broken_signature_still_covered_by_another_is_not_an_escape(tmp_path):
    base, other = alert(), alert(5, 1, "other")
    r = fray.test_alert(FakeEngine([[base, other]] + [[other]] * 12), PCAPS / "web-inject.pcap", "T1190", base, tmp_path)
    assert r["held"] == 0 and r["escaped"] == []


def test_low_value_notices_do_not_count_as_coverage(tmp_path):
    base, info = alert(), alert(5, 3, "ET INFO something")
    r = fray.test_alert(FakeEngine([[base, info]] + [[info]] * 12), PCAPS / "web-inject.pcap", "T1190", base, tmp_path)
    assert len(r["escaped"]) == r["total"]


def test_parity_mismatch_replaces_the_score(tmp_path):
    base = alert()
    r = fray.test_alert(FakeEngine([[base]] * 13), PCAPS / "web-inject.pcap", "T1190", base, tmp_path, sensor_sids={1, 2})
    assert r["parity"] == "differs" and r["held"] is None and r["total"] is None


def test_original_that_does_not_fire_is_a_parity_failure(tmp_path):
    r = fray.test_alert(FakeEngine([[]]), PCAPS / "web-inject.pcap", "T1190", alert(), tmp_path, sensor_sids={9000002})
    assert r["parity"] == "differs"


def test_without_a_sensor_the_parity_is_unknown_not_claimed(tmp_path):
    base = alert()
    r = fray.test_alert(FakeEngine([[base]] * 13), PCAPS / "web-inject.pcap", "T1190", base, tmp_path)
    assert r["parity"] == "not checked"


def test_our_own_test_packet_in_a_capture_does_not_break_the_comparison(tmp_path):
    beat = alert(9000099).model_copy(update={"src": "10.77.0.251", "dport": 47999})

    class Shadow:
        def run(self, capture):
            return [alert(), beat]
    r = fray.test_alert(Shadow(), PCAPS / "web-inject.pcap", "T1190", alert(), tmp_path, sensor_sids={9000002})
    assert r["parity"] == "same" and r["held"] == r["total"]
