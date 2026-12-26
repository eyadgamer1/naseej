"""The shadow engines really run: these tests need Docker."""
import time
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from naseej import pcap
from naseej.api import create_app
from naseej.config import PCAPS, Settings
from naseej.engine import Engine, docker
from naseej.pcap import Flow, Msg
from naseej.service import Service
from naseej.sources import DevSource

pytestmark = pytest.mark.engine
C, S = "10.77.0.30", "10.77.0.10"


@pytest.fixture(scope="module")
def engine():
    e = Engine("naseej-test")
    e.start()
    yield e
    e.stop("suricata")
    e.stop("zeek")


def get(path, t, port=40000, body=b"ok", agent=b"curl/8"):
    head = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)
    return Flow("tcp", (C, port), (S, 8080), [
        Msg(t, True, b"GET " + path + b" HTTP/1.1\r\nHost: h\r\nUser-Agent: " + agent + b"\r\n\r\n"),
        Msg(t + .01, False, head + body)])


def run(engine, tmp_path, flows):
    f = tmp_path / "x.pcap"
    pcap.write(f, pcap.render(flows))
    return engine.run(f)


def test_program_download_gives_the_expected_alert_and_zeek_records(engine, tmp_path):
    events = run(engine, tmp_path, [get(b"/tools/a", 1e9, body=b"\x7fELF" + bytes(200))])
    alert = next(e for e in events if e.sid == 9000003)
    conn = next(e for e in events if e.dataset == "conn")
    assert alert.source == conn.source == "dev-pipeline"
    assert conn.uid and conn.community_id == alert.community_id == pcap.community_id("tcp", C, 40000, S, 8080)
    assert abs(alert.ts - 1e9) < 1


def test_a_known_capture_reaches_the_api(engine, db, monkeypatch, tmp_path):
    monkeypatch.setattr("naseej.sources.DATA", tmp_path)
    source = DevSource(db, engine)
    source.wire([get(b"/tools/a", time.time() - 60, body=b"\x7fELF" + bytes(200))], "known")
    service = Service(Settings(), db, source, engine)
    client = TestClient(create_app(service, monitor=False), base_url="http://127.0.0.1")
    [thread] = client.get("/api/threads?hours=1").json()
    events = client.get("/api/events", params={"id": thread["alerts"] + thread["records"]}).json()
    assert 9000003 in {e["sid"] for e in events}
    assert {"conn", "http"} <= {e["dataset"] for e in events if e["engine"] == "zeek"}
    assert {(e["src"], e["dst"], e["dport"]) for e in events if e["dataset"] == "conn"} == {(C, S, 8080)}


def test_steady_checkins_are_caught_by_zeek_only(engine, tmp_path):
    events = run(engine, tmp_path, [get(b"/status", 1e9 + 2 * i, 40000 + i) for i in range(12)])
    assert "Naseej::Beaconing" in {e.name for e in events if e.kind == "alert" and e.engine == "zeek"}


def test_irregular_requests_are_not_beaconing(engine, tmp_path):
    times = [0, 2, 9, 11, 30, 31.5, 60, 62, 100, 103, 160, 162]
    events = run(engine, tmp_path, [get(b"/status", 1e9 + t, 40000 + i) for i, t in enumerate(times)])
    assert "Naseej::Beaconing" not in {e.name for e in events}


def test_runs_do_not_leak_state_into_each_other(engine, tmp_path):
    flows = [get(b"/status", 1e9 + 2 * i, 40000 + i) for i in range(6)]
    for _ in range(3):
        assert not [e for e in run(engine, tmp_path, flows) if e.name == "Naseej::Beaconing"]


def test_hostile_user_agent_is_plain_data(engine, tmp_path):
    evil = b"<script>alert(1)</script>$(touch /tmp/pwned)`id`"
    events = run(engine, tmp_path, [get(b"/", 1e9, agent=evil)])
    assert next(e for e in events if e.dataset == "http").raw["user_agent"] == evil.decode()


def test_stopped_engine_raises(engine, tmp_path):
    engine.stop("suricata")
    try:
        with pytest.raises(RuntimeError, match="Suricata is not running"):
            run(engine, tmp_path, [get(b"/", 1e9)])
    finally:
        engine.start()


def test_a_broken_custom_rule_stops_the_engine_from_starting(tmp_path):
    bad = tmp_path / "naseej.rules"
    bad.write_text('alert tcp any any -> any any (msg:"x"; no_such_keyword:1; sid:9000050; rev:1;)\n')
    e = Engine("naseej-badrule", rules=bad)
    try:
        with pytest.raises(RuntimeError, match="rejected one of our rules"):
            e.start(("suricata",))
    finally:
        e.stop("suricata")


def test_rate_limited_rules_give_the_same_answer_every_time(engine):
    # The open ruleset limits NTLM notices to one per source and hour; a long-lived engine must not remember that.
    runs = [engine.run(PCAPS / "backup.pcap") for _ in range(3)]
    names = [sorted(e.name for e in r if e.engine == "suricata") for r in runs]
    assert names[0] and names[0] == names[1] == names[2]
    zeek_time = min(e.ts for e in runs[2] if e.engine == "zeek")
    assert all(abs(e.ts - zeek_time) < 60 for e in runs[2])
    shown = next(e for e in runs[2] if e.engine == "suricata")
    assert abs(datetime.fromisoformat(shown.raw["timestamp"]).timestamp() - shown.ts) < 1


def test_image_healthcheck_is_off(engine):
    # Security Onion's Zeek image kills every process when zeekctl is not running, which is always so here.
    assert '"NONE"' in docker("inspect", "-f", "{{json .Config.Healthcheck}}", "naseej-test-zeek").stdout


def test_a_running_engine_with_other_tuning_is_brought_into_line(engine):
    # Found by our own canaries: a container left over with a suppression loaded looked healthy and was blind.
    download = PCAPS / "tool-download.pcap"
    engine.set_threshold("suppress gen_id 1, sig_id 9000003")
    assert 9000003 not in {e.sid for e in engine.run(download)}
    fresh = Engine("naseej-test")
    fresh.start()
    assert 9000003 in {e.sid for e in fresh.run(download)}
    engine.threshold = ""


def test_changed_rules_restart_a_running_engine(tmp_path):
    rules = tmp_path / "naseej.rules"
    line = 'alert http any any -> any any (msg:"%s"; http.uri; content:"/tools/"; sid:9000060; rev:1;)\n'
    empty = tmp_path / "empty.rules"
    empty.write_text("")
    rules.write_text(line % "first")
    e = Engine("naseej-rules", rules=rules, base=empty)
    try:
        e.start(("suricata",))
        assert [x.name for x in e.run(PCAPS / "tool-download.pcap", ("suricata",))] == ["first"]
        rules.write_text(line % "second")
        e.start(("suricata",))
        assert [x.name for x in e.run(PCAPS / "tool-download.pcap", ("suricata",))] == ["second"]
    finally:
        e.stop("suricata")


def test_only_an_on_demand_engine_starts_itself(monkeypatch, tmp_path):
    capture = tmp_path / "x.pcap"
    capture.write_bytes(b"")
    started = []
    monkeypatch.setattr(Engine, "running", lambda self, e: False)
    monkeypatch.setattr(Engine, "start", lambda self, engines: started.append(engines))
    for on_demand in (False, True):
        with pytest.raises(RuntimeError, match="not running"):
            Engine("x", on_demand=on_demand).run(capture, ("zeek",))
    assert started == [("zeek",)]
