import contextlib
import subprocess

import pytest

from naseej import sim
from naseej.model import Event


def test_every_required_scenario_is_present():
    s = sim.load_all()
    assert {x.technique for x in s.values() if x.kind == "attack"} == {
        "T1046", "T1110", "T1190", "T1071.001", "T1071.004", "T1105", "T1021.002", "T1048.003"}
    assert len([x for x in s.values() if x.kind == "benign"]) == 4


def test_placeholders_become_lab_addresses():
    assert sim.load_all()["ssh-guess"].argv()[-1] == "ssh://10.77.0.21"


@pytest.mark.parametrize("bad", [
    ["nmap", "8.8.8.8"], ["curl", "http://192.168.1.1/"], ["curl", "http://example.com/x"], ["nmap", "10.77.1.5"],
    ["nmap", "10.77.0.0/16"], ["curl", "ftp://user@evil.test/x"], ["nmap", "10.0.0.1-20"], ["dig", "@1.1.1.1", "a"],
    ["curl", "http://[2001:db8::1]/"], ["nmap", "scanme.nmap.org"], ["curl", "http://134744072/"], ["nmap", "10.77.0.20-300"],
    ["nc", "evil.com:80"], ["curl", "evil.com/x"], ["ssh", "user@evil.com"], ["curl", "evil.zip"],
    ["curl", "--proxy=evil.com", "http://10.77.0.20/"], ["curl", "--proxy=http://evil.com"],
    ["curl", "10.77.0.20.evil.com"], ["curl", "10.77.0.20;x"], ["nmap", "10.77.*.1"], ["nmap", "8.8-9.8.8"], ["nmap", "8.8.8.*"],
    ["curl", "8.8.2056"], ["curl", "0x08080808"], ["nmap", "10.77.0.20,8"],
])
def test_targets_outside_the_lab_are_refused(bad):
    with pytest.raises(sim.OutsideLab):
        sim.check_targets(bad)


def test_every_shipped_scenario_passes_the_guard():
    for s in sim.load_all().values():
        sim.check_targets(s.argv())


def test_refused_scenario_never_reaches_the_lab(db):
    class Lab:
        def exec(self, *a, **k):
            raise AssertionError("executed")
        capture = exec
    s = sim.load_all()["scan"].model_copy(update={"command": ["nmap", "8.8.8.8"]})
    with pytest.raises(sim.OutsideLab):
        sim.run(s, Lab(), db, ingest=None)


def ev(engine, sid=None, name="n", src="10.77.0.10", dst="10.77.0.21"):
    return Event(id=f"{engine}{sid}{name}", ts=1, source="dev-pipeline", kind="alert", engine=engine, dataset="alert",
                 src=src, dst=dst, sid=sid, name=name, raw={})


def test_score_separates_hits_and_misses():
    s = sim.load_all()["ssh-guess"]
    r = sim.score(s, [ev("suricata", 9000001)])
    assert r["hits"] == [9000001] and r["misses"] == ["SSH::Password_Guessing"]
    assert r["detected"] is True


def test_alerts_during_benign_traffic_count_as_false():
    s = sim.load_all()["backup"]
    r = sim.score(s, [ev("suricata", 1, "ET thing"), ev("suricata", 1, "ET thing")])
    assert r["false_alerts"] == 2 and r["detected"] is None


def test_other_alerts_during_an_attack_are_listed_not_hidden():
    r = sim.score(sim.load_all()["ssh-guess"], [ev("suricata", 55, "ET other")])
    assert r["detected"] is False and r["other"] == {"ET other": 1}


def test_the_lab_password_never_reaches_a_stored_error(db, monkeypatch):
    class Lab:
        def capture(self, _):
            return contextlib.nullcontext()

        def exec(self, *_):
            return subprocess.CompletedProcess([], 1, "", "TimeoutExpired: smbclient -U operator%hunter2-lab timed out")
    monkeypatch.setattr(sim, "read_env", lambda: {"LAB_PASSWORD": "hunter2-lab"})
    r = sim.run(sim.load_all()["backup"], Lab(), db, lambda *_: [])
    assert "hunter2-lab" not in r["error"] and "smbclient" in r["error"]
