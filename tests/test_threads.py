"""Investigations: linking, evidence on both sides, and what is missing."""
from naseej import threads
from naseej.model import Event

T0 = 1_800_000_000.0
n = 0


def ev(kind="alert", engine="suricata", dataset="alert", t=0.0, src="10.77.0.10", dst="10.77.0.21", sport=1000, dport=22,
       cid=None, uid=None, name="Rule", sid=1, severity=1, raw=None):
    global n
    n += 1
    return Event(id=f"e{n}", ts=T0 + t, source="dev-pipeline", kind=kind, engine=engine, dataset=dataset, src=src,
                 sport=sport, dst=dst, dport=dport, proto="tcp", community_id=cid, uid=uid, sid=sid, name=name,
                 severity=severity, raw=raw or {})


def conn(t=0.0, cid="c1", uid="U1", state="SF", **kw):
    raw = {"conn_state": state, "orig_bytes": kw.pop("sent", 100), "resp_bytes": kw.pop("got", 100)}
    return ev("zeek", "zeek", "conn", t, cid=cid, uid=uid, sid=None, name="conn", severity=3, raw=raw, **kw)


def build(events, ledger=()):
    return threads.build(events, list(ledger))


def texts(rows):
    return " | ".join(r["text"] for r in rows)


def test_alert_and_zeek_records_of_one_connection_are_joined():
    a, c = ev(cid="c1"), conn(cid="c1", uid="U1")
    ssh = ev("zeek", "zeek", "ssh", uid="U1", sid=None, name="ssh", raw={"auth_success": False, "auth_attempts": 6})
    [t] = build([a, c, ssh])
    assert set(t["alerts"]) == {a.id} and set(t["records"]) == {c.id, ssh.id}


def test_reply_side_alert_belongs_to_whoever_opened_the_connection():
    a = ev(cid="c1", src="10.77.0.21", dst="10.77.0.10")
    [t] = build([a, conn(cid="c1")])
    assert t["actor"] == "10.77.0.10"


def test_same_actor_far_apart_in_time_gives_two_threads():
    assert len(build([ev(t=0), ev(t=60), ev(t=3600)])) == 2


def test_different_actors_are_not_merged():
    assert len(build([ev(src="10.77.0.10"), ev(src="10.77.0.30")])) == 2


def test_evidence_for_an_attack_links_to_raw_records():
    alerts = [ev(cid="c1", t=i) for i in range(3)]
    zeek = ev(engine="zeek", dataset="notice", sid=None, name="SSH::Password_Guessing", severity=2)
    [t] = build([*alerts, zeek, conn()])
    known = {*t["alerts"], *t["records"]}
    assert t["for"] and all(set(r["events"]) <= known and r["events"] for r in t["for"])
    assert "Suricata and Zeek" in texts(t["for"])


def test_known_duty_is_evidence_of_harmless_activity():
    [t] = build([ev(src="10.77.0.5", name="scan", severity=2)])
    assert "every night" in texts(t["against"])


def test_few_failed_logins_then_success_reads_as_harmless():
    logins = [ev("zeek", "zeek", "ssh", t=i, uid=f"U{i}", sid=None, src="10.77.0.30",
                 raw={"auth_success": i == 3, "auth_attempts": 1}) for i in range(4)]
    [t] = build([ev(src="10.77.0.30", severity=2), *logins])
    assert "then a login succeeded" in texts(t["against"])


def test_missing_evidence_is_listed():
    [t] = build([ev(cid="c9")], [{"ts": T0 - 10, "kind": "gap_start", "host": None, "technique": None,
                                  "data": {"engine": "zeek"}}])
    assert "Zeek was not delivering" in texts(t["missing"])
    assert "no matching Zeek connection record" in texts(t["missing"])


def test_no_unexplained_score():
    [t] = build([ev()])
    assert not {"score", "risk", "confidence"} & set(t)


def test_canary_is_labelled_and_still_listed():
    a = ev(src="10.77.0.200", sport=5000)
    sent = {"ts": T0, "kind": "canary_sent", "host": "ssh-01", "technique": "T1110", "data": {
        "run": "canary-1", "start": T0 - 1, "end": T0 + 1, "client": "10.77.0.200", "server": "10.77.0.21", "token": "",
        "flows": [["tcp", "10.77.0.200", 5000, "10.77.0.21", 22]]}}
    [t] = build([a], [sent])
    assert t["canary"] == "canary-1" and "own test" in texts(t["against"])


def test_thread_id_is_stable_while_it_grows():
    first = ev(t=0)
    assert build([first])[0]["id"] == build([first, ev(t=30)])[0]["id"]


def test_a_real_alert_never_shares_a_thread_with_our_own_test():
    flow = ["tcp", "10.77.0.20", 1000, "10.77.0.201", 80]
    sent = {"kind": "canary_sent", "ts": T0, "data": {"run": "canary-1", "start": T0, "end": T0 + 1, "client": "10.77.0.20",
                                                      "server": "10.77.0.201", "token": "", "flows": [flow]}}
    ours = ev(t=0, src="10.77.0.20", dst="10.77.0.201", sport=1000, dport=80)
    real = ev(t=60, src="10.77.0.20", dst="10.77.0.10", sport=2000, dport=80)
    late = ev(t=1, src="10.77.0.20", dst="10.77.0.201", sport=1000, dport=80)
    got = {t["canary"]: t["alerts"] for t in build([ours, late, real], [sent])}
    assert got == {"canary-1": [ours.id, late.id], None: [real.id]}


def test_an_attack_from_the_heartbeat_address_is_not_hidden():
    assert len(build([ev(src="10.77.0.251", dport=47999, sid=9000002)])) == 1
    assert build([ev(src="10.77.0.251", dport=47999, sid=9000099)]) == []


def test_a_late_notice_about_our_own_test_is_still_labelled():
    flow = ["tcp", "10.77.0.235", 1000, "10.77.0.21", 22]
    sent = {"kind": "canary_sent", "ts": T0, "data": {"run": "canary-1", "start": T0, "end": T0 + 1, "client": "10.77.0.235",
                                                      "server": "10.77.0.21", "token": "", "flows": [flow]}}

    def label(**kw):
        notice = dict(engine="zeek", dataset="notice", sid=None, name="SSH::Password_Guessing", src="10.77.0.235", dst="",
                      sport=None, dport=None)
        return build([ev(**notice | kw)], [sent])[0]["canary"]
    assert label(t=1000) == "canary-1"
    assert label(t=4000) is None and label(t=1000, src="10.77.0.236") is None and label(t=-60) is None
    assert label(t=1000, sport=5) is None


def test_ports_are_counted_once_however_many_hosts_were_tried():
    scan = [conn(cid=f"p{h}-{p}", uid=f"P{h}-{p}", dst=f"10.77.0.2{h}", dport=p) for h in range(3) for p in range(1, 31)]
    [t] = build([ev(cid=f"p{h}-1", dst=f"10.77.0.2{h}", dport=1) for h in range(3)] + scan)
    assert "It tried 30 different ports on 3 hosts." in texts(t["for"])


def test_an_alert_without_an_address_makes_no_claim_about_one():
    [t] = build([ev(engine="zeek", dataset="notice", sid=None, src="", dst="", sport=None, dport=None)])
    assert "is not one of" not in texts(t["for"])


def test_traffic_of_another_test_is_no_evidence_in_this_thread():
    def sent(run, sport, dport):
        return {"kind": "canary_sent", "ts": T0, "data": {"run": run, "start": T0, "end": T0 + 1, "client": "10.77.0.21", "token": "",
                "server": "10.77.0.236", "flows": [["tcp", "10.77.0.21", sport, "10.77.0.236", dport]]}}
    beacon = conn(cid="b", uid="B", src="10.77.0.21", dst="10.77.0.236", sport=1, dport=80)
    leak = conn(cid="x", uid="X", src="10.77.0.21", dst="10.77.0.236", sport=2, dport=21, sent=50_000, got=0)
    ftp = ev("zeek", "zeek", "ftp", uid="X", sid=None, name="ftp", src="10.77.0.21", dst="10.77.0.236", sport=9, dport=9)
    alert = ev(engine="zeek", dataset="notice", sid=None, src="10.77.0.21", dst="10.77.0.236", sport=1, dport=80, cid="b")
    [t] = build([alert, beacon, leak, ftp], [sent("canary-b", 1, 80), sent("canary-x", 2, 21)])
    assert t["canary"] == "canary-b" and t["records"] == [beacon.id]
    assert "sent out" not in texts(t["for"])


def test_a_group_names_its_sensors_and_rules_for_the_filters():
    [t] = build([ev(name="Scan", sid=7), ev(name="Scan", sid=7), ev(engine="zeek", name="Naseej::Beaconing", sid=None)])
    assert t["engines"] == ["suricata", "zeek"] and t["rules"] == ["Naseej::Beaconing", "Scan 7"]
