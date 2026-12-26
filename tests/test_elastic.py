import json
import time
from datetime import UTC, datetime

import httpx
import pytest

from naseej import canary, pcap, sim, threads
from naseej.config import ROOT, Settings
from naseej.elastic import ElasticSource, check, parse
from naseej.model import Event

FIXTURES = ROOT / "tests/fixtures/security-onion"
ALERTS = json.loads((FIXTURES / "suricata-alerts.json").read_text(encoding="utf-8"))
SETTINGS = Settings(source="security-onion", es_url="https://so.test:9200", es_user="u", es_password="p", canary_timeout=0)


class Onion:
    """A stand-in server that answers searches from recorded documents and remembers what it was asked."""

    def __init__(self, hits):
        self.hits, self.asked = hits, []

    def __call__(self, request):
        self.asked.append((request.method, request.url.path, json.loads(request.content or b"{}")))
        when, module, _ = json.loads(request.content)["query"]["bool"]["filter"]
        found = sorted((h for h in self.hits if h["_source"]["event"]["module"] == module["term"]["event.module"]
                        and h["_source"]["event"]["ingested"] >= when["range"]["event.ingested"]["gte"]),
                       key=lambda h: h["_source"]["event"]["ingested"])
        return httpx.Response(200, json={"timed_out": False, "_shards": {"failed": 0}, "hits": {"hits": found}})


def source(db, hits):
    onion = Onion(hits)
    db.put("kv", "elastic", dict.fromkeys(("suricata", "zeek"), "2026-12-26T00:00:00+00:00"))
    return ElasticSource(db, SETTINGS, None, transport=httpx.MockTransport(onion)), onion


def doc(record, dataset="suricata.alert", module="suricata", id="x", ingested="2026-12-26T01:06:12Z"):
    return {"_id": id, "_index": "i", "_source": {"message": json.dumps(record) if isinstance(record, dict) else record,
            "event": {"module": module, "dataset": dataset, "ingested": ingested}}}


def test_real_alert_keeps_security_onions_document_id():
    e = parse(ALERTS[0], now=1.0)
    raw = json.loads(ALERTS[0]["_source"]["message"])
    assert e.id == ALERTS[0]["_id"] and e.source == "security-onion"
    assert (e.sid, e.src, e.dport) == (raw["alert"]["signature_id"], raw["src_ip"], raw["dest_port"])
    assert e.name == ALERTS[0]["_source"]["rule"]["name"]


def test_real_zeek_records_are_read():
    hits = json.loads((FIXTURES / "zeek.json").read_text(encoding="utf-8"))
    got = [parse(h, now=1.0) for h in hits]
    assert [(e.kind, e.dataset) for e in got] == [("zeek", "conn"), ("zeek", "http"), ("zeek", "ssh"), ("alert", "notice"),
                                                  ("alert", "notice")]
    assert all(e.src.startswith("10.77.0.") and e.community_id for e in got[:1]) and got[3].name == "Naseej::Beaconing"
    [t] = threads.build([got[4]], [])
    assert t["actor_name"] == "the sensor itself"


@pytest.mark.parametrize("hit", [doc("not json"), doc({}), doc({"alert": {}}), doc([1]), doc({"ts": "x"}, "zeek.conn", "zeek"),
                                 {"_id": "a", "_source": {}}])
def test_a_broken_document_is_skipped_not_fatal(hit):
    assert parse(hit, now=1.0) is None


def test_poll_stores_each_document_once_and_moves_on(db):
    s, onion = source(db, ALERTS)
    assert s.poll() == len(ALERTS)
    assert s.poll() == 0
    assert len(db.events()) == len(ALERTS)


def test_a_document_that_arrives_late_is_still_found(db):
    late = json.loads(json.dumps(ALERTS[0])) | {"_id": "late"}
    s, onion = source(db, list(ALERTS))
    s.poll()
    onion.hits.append(late)  # same arrival second as one already read
    assert s.poll() == 1


def test_a_slow_engine_is_still_read_when_the_other_is_far_ahead(db):
    zeek = doc({"ts": 1.0, "id.orig_h": "10.77.0.10", "uid": "C9"}, "zeek.conn", "zeek", id="z",
               ingested="2026-12-26T09:00:00+00:00")
    s, onion = source(db, [zeek])
    s.poll()
    onion.hits += ALERTS  # hours older than the newest Zeek record
    assert s.poll() == len(ALERTS)


def test_an_unreadable_document_is_recorded_once(db):
    s, _ = source(db, [doc({"no": "timestamp"}, "zeek.notice", "zeek", id="bad", ingested="2026-12-26T01:00:00+00:00")])
    s.poll()
    s.poll()
    assert [(e["kind"], e["data"]) for e in db.ledger()] == [("unreadable", {"engine": "zeek", "count": 1})]


@pytest.mark.parametrize("partial", [{"timed_out": True}, {"timed_out": False, "_shards": {"failed": 1}}])
def test_a_partial_answer_is_an_error_not_a_quiet_network(db, partial):
    s = ElasticSource(db, SETTINGS, None, transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json=partial | {"hits": {"hits": []}})))
    with pytest.raises(RuntimeError, match="incomplete"):
        s.poll()


def test_only_searches_are_ever_sent(db):
    s, onion = source(db, ALERTS)
    s.poll()
    assert {(m, p.rsplit("/", 1)[1]) for m, p, _ in onion.asked} == {("POST", "_search")}


def test_server_certificate_is_checked(db, monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setattr("naseej.elastic.ssl.create_default_context", lambda cafile: seen.setdefault("ca", cafile) and None)
    monkeypatch.setattr("naseej.elastic.httpx.Client", lambda **kw: seen.update(kw))
    ElasticSource(db, Settings(source="security-onion", es_url="https://so.test", es_ca="ca.crt"), None)
    assert seen["ca"] == "ca.crt" and "verify" in seen and seen["verify"] is not False


class FakeLab:
    """Sends nothing; the marker comes back from Security Onion as an alert and as a Zeek connection."""

    def __init__(self, onion=None, engines=("suricata", "zeek")):
        self.onion, self.engines, self.sent = onion, engines, []

    def send(self, capture, wait):
        self.sent.append((capture, wait))
        now = time.time()
        stamp = datetime.fromtimestamp(now, UTC).isoformat()
        ends = {"suricata": {"timestamp": stamp, "src_ip": canary.HEARTBEAT_PEER, "src_port": 5000, "dest_ip": "10.77.0.252",
                             "dest_port": canary.HEARTBEAT_PORT, "proto": "TCP",
                             "alert": {"signature_id": canary.HEARTBEAT_SID, "signature": "NASEEJ heartbeat"}},
                "zeek": {"ts": now, "id.orig_h": canary.HEARTBEAT_PEER, "id.orig_p": 5000, "id.resp_h": "10.77.0.252",
                         "id.resp_p": canary.HEARTBEAT_PORT, "proto": "tcp", "uid": "C1"}}
        for e in self.engines if self.onion else ():
            self.onion.hits.append(doc(ends[e], "suricata.alert" if e == "suricata" else "zeek.conn", e, id=f"{e}{now}",
                                       ingested=stamp))


def observe(db, tmp_path, start, lab_engines=("suricata", "zeek"), scenario="web-inject"):
    raw = json.loads(ALERTS[0]["_source"]["message"])
    s, onion = source(db, list(ALERTS))
    s.lab = FakeLab(onion, lab_engines)
    e = parse(ALERTS[0], 1.0)
    flow = pcap.Flow("tcp", (raw["src_ip"], raw["src_port"]), (raw["dest_ip"], raw["dest_port"]),
                     [pcap.Msg(e.ts, True, b"x")])
    pcap.write(tmp_path / "run.pcap", pcap.render([flow]))
    want = sim.Expect(suricata=[raw["alert"]["signature_id"]] if scenario == "web-inject" else [])
    scenario = sim.load_all()[scenario].model_copy(update={"expect": want})
    return raw, s.observe(tmp_path / "run.pcap", "r", e.ts + start, e.ts + start + 1, scenario)


@pytest.fixture(autouse=True)
def data_folder(monkeypatch, tmp_path):
    monkeypatch.setattr("naseej.elastic.DATA", tmp_path)
    monkeypatch.setattr("naseej.elastic.LATE", 0)


def test_observe_returns_only_events_of_this_run(db, tmp_path):
    raw, got = observe(db, tmp_path, start=-1)
    assert got and all({g.sport, g.dport} == {raw["src_port"], raw["dest_port"]} for g in got)


def test_observe_ignores_what_happened_before_the_run(db, tmp_path):
    assert observe(db, tmp_path, start=500)[1] == []


def test_observe_says_so_when_security_onion_is_silent(db, tmp_path):
    with pytest.raises(RuntimeError, match="not even Naseej's own marker"):
        observe(db, tmp_path, -1, lab_engines=())


def test_observe_refuses_to_score_when_one_engine_is_silent(db, tmp_path):
    with pytest.raises(RuntimeError, match="nothing from Zeek"):
        observe(db, tmp_path, -1, lab_engines=("suricata",))


def test_harmless_traffic_is_given_time_to_raise_a_late_false_alert(db, tmp_path, monkeypatch):
    monkeypatch.setattr("naseej.elastic.LATE", 1.5)
    began = time.time()
    observe(db, tmp_path, -1, scenario="backup")
    assert time.time() - began > 1.5


def test_wire_replays_from_the_lab_and_keeps_the_capture(db, tmp_path):
    s, _ = source(db, [])
    s.lab = FakeLab()
    s.wire([pcap.Flow("udp", ("10.77.0.200", 4000), ("10.77.0.20", 53), [pcap.Msg(time.time() + 1, True, b"q")])], "run-1")
    [(capture, wait)] = s.lab.sent
    assert capture == (tmp_path / "runs/run-1.pcap").read_bytes() and 0.5 < wait <= 1


def heartbeat(engine, ts, port):
    return Event(id=f"{engine}{port}", ts=ts, source="security-onion", engine=engine, dataset="x",
                 kind="alert" if engine == "suricata" else "zeek", src=canary.HEARTBEAT_PEER, sport=port, dst="10.77.0.252",
                 dport=canary.HEARTBEAT_PORT, sid=canary.HEARTBEAT_SID if engine == "suricata" else None, raw={})


def test_a_test_packet_only_one_engine_saw_means_the_other_was_away(db):
    now = time.time()
    s, _ = source(db, [])
    db.add_events([heartbeat("zeek", now - 300, 1), heartbeat("suricata", now - 300, 1)])
    assert s.restarts() == {"suricata": "", "zeek": ""}
    db.add_events([heartbeat("zeek", now - 240, 2), heartbeat("zeek", now - 5, 3)])  # the newest may still be on its way
    away = s.restarts()
    assert away["suricata"] and away["zeek"] == ""
    db.add_events([heartbeat("zeek", now - 180, 4), heartbeat("suricata", now - 180, 4)])
    assert s.restarts() == away  # one interruption is reported once


def test_ruleset_follows_the_detections_in_security_onion(db):
    answer = {"hits": {"total": {"value": 9}}, "aggregations": {"on": {"doc_count": 5}, "changed": {"value": 1.0}}}
    s = ElasticSource(db, SETTINGS, None, transport=httpx.MockTransport(lambda r: httpx.Response(200, json=answer)))
    before = s.ruleset()
    assert s.ruleset() == before
    answer["aggregations"]["on"]["doc_count"] = 4
    assert s.ruleset() != before


def test_a_refusal_from_the_server_is_an_error_not_an_empty_answer(db):
    s = ElasticSource(db, SETTINGS, None, transport=httpx.MockTransport(lambda r: httpx.Response(403, text="no")))
    with pytest.raises(RuntimeError, match="403"):
        s.poll()


def test_doctor_names_a_server_that_cannot_be_reached_or_trusted():
    [(what, ok, fix)] = check(Settings(source="security-onion", es_url="https://127.0.0.1:1"))
    assert not ok and "Start the so machine" in fix
    [(_, ok, _)] = check(Settings(source="security-onion", es_url="https://127.0.0.1:1", es_ca="missing.crt"))
    assert not ok
