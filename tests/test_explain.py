"""Why an alert was raised: rule text, conditions, evidence, and what is not claimed."""
import base64
import time

import dpkt
import pytest

from naseej import explain as x
from naseej.model import Event

T0 = 1_800_000_000.0
SQL = ('alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"NASEEJ SQL injection UNION SELECT in URI"; flow:established,to_server; '
       'http.uri; content:"union"; nocase; pcre:"/union\\s+(all\\s+)?select/i"; classtype:web-application-attack; '
       'metadata:attack_technique T1190; sid:9000002; rev:1;)')
GET = "GET /p?id=1%20UNION%20ALL%20SELECT%201 HTTP/1.1\r\nHost: 10.77.0.20:8080\r\nUser-Agent: curl/8.14.1\r\n\r\n"


@pytest.fixture(autouse=True)
def fresh():
    x._cache.clear()
    x._pause = 0.0


def alert(rule: str | None = SQL, sid=9000002, name="Rule", src="10.77.0.10", dst="10.77.0.20", ts=T0, id="a1", severity=1,
          cid="c1", dport=80, **raw) -> Event:
    raw = {"direction": "to_server", "app_proto": "http", "in_iface": "bond0", "flow_id": 7, "stream": 1,
           "alert": {"rev": 1} | ({"rule": rule} if rule else {})} | raw
    return Event(id=id, ts=ts, source="security-onion", kind="alert", engine="suricata", dataset="alert", src=src, sport=4000,
                 dst=dst, dport=dport, proto="tcp", community_id=cid, sid=sid, name=name, category="Web", severity=severity, raw=raw)


def notice(note: str, msg: str, src="10.77.0.20", dst="", ts=T0, **raw) -> Event:
    return Event(id="n1", ts=ts, source="security-onion", kind="alert", engine="zeek", dataset="notice", src=src, dst=dst,
                 dport=raw.get("p"), name=note, severity=2, uid=raw.get("uid"), raw={"note": note, "msg": msg} | raw)


def zeek(dataset: str, id: str, ts=T0, cid=None, uid=None, src="10.77.0.10", dst="10.77.0.20", dport=80, **raw) -> Event:
    return Event(id=id, ts=ts, source="security-onion", kind="zeek", engine="zeek", dataset=dataset, src=src, sport=4000, dst=dst,
                 dport=dport, proto="tcp", community_id=cid, uid=uid, name=dataset, raw=raw)


def ask(db, event: Event, lookup=None) -> dict:
    return x.explain(db, event, now=T0 + 60, lookup=lookup)


def part(answer: dict, text: str) -> dict:
    return next(p for p in answer["parts"] if text in p["rule_text"])


def rule(options: str, head="alert http any any -> any any") -> str:
    return f'{head} (msg:"t"; {options} sid:1; rev:1;)'


def packet(flags: int, data: bytes = b"") -> str:
    tcp = dpkt.tcp.TCP(sport=1, dport=2, flags=flags, data=data)
    ip = dpkt.ip.IP(src=b"\x0a\0\0\1", dst=b"\x0a\0\0\2", p=6, data=tcp)
    ip.len = len(ip)
    return base64.b64encode(bytes(dpkt.ethernet.Ethernet(data=ip))).decode()


def test_the_matching_text_is_found_and_marked_in_the_decoded_address(db):
    a = ask(db, alert(payload_printable=GET))
    assert part(a, "content")["evidence"] == "UNION" and part(a, "pcre")["evidence"] == "UNION ALL SELECT"
    assert all(p["rule_text"] in a["rule"]["text"] for p in a["parts"])
    block = next(b for b in a["evidence"] if b["label"] == "Web address, decoded")
    assert [block["text"][s:e] for s, e in block["marks"]] == ["UNION ALL SELECT"]
    assert a["actor"] == "attacker" and a["victim"] == "web-01" and "web-01 (10.77.0.20), port 80, over HTTP." in a["why"][0]
    assert "“UNION ALL SELECT”" in a["why"][1] and 2 <= len(a["why"]) <= 4 and 3 <= len(a["next_steps"]) <= 5
    assert a["rule"]["technique"]["id"] == "T1190" and a["rule"]["ours"] and a["rule"]["origin"].startswith("stored with")


def test_nothing_is_claimed_that_the_record_does_not_show(db):
    a = ask(db, alert(payload_printable="GET /index.html HTTP/1.1\r\nHost: a\r\n\r\n"))
    assert part(a, "content")["evidence"] is None and part(a, "pcre")["evidence"] is None
    assert "does not show it" in a["why"][1]
    a = ask(db, alert())  # no payload at all
    assert part(a, "content")["evidence"] is None and all(not b["marks"] for b in a["evidence"])


@pytest.mark.parametrize("options, url, found", [
    ('content:"/etc"; startswith;', "/etc/x", "/etc"), ('content:"/etc"; startswith;', "/a/etc", None),
    ('content:".bin"; endswith;', "/a.bin", ".bin"), ('content:".bin"; endswith;', "/a.bin?x", None),
    ('content:"b"; offset:3; depth:2;', "/a/b", "b"), ('content:"b"; depth:3;', "/a/b", None),
    ('content:"a|3b|b"; ', "/a;b", "a;b"), ('content:"a\\;b";', "/a;b", "a;b"),
])
def test_positions_and_escapes(db, options, url, found):
    a = ask(db, alert(rule("http.uri; " + options), http={"url": url}))
    assert part(a, "http.uri")["evidence"] == found


def test_relative_conditions_try_another_first_match(db):
    text = rule('http.uri; content:"a"; content:"b"; within:2;')
    assert part(ask(db, alert(text, http={"url": "/a---b"})), 'content:"b"')["evidence"] is None
    assert part(ask(db, alert(text, http={"url": "/a---ab"})), 'content:"b"')["evidence"] == "b"


def test_old_modifiers_and_absent_text(db):
    a = ask(db, alert(rule('content:"curl"; http_user_agent; http.user_agent; content:!"McAfee"; content:!"curl";'), payload_printable=GET))
    assert part(a, "http_user_agent")["evidence"] == "curl"
    assert part(a, 'content:!"McAfee"')["evidence"] == "curl/8.14.1 (it is not in there)"
    assert part(a, 'content:!"curl"')["evidence"] is None
    a = ask(db, alert(rule('http.user_agent; content:!"McAfee";')))  # the field is not in the record
    assert part(a, "McAfee")["evidence"] is None


def test_bytes_behind_dots_need_more_than_dots(db):
    text = rule('content:"|7f|ELF"; content:"|00 00 00|";')
    a = ask(db, alert(text, payload_printable="abc.ELF......"))
    assert part(a, "ELF")["evidence"].startswith(".ELF (dots stand for")
    assert part(a, "00 00")["evidence"] is None
    real = b"\x7fELF\0\0\0"
    a = ask(db, alert(text, stream=0, packet=packet(24, real), payload_printable=".ELF..."))
    assert part(a, "00 00")["evidence"].startswith("...") and len([b for b in a["evidence"] if b["label"] == "Payload"]) == 1


def test_flags_come_from_the_packet_that_raised_the_alert(db):
    text = rule("flow:to_server; flags:S,12;", "alert tcp any any -> any any")
    assert "SYN" in part(ask(db, alert(text, stream=0, packet=packet(2))), "flags")["evidence"]
    assert part(ask(db, alert(text, stream=0, packet=packet(16))), "flags")["evidence"] is None
    assert part(ask(db, alert(text, stream=1, packet=packet(2))), "flags")["evidence"] is None
    assert part(ask(db, alert(text, stream=0, packet="not base64!")), "flags")["evidence"] is None


def test_a_count_says_only_what_is_stored(db):
    text = rule("detection_filter:track by_src, count 3, seconds 60;", "alert tcp any any -> any 22")
    a = alert(text, dport=22)
    db.add_events([zeek("conn", f"z{i}", ts=T0 - i, dport=22) for i in range(2)] + [zeek("conn", "old", ts=T0 - 90, dport=22),
                                                                                   zeek("conn", "web", ts=T0 - 1, dport=80)])
    got = ask(db, a)
    assert part(got, "detection_filter")["evidence"] is None and any("2 Zeek connection records from 10.77.0.10 to port 22" in w for w in got["why"])
    db.add_events([zeek("conn", "z9", ts=T0 - 9, dport=22)])
    got = ask(db, a)
    assert part(got, "detection_filter")["evidence"].startswith("3 Zeek connection records") and got["filters"]["rule"]


@pytest.mark.parametrize("pattern", ["(a+)+$", "(a|aa)*b", "(.*)*x", "(x+x+)+y", r"(\w+\s?)*z", "a" * 600, r"(a)\1+", "((a{1,30}){1,30}){1,30}b"])
def test_dangerous_patterns_are_refused(pattern):
    assert x._pcre(f"/{pattern}/") is None


def test_hostile_text_cannot_stall_a_pattern(db):
    text = rule('http.uri; pcre:"/a.*a.*b/"; pcre:"/a.+c.+d/"; pcre:"/\\s+a\\s+b/"; pcre:"/a[^b]*c/";')
    start = time.monotonic()
    ask(db, alert(text, http={"url": "ac " * 300_000}, payload_printable="a" * 1_000_000))
    ask(db, alert("alert " + " " * 100_000 + "(" * 10, payload_printable="(" * 100_000))
    assert time.monotonic() - start < 3


@pytest.mark.parametrize("broken", ["", "alert", "alert http any any -> any any (", 'alert http any any (msg:"x', "🦉 (;;;)", 7, None, ["x"],
                                    'alert http any any -> any any (content:"|zz|"; content; pcre:"/(/"; flags:; flow; threshold:x; bsize:a; within:q;)'])
def test_a_broken_rule_does_not_break_the_answer(db, broken):
    a = ask(db, alert(payload_printable=GET, alert={"rule": broken, "metadata": "?", "rev": "x"}, metadata=[], files="?", http=[], ssh=3))
    assert a["why"] and a["rule"]["name"] == "Rule"


def test_empty_records_keep_the_main_fields_as_null(db):
    bare = Event(id="b", ts=T0, source="security-onion", kind="alert", engine="suricata", dataset="alert", name="X", raw={})
    a = ask(db, bare)
    values = {f["label"]: f["value"] for f in a["fields"]}
    assert values["Source"] is None and values["Flow ID"] is None and values["Zeek UID"] is None and a["actor"] is None
    assert a["rule"]["text"] is None and a["rule"]["why_no_text"] and a["parts"] == []
    assert ask(db, bare.model_copy(update={"engine": "zeek", "name": "Naseej::Nothing"}))["rule"]["kind"] == "zeek-builtin"


def test_html_stays_text(db):
    a = ask(db, alert(rule('http.uri; content:"</script>";'), http={"url": "/%3Cscript%3E%00</script>"}))
    assert part(a, "script")["evidence"] == "</script>" and "\0" not in str([b["text"] for b in a["evidence"]])


def test_where_the_rule_text_comes_from(db):
    kept = {"content": rule('content:"x";'), "ruleset": "ETOPEN", "isEnabled": False,
            "overrides": [{"type": "suppress", "track": "by_src", "ip": "10.0.0.1", "isEnabled": True}, "junk"]}
    a = ask(db, alert(None, sid=2001), lookup=lambda sid: kept if sid == "2001" else None)
    assert a["rule"]["origin"] == "Security Onion detections, read-only" and a["rule"]["enabled"] is False and a["rule"]["ruleset"] == "ETOPEN"
    assert "switched off" in a["filters"]["tuning"][0] and "10.0.0.1" in a["filters"]["tuning"][1]
    a = ask(db, alert(None))
    assert a["rule"]["origin"] == "Naseej repository" and "sid:9000002" in a["rule"]["text"]
    a = ask(db, alert(None, sid=5))
    assert a["rule"]["text"] is None and a["rule"]["why_no_text"]


def test_a_failing_lookup_leaves_nulls_and_is_not_repeated(db):
    calls = []

    def down(sid):
        calls.append(sid)
        raise RuntimeError("down")
    a = ask(db, alert(), lookup=down)
    assert a["rule"]["enabled"] is None and a["rule"]["ruleset"] is None and "could not read" in a["filters"]["tuning"][0]
    x.rules(db, now=T0, lookup=down)
    assert len(calls) == 1


def test_active_suppressions_of_this_rule_are_tuning(db):
    db.put("suppression", "s", {"active": True, "scope": {"sid": 9000002}, "words": "silence this rule everywhere", "reason": "r", "expires": T0 + 999})
    db.put("suppression", "o", {"active": True, "scope": {"sid": 1}, "words": "other", "reason": "r", "expires": T0 + 999})
    db.put("suppression", "e", {"active": False, "scope": {"sid": 9000002}, "words": "ended", "reason": "r", "expires": T0 + 999})
    assert ask(db, alert())["filters"]["tuning"] == ["Active Naseej suppression: silence this rule everywhere. Reason: r"]


def test_beaconing_shows_the_thresholds_of_our_script_and_the_measured_values(db):
    a = ask(db, notice("Naseej::Beaconing", "10.77.0.20 contacted 10.77.0.233:8080/tcp 10 times, every 2.5 seconds", dst="10.77.0.233",
                       p=8080, sub="spread 0.06", suppress_for=3600.0, uid="U"))
    assert a["rule"]["kind"] == "zeek-script" and "event http_request" in a["rule"]["text"] and "tunnel_names" not in a["rule"]["text"]
    script = x.SCRIPT.read_text(encoding="utf-8")
    assert all(line in script for line in a["rule"]["text"].splitlines())  # an excerpt, nothing added
    assert [p["evidence"] for p in a["parts"]] == ["10 times", "spread 0.06", "every 2.5 seconds"]
    assert all(p["rule_text"] in a["rule"]["text"] for p in a["parts"]) and "60 minutes" in a["filters"]["rule"][0]
    assert a["why"][0] == "web-01 (10.77.0.20) contacted 10.77.0.233, port 8080, 10 times in a row, about every 2.5 seconds."
    assert "10.77.0.233" in a["next_steps"][0] and "web-01" in a["next_steps"][0]


def test_dns_tunnel_and_share_notices(db):
    long = "a" * 50 + ".t1.lab"
    db.add_events([zeek("dns", "d1", ts=T0 - 1, src="10.77.0.20", query="short.t1.lab"), zeek("dns", "d2", ts=T0 - 1, src="10.77.0.20", query=long)])
    a = ask(db, notice("Naseej::DNS_Tunnel", "10.77.0.20 looked up 20 different long names under t1.lab"))
    assert [p["evidence"] for p in a["parts"]] == ["20 different long names", long] and a["victim"] is None
    a = ask(db, notice("Naseej::Admin_Share", r"10.77.0.30 opened the administrative share \\10.77.0.23\ADMIN$", src="10.77.0.30", dst="10.77.0.23"))
    assert a["parts"][0]["evidence"] == r"\\10.77.0.23\ADMIN$" and a["false_positive"]["likely"] == "possible"


def test_builtin_notices_say_that_the_script_is_not_available(db):
    a = ask(db, notice("SSH::Password_Guessing", "10.77.0.10 appears to be guessing SSH passwords", src="10.77.0.10"))
    assert a["rule"]["kind"] == "zeek-builtin" and a["rule"]["text"] is None and "not available" in a["rule"]["why_no_text"]
    a = ask(db, notice("CaptureLoss::Too_Little_Traffic", "Only observed 0 TCP ACKs", src=""))
    assert "sensor itself" in a["why"][1]


def test_related_records_follow_the_connection(db):
    db.add_events([zeek("conn", "c", ts=T0 + 2, cid="c1", uid="U1", conn_state="SF", orig_bytes=9), zeek("http", "h", ts=T0 + 1, uid="U1"),
                   zeek("http", "no", uid="U2")])
    a = ask(db, alert(payload_printable=GET))
    assert [e["id"] for e in a["related"]] == ["h", "c"] and {f["label"]: f["value"] for f in a["fields"]}["Zeek UID"] == "U1"
    assert "state SF" in part(a, "flow")["evidence"]


def test_a_shared_folder_is_taken_from_the_zeek_record_of_the_connection(db):
    db.add_events([zeek("conn", "c", cid="c1", uid="U1"), zeek("smb_mapping", "m", uid="U1", path="\\\\h\\IPC$"),
                   zeek("smb_mapping", "m2", uid="U1", path="\\\\h\\ADMIN$")])
    text = rule('smb.share; content:"admin$"; nocase;', "alert smb any any -> any 445")
    assert part(ask(db, alert(text, app_proto="smb")), "smb.share")["evidence"].startswith("ADMIN$ (in Zeek's record")


def test_our_own_test_is_named_and_is_no_attack(db):
    db.log("canary_sent", ts=T0, data={"run": "canary-1", "start": T0 - 1, "end": T0 + 1, "client": "10.77.0.10", "server": "10.77.0.20",
                                       "token": "", "flows": [["tcp", "10.77.0.10", 4000, "10.77.0.20", 80]]})
    a = ask(db, alert(payload_printable=GET))
    assert a["own_test"] == "canary-1" and a["false_positive"]["likely"] == "yes" and "own test" in a["next_steps"][0]
    assert "is one of them" in a["filters"]["dashboard"][1]


def test_an_answer_from_the_server_keeps_the_sender_as_source(db):
    text = rule('file.data; content:"|7f|ELF"; startswith;', "alert http any any -> any any")
    a = ask(db, alert(text, sid=9000003, src="10.77.0.10", dst="10.77.0.20", direction="to_client",
                      payload_printable="HTTP/1.0 200 OK\r\nServer: n\r\n\r\n.ELF...."))
    assert part(a, "file.data")["evidence"].startswith(".ELF") and a["actor"] == "attacker" and "answered" in a["why"][0]
    assert "On web-01, find the downloaded file" in a["next_steps"][0]


def test_rules_list_ours_and_what_fired_in_the_last_day(db):
    db.add_events([alert(id="1", ts=T0 - 100), alert(id="2", ts=T0 - 50), alert(id="old", ts=T0 - 90_000, sid=77),
                   alert(rule('http.uri; content:"x";'), id="3", ts=T0 - 9, sid=5, name="ET X"), alert(id="hb", sid=9000099),
                   notice("CaptureLoss::Too_Little_Traffic", "m", src="", ts=T0 - 5)])
    rows = {r["key"]: r for r in x.rules(db, now=T0)}
    assert rows["9000002"]["count_24h"] == 2 and rows["9000002"]["last_alert"] == "2" and rows["9000002"]["last_seen"] == T0 - 50
    assert rows["9000001"]["count_24h"] == 0 and rows["9000001"]["last_alert"] is None and rows["9000001"]["ours"] and rows["9000001"]["text"]
    assert "“x”" in rows["5"]["plain"] and not rows["5"]["ours"] and "77" not in rows and "9000099" not in rows
    assert {"Naseej::Beaconing", "Naseej::DNS_Tunnel", "Naseej::Admin_Share", "SSH::Password_Guessing"} <= set(rows)


def test_rules_are_fast_and_lookups_are_remembered(db):
    payload = "A" * 3000
    db.add_events([alert(id=f"e{i}", ts=T0 - i, sid=1000 + i % 40, payload_printable=payload) for i in range(20_000)])
    calls, reads, read = [], [], db._read
    db._read = lambda *a: reads.append(a) or read(*a)
    x.rules(db, now=T0 + 1, lookup=lambda sid: calls.append(sid) or {"ruleset": "R"})
    assert len(reads) <= 1 + 40  # one summary and one alert per rule, never all 20,000
    x.rules(db, now=T0 + 1, lookup=lambda sid: calls.append(sid) or {"ruleset": "R"})
    assert len(calls) == len(set(calls)) == 46


@pytest.mark.parametrize("technique", list(x.TECHNIQUES))
def test_every_technique_has_concrete_steps(technique):
    means, steps = x.TECHNIQUES[technique]
    assert technique in x.inventory()["techniques"] and means and 3 <= len(steps) <= 5


def test_hostile_rules_are_refused_not_run():
    import re._parser as p
    assert x._steps(p.parse("(?:(?=a{2048})a)*b"), 4096) == float("inf")
    for count in ("\u00b2", "9" * 5000):
        assert x._looks_for(SQL.replace("classtype", f"threshold:type both, track by_src, count {count}, seconds 60; classtype"), "n")
