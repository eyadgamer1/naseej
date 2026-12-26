"""Captures are parsed into conversations, edited, and rendered back as valid packets."""
import time

import dpkt
import pytest

from naseej import pcap
from naseej.pcap import Flow, Msg

C, S = ("10.77.0.10", 40000), ("10.77.0.20", 80)


def http_flow(t=100.0):
    return Flow("tcp", C, S, [Msg(t, True, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), Msg(t + .1, False, b"HTTP/1.1 200 OK\r\n\r\n")])


def test_tcp_conversation_survives_a_round_trip(tmp_path):
    f = tmp_path / "a.pcap"
    pcap.write(f, pcap.render([http_flow()]))
    [got] = pcap.parse(f)
    assert (got.client, got.server) == (C, S)
    assert [(m.out, m.data) for m in got.msgs] == [(m.out, m.data) for m in http_flow().msgs]


def test_udp_round_trip(tmp_path):
    f = tmp_path / "a.pcap"
    pcap.write(f, pcap.render([Flow("udp", C, ("10.77.0.22", 53), [Msg(1.0, True, b"q"), Msg(1.1, False, b"r")])]))
    [got] = pcap.parse(f)
    assert [m.data for m in got.msgs] == [b"q", b"r"]


def test_rendered_checksums_are_correct(tmp_path):
    f = tmp_path / "a.pcap"
    pcap.write(f, pcap.render([http_flow()]))
    with open(f, "rb") as fh:
        for _, buf in dpkt.pcap.Reader(fh):
            ip = dpkt.ethernet.Ethernet(buf).data
            want_ip, want_tcp = ip.sum, ip.data.sum
            ip.sum = ip.data.sum = 0
            fresh = dpkt.ip.IP(bytes(ip))
            assert (fresh.sum, fresh.data.sum) == (want_ip, want_tcp)


def test_large_message_is_split_and_reassembled(tmp_path):
    flow = http_flow()
    flow.msgs[0].data = b"x" * 5000
    f = tmp_path / "a.pcap"
    pcap.write(f, pcap.render([flow]))
    assert b"".join(m.data for m in pcap.parse(f)[0].msgs if m.out) == b"x" * 5000


def test_retransmitted_segment_is_not_counted_twice(tmp_path):
    packets = pcap.render([http_flow()])
    data = next(p for p in packets if b"GET /" in p[1])
    f = tmp_path / "a.pcap"
    pcap.write(f, sorted([*packets, (data[0] + .01, data[1])]))
    assert [m.data for m in pcap.parse(f)[0].msgs if m.out] == [http_flow().msgs[0].data]


def test_unanswered_probe_keeps_its_packets(tmp_path):
    f = tmp_path / "a.pcap"
    probe = Flow("tcp", C, S, [], [(5.0, True, dpkt.tcp.TH_SYN), (5.1, False, dpkt.tcp.TH_RST | dpkt.tcp.TH_ACK)])
    pcap.write(f, pcap.render([probe]))
    assert [p[1:] for p in pcap.parse(f)[0].probes] == [p[1:] for p in probe.probes]


def test_rewrite_changes_addresses_ports_and_time():
    [f] = pcap.rewrite([http_flow(100.0)], {"10.77.0.10": "10.77.0.10", "10.77.0.20": "10.77.0.23"}, 50000, start=900.0)
    assert (f.client, f.server) == (("10.77.0.10", 50000), ("10.77.0.23", 80))
    assert [round(m.ts, 1) for m in f.msgs] == [900.0, 900.1]


def test_rewrite_refuses_an_address_outside_the_lab():
    with pytest.raises(ValueError, match="outside the lab"):
        pcap.rewrite([http_flow()], {"10.77.0.10": "10.77.0.10", "10.77.0.20": "8.8.8.8"}, 50000, start=0)


def test_community_id_matches_the_published_example():
    # Baseline from the community-id specification: 128.232.110.120:34855 -> 66.35.250.204:80 over TCP, seed 0.
    assert pcap.community_id("tcp", "128.232.110.120", 34855, "66.35.250.204", 80) == "1:LQU9qZlK+B5F3KDmev6m5PMibrg="


def test_oversized_capture_is_refused(tmp_path, monkeypatch):
    f = tmp_path / "a.pcap"
    pcap.write(f, pcap.render([http_flow()]))
    monkeypatch.setattr(pcap, "MAX_BYTES", 10)
    with pytest.raises(ValueError, match="too large"):
        pcap.parse(f)


def test_garbage_is_refused_with_a_clear_error(tmp_path):
    f = tmp_path / "a.pcap"
    f.write_bytes(b"not a capture at all, just text")
    with pytest.raises(ValueError, match="not a readable capture"):
        pcap.parse(f)


def test_a_stream_with_a_hole_does_not_stall_the_reader():
    stream, began = pcap._Stream(0), time.time()
    for i in range(20_000):
        assert stream.push(1_000 + i * 10, b"x" * 10) == b""
    assert time.time() - began < 5 and stream.pending
