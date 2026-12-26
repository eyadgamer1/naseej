"""Captures as editable conversations.

Packets are parsed into flows of messages. Rendering a flow builds a new, valid TCP or UDP exchange around those
messages, so edits that change lengths, ports or addresses never leave broken sequence numbers or checksums.
"""
import base64
import hashlib
import ipaddress
import re
import socket
import struct
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path

import dpkt
from dpkt.tcp import TH_ACK, TH_FIN, TH_PUSH, TH_SYN

LAB = ipaddress.ip_network("10.77.0.0/24")
MAX_BYTES = 64 * 1024 * 1024
MAX_PACKETS = 200_000
_IP_TEXT = re.compile(rb"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
Endpoint = tuple[str, int]


@dataclass
class Msg:
    ts: float
    out: bool  # client to server
    data: bytes


@dataclass
class Flow:
    proto: str
    client: Endpoint
    server: Endpoint
    msgs: list[Msg]
    probes: list[tuple[float, bool, int]] = field(default_factory=list)  # bare TCP flags, when no data was exchanged
    mss: int = 1400
    incomplete: bool = False

    @property
    def start(self) -> float:
        return min([m.ts for m in self.msgs] + [p[0] for p in self.probes])


class _Stream:
    """Puts one direction of a TCP connection back in order."""

    def __init__(self, seq: int):
        self.next, self.pending = seq, {}

    def push(self, seq: int, data: bytes) -> bytes:
        if len(self.pending) >= 200 and seq != self.next:
            return b""  # a hole that never fills; what is waiting marks the flow as incomplete
        self.pending[seq] = max(data, self.pending.get(seq, b""), key=len)
        out = b""
        for s in sorted(self.pending, key=lambda s: (s - self.next + 2**31) % 2**32):
            behind = (self.next - s + 2**31) % 2**32 - 2**31
            if behind < 0:
                break
            fresh = self.pending.pop(s)[behind:]
            out += fresh
            self.next = (self.next + len(fresh)) % 2**32
        return out


def parse(path: Path) -> list[Flow]:
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"{path.name} is too large to analyse (limit {MAX_BYTES // 2**20} MB)")
    flows: list[Flow] = []
    live: dict[tuple, tuple[Flow, dict[bool, _Stream]]] = {}
    try:
        with open(path, "rb") as fh:
            for n, (ts, buf) in enumerate(dpkt.pcap.Reader(fh)):
                if n >= MAX_PACKETS:
                    raise ValueError(f"{path.name} has more than {MAX_PACKETS} packets")
                _add(ts, buf, flows, live)
    except (dpkt.dpkt.Error, struct.error) as e:
        raise ValueError(f"{path.name} is not a readable capture") from e
    except ValueError as e:
        if "tcpdump" in str(e):
            raise ValueError(f"{path.name} is not a readable capture") from e
        raise
    for flow, streams in live.values():
        flow.incomplete |= any(s.pending for s in streams.values())
    for f in flows:
        if f.msgs:
            f.probes = []
    return [f for f in flows if f.msgs or f.probes]


def _add(ts: float, buf: bytes, flows: list[Flow], live: dict) -> None:
    ip = dpkt.ethernet.Ethernet(buf).data
    if not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, (dpkt.tcp.TCP, dpkt.udp.UDP)):
        return
    seg = ip.data
    a, b = (socket.inet_ntoa(ip.src), seg.sport), (socket.inet_ntoa(ip.dst), seg.dport)
    tcp = isinstance(seg, dpkt.tcp.TCP)
    key = (tcp, *sorted((a, b)))
    opening = tcp and seg.flags & TH_SYN and not seg.flags & TH_ACK
    if key not in live or (opening and live[key][0].msgs):
        # A reply seen first still names the lower-port side as the server.
        client, server = (a, b) if opening or a[1] >= b[1] else (b, a)
        flow = Flow("tcp" if tcp else "udp", client, server, [])
        flows.append(flow)
        live[key] = (flow, {})
    flow, streams = live[key]
    out = a == flow.client
    data = bytes(seg.data)
    if tcp:
        flow.probes.append((ts, out, seg.flags))
        if out not in streams:
            streams[out] = _Stream((seg.seq + bool(seg.flags & TH_SYN)) % 2**32)
        data = streams[out].push(seg.seq, data) if data else b""
    if not data:
        return
    last = flow.msgs[-1] if flow.msgs else None
    if tcp and last and last.out == out and ts - last.ts < 1:
        last.data += data
    else:
        flow.msgs.append(Msg(ts, out, data))


def _packet(flow: Flow, out: bool, layer) -> bytes:
    a, b = (flow.client, flow.server) if out else (flow.server, flow.client)
    layer.sport, layer.dport = a[1], b[1]
    src, dst = socket.inet_aton(a[0]), socket.inet_aton(b[0])
    ip = dpkt.ip.IP(src=src, dst=dst, p=6 if flow.proto == "tcp" else 17, data=layer, ttl=64)
    ip.len = len(ip)
    # Locally administered MACs that no lab machine owns, so real hosts never answer a replay.
    return bytes(dpkt.ethernet.Ethernet(src=b"\x02\x4e" + src, dst=b"\x02\x4e" + dst, data=ip))


def _render_flow(flow: Flow) -> list[tuple[float, bytes]]:
    packets: list[tuple[float, bytes]] = []
    if flow.proto == "udp":
        for m in flow.msgs:
            udp = dpkt.udp.UDP(data=m.data)
            udp.ulen = len(udp)
            packets.append((m.ts, _packet(flow, m.out, udp)))
        return packets
    seq = {True: 1000, False: 5000}
    clock = 0.0

    def send(ts: float, out: bool, flags: int, data: bytes = b"") -> None:
        nonlocal clock
        clock = max(ts, clock + 1e-5)
        opts = b"\x02\x04\x05\xb4" if flags & TH_SYN else b""
        ack = seq[not out] if flags & TH_ACK else 0
        tcp = dpkt.tcp.TCP(seq=seq[out], ack=ack, flags=flags, win=64240, opts=opts, data=data)
        tcp.off = 5 + len(opts) // 4
        packets.append((clock, _packet(flow, out, tcp)))
        seq[out] += len(data) + bool(flags & (TH_SYN | TH_FIN))

    if not flow.msgs:
        for ts, out, flags in flow.probes:
            send(ts, out, flags)
        return packets
    t0 = flow.msgs[0].ts - 0.0005
    send(t0, True, TH_SYN)
    send(t0, False, TH_SYN | TH_ACK)
    send(t0, True, TH_ACK)
    for m in flow.msgs:
        for i in range(0, len(m.data), flow.mss):
            send(m.ts, m.out, TH_PUSH | TH_ACK, m.data[i:i + flow.mss])
            send(m.ts, not m.out, TH_ACK)
    end = flow.msgs[-1].ts + 0.0005
    send(end, True, TH_FIN | TH_ACK)
    send(end, False, TH_FIN | TH_ACK)
    send(end, True, TH_ACK)
    return packets


def render(flows: list[Flow]) -> list[tuple[float, bytes]]:
    return sorted((p for f in flows for p in _render_flow(f)), key=lambda p: p[0])


def write(path: Path, packets: list[tuple[float, bytes]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as fh:
        w = dpkt.pcap.Writer(fh, snaplen=65535)
        for ts, buf in packets:
            w.writepkt(buf, ts)


def rewrite(flows: list[Flow], addresses: dict[str, str], first_port: int, start: float) -> list[Flow]:
    """Move conversations to other lab addresses, fresh client ports and a new start time."""
    for ip in addresses.values():
        if ipaddress.ip_address(ip) not in LAB:
            raise ValueError(f"{ip} is outside the lab network {LAB}")
    shift = start - min(f.start for f in flows)
    out = deepcopy(sorted(flows, key=lambda f: f.start))
    for i, f in enumerate(out):
        f.client = (addresses[f.client[0]], first_port + i)
        f.server = (addresses[f.server[0]], f.server[1])
        f.probes = [(ts + shift, o, fl) for ts, o, fl in f.probes]
        for m in f.msgs:
            m.ts += shift
            # Host headers and similar fields repeat the address as text.
            m.data = _IP_TEXT.sub(lambda x: addresses.get(x[0].decode(), x[0].decode()).encode(), m.data)
    return out


def community_id(proto: str, src: str, sport: int, dst: str, dport: int) -> str:
    a, b = (socket.inet_aton(src), sport), (socket.inet_aton(dst), dport)
    if b < a:
        a, b = b, a
    data = struct.pack("!H4s4sBBHH", 0, a[0], b[0], 6 if proto == "tcp" else 17, 0, a[1], b[1])
    return "1:" + base64.b64encode(hashlib.sha1(data).digest()).decode()
