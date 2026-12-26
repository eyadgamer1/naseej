"""Fray test: does an alert survive harmless changes to the same traffic?"""
import gzip
import random
import re
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path

from . import canary, pcap
from .model import Event
from .pcap import Flow

ATTACKER_SERVES = {"T1105", "T1071.001"}  # the attacker owns the server, so can pick its port
COUNTED = {"T1046", "T1110", "T1071.004"}  # smaller doses of these still achieve something
REQUEST = re.compile(rb"(GET|POST|PUT|HEAD) \S+ HTTP/1\.[01]\r\n")
# Not \b: the "20" of a "%20" counts as word characters.
SQL = re.compile(rb"(?<![A-Za-z])(UNION|ALL|SELECT|FROM|WHERE|AND|OR|CASE|WHEN|CAST)(?![A-Za-z])")


def _requests(flows: list[Flow]) -> list[pcap.Msg]:
    return [m for f in flows for m in f.msgs if m.out and REQUEST.match(m.data)]


def _edit_uri(flows: list[Flow], change: Callable[[bytes], bytes]) -> list[Flow] | str:
    changed = False
    for m in _requests(flows):
        line, rest = m.data.split(b"\r\n", 1)
        method, uri, version = line.split(b" ")
        new = change(uri)
        changed |= new != uri
        m.data = b" ".join((method, new, version)) + b"\r\n" + rest
    return flows if changed else "There is no SQL in this traffic to rewrite."


def port(flows, technique):
    if technique not in ATTACKER_SERVES:
        return "The service listens on the defender's port, so the attacker cannot move it."
    for f in flows:
        f.server = (f.server[0], 8443 if f.server[1] != 8443 else 9443)
    return flows


def slow(flows, _):
    if len(flows) < 5:
        return "The attack is over in a few connections, so its speed does not matter."
    t0 = min(f.start for f in flows)
    for f in flows:
        _move(f, (f.start - t0) * 19)
    return flows


def jitter(flows, _):
    if len(flows) < 5:
        return "There is no rhythm to disturb with so few connections."
    rng = random.Random(1)
    flows.sort(key=lambda f: f.start)
    shift, before = 0.0, flows[0].start
    for f in flows:
        gap, before = f.start - before, f.start
        shift += gap * rng.choice((-0.8, 0, 1.5, 3))
        _move(f, shift)
    return flows


def _move(f: Flow, by: float) -> None:
    f.probes = [(ts + by, o, fl) for ts, o, fl in f.probes]
    for m in f.msgs:
        m.ts += by


def letter_case(flows, _):
    share = "ADMIN$".encode("utf-16-le")
    if any(share in m.data for f in flows for m in f.msgs if m.out):
        for f in flows:
            for m in f.msgs:
                m.data = m.data.replace(share, "admin$".encode("utf-16-le"))
        return flows
    mixed = lambda x: bytes(c if i % 2 else c ^ 32 for i, c in enumerate(x[0]))  # noqa: E731
    return _edit_uri(flows, lambda uri: SQL.sub(mixed, uri))


def encoding(flows, _):
    return _edit_uri(flows, lambda uri: SQL.sub(lambda x: b"%%%02X" % x[0][0] + x[0][1:], uri))


def sql_comments(flows, _):
    # A comment separates words in SQL exactly as a space does.
    return _edit_uri(flows, lambda uri: uri.replace(b"%20", b"/**/") if SQL.search(uri) else uri)


def agent(flows, _):
    found = False
    browser = b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/140.0 Safari/537.36"
    for f in flows:
        for m in f.msgs:
            if m.out and REQUEST.match(m.data):
                m.data, n = re.subn(rb"(?i)(\r\nuser-agent: )[^\r\n]*", lambda x: x[1] + browser, m.data, count=1)
                found |= bool(n)
            elif m.out and m.data.startswith(b"SSH-2.0-"):
                m.data, found = re.sub(rb"^SSH-2\.0-[^\r\n]*", b"SSH-2.0-OpenSSH_9.9", m.data), True
    return flows if found else "This traffic does not name its client program."


def segments(flows, _):
    if not any(f.msgs and f.proto == "tcp" for f in flows):
        return "There is no TCP payload to split."
    for f in flows:
        f.mss = 24
    return flows


def header_order(flows, _):
    if not _requests(flows):
        return "This is not HTTP, so there are no headers to reorder."
    for m in _requests(flows):
        head, sep, body = m.data.partition(b"\r\n\r\n")
        first, *headers = head.split(b"\r\n")
        m.data = b"\r\n".join([first, *reversed(headers)]) + sep + body
    return flows


def fewer(flows, technique):
    if technique not in COUNTED:
        return "This attack does not depend on many attempts."
    flows.sort(key=lambda f: f.start)
    return flows[:max(1, len(flows) // 4)]


def dns_labels(flows, _):
    long_label = re.compile(rb"([\x28-\x3f])([a-z0-9]{40,63})", re.S)
    found = False

    def split(x):
        nonlocal found
        size = x[1][0]
        name, rest = x[2][:size], x[2][size:]
        if len(name) < size:
            return x[0]
        found = True
        half = size // 2
        return bytes([half]) + name[:half] + bytes([size - half]) + name[half:] + rest

    for f in flows:
        if f.server[1] == 53:
            for m in f.msgs:
                m.data = long_label.sub(split, m.data, count=1)
    return flows if found else "There are no long DNS names in this traffic."


def compress(flows, _):
    found = False
    for f in flows:
        for m in f.msgs:
            head, sep, body = m.data.partition(b"\r\n\r\n")
            if m.out or not head.startswith(b"HTTP/1.") or len(body) < 200:
                continue
            body, found = gzip.compress(body, mtime=0), True
            head = re.sub(rb"(?i)content-length: \d+", b"Content-Length: %d" % len(body), head)
            m.data = head + b"\r\nContent-Encoding: gzip" + sep + body
    return flows if found else "No file or page of a useful size is returned."


@dataclass(frozen=True)
class Variation:
    title: str
    effect: str  # why the attack still works
    change: Callable[[list[Flow], str], list[Flow] | str]

    def make(self, flows: list[Flow], technique: str) -> list[Flow] | str:
        return self.change(deepcopy(flows), technique)


VARIATIONS = {
    "port": Variation("Different port", "The attacker runs the same server elsewhere.", port),
    "slow": Variation("20 times slower", "The same connections, spread over a longer time.", slow),
    "jitter": Variation("Irregular timing", "The same connections with uneven pauses.", jitter),
    "letter-case": Variation("Letter case", "SQL and Windows share names ignore case.", letter_case),
    "encoding": Variation("Percent-encoding", "The web server decodes the request to the same text.", encoding),
    "sql-comments": Variation("Comments for spaces", "The database reads a comment as a space.", sql_comments),
    "agent": Variation("Different client name", "The client name is only a label.", agent),
    "segments": Variation("Tiny packets", "The receiver joins the pieces again.", segments),
    "header-order": Variation("Header order", "HTTP does not care about header order.", header_order),
    "fewer": Variation("A quarter of the attempts", "Fewer tries, and still useful to an attacker.", fewer),
    "dns-labels": Variation("Shorter DNS labels", "The same data, cut into two labels.", dns_labels),
    "compress": Variation("Compressed reply", "The client unpacks the same file.", compress),
}


def key(e: Event) -> int | str:
    return e.sid or e.name


def test_alert(engine, capture: Path, technique: str, alert: Event, work: Path, sensor_sids: set[int] | None = None,
               step=lambda _: None) -> dict:
    """Score one alert. `sensor_sids`: what Security Onion raised for the same capture, if that is known."""
    step("Checking the shadow engine against the original")
    base = [e for e in engine.run(capture) if e.kind == "alert" and not canary.is_heartbeat(e)]
    result = {"alert": alert.id, "signature": alert.name, "key": key(alert), "technique": technique,
              "capture": capture.name, "parity": "not checked", "held": None, "total": None, "variations": [],
              "escaped": []}
    shadow_sids = {e.sid for e in base if e.sid}
    if sensor_sids is not None:
        result["parity"] = "same" if shadow_sids == sensor_sids else "differs"
        result["only_sensor"] = sorted(sensor_sids - shadow_sids)
        result["only_shadow"] = sorted(shadow_sids - sensor_sids)
    if key(alert) not in {key(e) for e in base}:
        result["parity"] = "differs"
    if result["parity"] == "differs":
        return result
    # Informational notices would not make anyone look, so they do not count as coverage.
    covering = {key(e): e.name for e in base if e.severity <= 2 or key(e) == key(alert)}
    flows = pcap.parse(capture)
    work.mkdir(parents=True, exist_ok=True)
    held = total = 0
    for vid, v in VARIATIONS.items():
        row = {"id": vid, "title": v.title, "effect": v.effect, "applies": False}
        result["variations"].append(row)
        made = v.make(flows, technique)
        if isinstance(made, str):
            row["reason"] = made
            continue
        step(f"Trying: {v.title.lower()}")
        file = work / f"{vid}.pcap"
        pcap.write(file, pcap.render(made))
        seen = {key(e) for e in engine.run(file) if e.kind == "alert"}
        ok = key(alert) in seen
        others = [name for k, name in covering.items() if k in seen and k != key(alert)]
        row |= {"applies": True, "held": ok, "others": others}
        total, held = total + 1, held + ok
        if not ok and not others:
            result["escaped"].append(vid)
    return result | {"held": held, "total": total}


test_alert.__test__ = False  # not a pytest test
