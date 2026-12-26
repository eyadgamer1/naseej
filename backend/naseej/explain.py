"""Why an alert was raised: the rule, its conditions, and the parts of the stored record that meet them.

Rule texts and records come from outside. Nothing here is executed, and a match is only claimed when it was found.
"""
import base64
import re
import time
import warnings
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from re import _parser  # shortcut: private, but the only reliable view of a pattern; check again on a new Python
from urllib.parse import unquote

import dpkt

from .canary import HEARTBEAT_SID, Labels, expected, is_heartbeat
from .config import ROOT, Settings, host_name, inventory
from .db import DB
from .model import Event
from .threads import GAP

LIMIT = 4096  # characters of a record that are searched and shown
RULE_LIMIT = 20_000
WORK = 1.4e8  # the most steps one regular expression may need in the worst case
PATIENCE = 0.5  # seconds for all regular expressions of one answer
OURS = ROOT / "detections/suricata/naseej.rules"
SCRIPT = ROOT / "detections/zeek/naseej.zeek"
BYTES = " (the numbers between | and | are bytes)"
DOTS = " (dots stand for bytes that cannot be printed)"

# Technique: what it means, then what to do. {host} is the machine to protect, {other} the machine it talked to.
TECHNIQUES = {
    "T1046": ("One computer that tries many ports quickly is usually looking for open services. This is called a network scan.", [
        "Find out who runs {other}, and whether a scan was planned.",
        "In the Zeek conn records, see which ports on {host} answered.",
        "On {host}, switch off or block services that nobody needs.",
        "Look for later alerts from {other}. An attack often follows a scan."]),
    "T1110": ("Many fast logins by a program are a sign that someone is guessing passwords.", [
        "Read the login log on {host}. Look for a successful login from {other}.",
        "In the Zeek ssh records, look for auth_success with the value true.",
        "If a login worked, end that session and change the password.",
        "Allow SSH only from known addresses, and use keys instead of passwords."]),
    "T1190": ("Attackers put commands into a web address to make the web application reveal or change data.", [
        "Read the web address in the evidence. See which page and which field were attacked.",
        "In the web server log on {host}, find the same request. See if it was answered normally and how much was sent back.",
        "Check that the web application never builds database commands from text that a visitor sends.",
        "Look for other alerts from {other}."]),
    "T1071.001": ("A program that contacts the same server at regular times may be waiting for commands. This is called beaconing.", [
        "On {host}, find the program that contacts {other}.",
        "Ask if {other} belongs to software that you know, for example an update service.",
        "If nobody knows the program, take {host} off the network and keep it for investigation.",
        "Check if other computers contact {other} too."]),
    "T1071.004": ("Many long, changing names under one domain can carry hidden data inside DNS questions. This is called DNS tunnelling.", [
        "On {host}, find the program that looks up these names.",
        "Find out who owns the domain in the notice, and if any known software uses it.",
        "If the domain is unknown, block it on your DNS server.",
        "Look for other traffic that left {host} at the same time."]),
    "T1105": ("After a break-in, attackers often download their tools to the computer.", [
        "On {host}, find the downloaded file. Do not run it.",
        "Compute the hash of the file and compare it with a list of known malware.",
        "Find out which user or program on {host} started the download.",
        "Find out who runs {other}, and why it offers programs."]),
    "T1021.002": ("ADMIN$ and C$ are hidden shares for administrators. With a stolen password, an attacker can use them to move to the "
                  "next computer.", [
        "Ask the person who uses {other} if they did administrator work at that time.",
        "In the Zeek smb_files records, see which files were copied to {host}.",
        "On {host}, look for new services and new programs.",
        "If nobody can explain it, change the password of the account that was used."]),
    "T1048.003": ("Someone may be copying private data out of the network without encryption.", [
        "Read the payload in the evidence. Check if the data is real and private.",
        "Find out who runs {other}, the computer that received the data.",
        "On {host}, find the program and the user that sent the data.",
        "If the data is private, block the connection and tell the person who is responsible for data protection."]),
}
GENERAL = ["Read the rule and compare it with the evidence above.",
           "Find out what {host} and {other} do, and if this traffic is normal between them.",
           "Read the related Zeek records of the same connection.",
           "Look for other alerts from the same address in the same 10 minutes."]
SENSOR = ["In the Lab view, check that the heartbeats of both sensors arrive.",
          "Check that the network card of the sensor receives the traffic of the lab.",
          "You do not need to change anything on the other computers because of this notice."]
PLAIN = {
    9000001: "Looks for a login program built on libssh that connects to SSH again and again from one address.",
    9000002: "Looks for the database command UNION SELECT in a web address.",
    9000003: "Looks for a Linux program that a computer inside the network sends over HTTP.",
    9000004: "Looks for a computer that opens the hidden administrator share ADMIN$ on another computer.",
    9000005: "Looks for a list of payment card numbers that is sent without encryption.",
    9000006: "Looks for one address that asks for very many connections within a few seconds.",
    "Naseej::Beaconing": "Looks for a computer that contacts the same web server at nearly equal times.",
    "Naseej::DNS_Tunnel": "Looks for a computer that looks up many different long names under one domain.",
    "Naseej::Admin_Share": "Looks for a computer that opens a hidden administrator share (ADMIN$ or C$) on another computer.",
    "SSH::Password_Guessing": "Looks for one address with many failed SSH logins.",
    "CaptureLoss::Too_Little_Traffic": "Watches the sensor itself. It reports when Zeek sees too little traffic to check its own work.",
    "CaptureLoss::Too_Much_Loss": "Watches the sensor itself. It reports when Zeek misses too much of the traffic.",
}

# Suricata's name for a part of the traffic: (in a sentence, as a heading)
PLACES = {
    "": ("the data", "Payload"), "http.uri": ("the web address", "Web address"),
    "http.uri.raw": ("the web address", "Web address as sent"), "http.method": ("the HTTP method", "HTTP method"),
    "http.user_agent": ("the program name (user agent)", "User agent"), "http.host": ("the host name", "Host"),
    "http.host.raw": ("the host name", "Host"), "http.request_line": ("the request line", "Request line"),
    "http.header": ("the HTTP headers", "HTTP headers"), "http.request_body": ("the body of the request", "Request body"),
    "http.response_body": ("the body of the answer", "Response body"), "http.cookie": ("the cookie", "Cookie"),
    "http.stat_code": ("the status code", "Status code"), "http.server": ("the server name", "Server"),
    "http.content_type": ("the content type", "Content type"), "http.referer": ("the referring page", "Referer"),
    "file.data": ("the file", "File contents"), "file.name": ("the file name", "File name"),
    "ssh.software": ("the name of the SSH program", "SSH program"), "ssh.proto": ("the SSH version", "SSH version"),
    "smb.share": ("the name of the shared folder", "Shared folder"), "smb.named_pipe": ("the name of the pipe", "Named pipe"),
    "dns.query": ("the name that was looked up", "DNS name"), "tls.sni": ("the server name in the TLS greeting", "TLS server name"),
    "tls.cert_subject": ("the certificate owner", "Certificate subject"),
    "tls.cert_issuer": ("the certificate issuer", "Certificate issuer"),
}
PATHS = {"smb.named_pipe": ("smb", "named_pipe"), "tls.sni": ("tls", "sni"), "tls.cert_subject": ("tls", "subject"),
         "tls.cert_issuer": ("tls", "issuerdn"), "dns.query": ("dns", "query", "rrname"), "file.name": ("files", "filename"),
         "smb.share": ("smb", "share")}
HEADERS = {"http.user_agent": "User-Agent", "http.host.raw": "Host", "http.referer": "Referer", "http.accept": "Accept",
           "http.content_type": "Content-Type", "http.cookie": "Cookie", "http.server": "Server"}
ALIASES = {"file_data": "file.data", "pkt_data": "", "dns_query": "dns.query", "tls_sni": "tls.sni", "filename": "file.name",
           "http.uri.raw": "http.uri.raw", "http.header.raw": "http.header", "tls.subject": "tls.cert_subject",
           "tls.issuerdn": "tls.cert_issuer", "http_client_body": "http.request_body", "http_server_body": "http.response_body",
           "http_raw_uri": "http.uri.raw", "http_raw_header": "http.header", "http_raw_host": "http.host.raw",
           "http_uri": "http.uri", "http_method": "http.method", "http_header": "http.header", "http_cookie": "http.cookie",
           "http_user_agent": "http.user_agent", "http_host": "http.host", "http_stat_code": "http.stat_code"}
PCRE_PLACES = {"U": "http.uri", "I": "http.uri.raw", "H": "http.header", "P": "http.request_body", "C": "http.cookie",
               "M": "http.method", "V": "http.user_agent", "W": "http.host"}
MODIFIERS = {"nocase", "depth", "offset", "distance", "within", "startswith", "endswith", "fast_pattern", "rawbytes"}
NOT_CONDITIONS = {"msg", "sid", "rev", "gid", "classtype", "reference", "metadata", "priority", "target", "prefilter"}
TRANSFORMS = {"dotprefix", "to_md5", "to_sha1", "to_sha256", "url_decode", "xor", "to_lowercase", "to_uppercase",
              "strip_whitespace", "compress_whitespace", "header_lowercase", "strip_pseudo_headers", "from_base64",
              "pcrexform", "domain", "tld", "casechange", "luaxform"}
KEYWORDS = {
    "isdataat": "There must be enough data at this point.", "byte_test": "A number inside the data is compared with a fixed value.",
    "byte_jump": "The rule skips forward by a number that it reads from the data.",
    "byte_extract": "The rule reads a number from the data and uses it later.",
    "itype": "The ICMP message must have this type.", "icode": "The ICMP message must have this code.",
    "ttl": "The time-to-live value of the packet is checked.", "window": "The TCP window size is checked.",
    "xbits": "The rule sets or checks a mark on an address.", "hostbits": "The rule sets or checks a mark on an address.",
    "app-layer-protocol": "The application protocol is checked.", "fileext": "The file must have this ending.",
    "filesize": "The size of the file is checked.", "filemagic": "The type of the file is checked.",
    "geoip": "The country of the address is checked.",
}
FLAGS = {"F": ("FIN", 1), "S": ("SYN", 2), "R": ("RST", 4), "P": ("PSH", 8), "A": ("ACK", 16), "U": ("URG", 32)}
PROTOCOLS = {"ftp-data": "FTP data", "tcp-pkt": "TCP", "tcp-stream": "TCP", "pkthdr": "IP"}


@dataclass
class Buf:
    """A part of the record. In an inexact one the sensor already replaced every unprintable byte with a dot."""
    name: str
    text: str
    exact: bool = True
    wide: bool = False  # two bytes per letter, as Windows writes text
    whole: bool = True
    ascii: bool = False  # show it as the sensor does: everything outside ASCII is a dot
    note: str = ""
    label: str = ""

    def __post_init__(self):
        self.whole = self.whole and len(self.text) <= LIMIT
        self.text = self.text[:LIMIT]
        self.label = self.label or _place(self.name)[1]
        self.shown = "".join(c if c in "\r\n" or c.isprintable() and (c.isascii() or not self.ascii) else "." for c in self.text)


@dataclass
class Cond:
    kind: str
    value: str
    start: int
    end: int
    buf: str = ""
    neg: bool = False
    mods: dict = field(default_factory=dict)
    text: str = ""
    span: tuple[Buf, int, int] | None = None
    evidence: str | None = None


# --- the record -------------------------------------------------------------------------------------------------------

def _at(raw, *path) -> str | None:
    """A text or number deep in a record of unknown shape."""
    for key in path:
        raw = raw[0] if isinstance(raw, list) and raw else raw
        raw = raw.get(key) if isinstance(raw, dict) else None
    raw = raw[0] if isinstance(raw, list) and raw else raw
    return str(raw) if isinstance(raw, str | int | float) and not isinstance(raw, bool) and raw != "" else None


def _num(value) -> float | None:
    return value if isinstance(value, int | float) and not isinstance(value, bool) else None


def _who(ip: str) -> str:
    name = host_name(ip)
    return f"{name} ({ip})" if name != ip else ip


def _place(name: str) -> tuple[str, str]:
    return PLACES.get(name, (f"the field {name}", name))


def _packet(raw: dict):
    """The TCP or UDP part of the packet that raised the alert. In a stream the stored packet is a different one."""
    if raw.get("stream") != 0 or not isinstance(raw.get("packet"), str):
        return None
    try:
        return dpkt.ethernet.Ethernet(base64.b64decode(raw["packet"][:100_000])).data.data
    except Exception:  # bytes from the wire can break the parser in any way
        return None


REQUEST = re.compile(r"^([A-Z]{3,10}) (\S+) (HTTP/\d\.\d)\r?$", re.M)
ANSWER = re.compile(r"^HTTP/\d\.\d (\d{3})[^\r\n]*", re.M)


def _header(text: str, name: str) -> str | None:
    m = re.search(rf"^{name}:[ \t]*([^\r\n]*)\r?\n", text, re.M | re.I)
    return m[1].strip() if m else None


def _decoded(url: str) -> str:
    return unquote(url, encoding="latin-1")


def _buffers(alert: Event, related: list[Event]) -> dict[str, list[Buf]]:
    """Every part of the traffic that this record really holds, under Suricata's name for it."""
    raw, out = alert.raw, {}

    def add(name: str, text: str | None, **kw) -> None:
        if text:
            out.setdefault(name, []).append(Buf(name, text[:LIMIT + 1], **kw))

    payload = raw.get("payload_printable")
    payload = payload[:LIMIT * 2] if isinstance(payload, str) else ""
    try:
        sent = bytes(_packet(raw).data).decode("latin-1")
    except Exception:  # no packet, or one without data
        sent = ""
    add("", sent, ascii=True)
    if payload and not (sent and out[""][0].shown == payload):
        add("", payload, exact=False, whole=len(payload) < LIMIT - 96)  # the sensor stores about 4 kB

    def url(text: str | None, whole: bool = True) -> None:
        if text:
            text = text[:LIMIT + 1]
            decoded = _decoded(text)
            add("http.uri", decoded, exact=False, whole=whole, label="Web address" + (", decoded" if decoded != text else ""))
            add("http.uri.raw", text, whole=whole)

    url(_at(raw, "http", "url"))
    for name, key in (("http.host", "hostname"), ("http.user_agent", "http_user_agent"), ("http.method", "http_method"),
                      ("http.stat_code", "status"), ("http.referer", "http_refer"), ("http.content_type", "http_content_type"),
                      ("http.request_body", "http_request_body_printable"),
                      ("http.response_body", "http_response_body_printable")):
        add(name, _at(raw, "http", key), exact="body" not in name)
    requests = list(REQUEST.finditer(payload))[:20]
    for m, after in zip(requests, [*requests[1:], None]):
        head, end, body = payload[m.end():after.start() if after else None].partition("\r\n\r\n")
        add("http.request_line", m[0].strip())
        if "http" not in raw:
            url(m[2])
            add("http.method", m[1])
            add("http.host", re.sub(r":\d+$", "", (_header(head + end, "Host") or "").lower()))
            for name, header in HEADERS.items():
                add(name, _header(head + end, header), exact=False)
        add("http.header", head.lstrip("\r\n"), exact=False, whole=bool(end))
        add("http.request_body", body, exact=False)
        if raw.get("direction") == "to_server":
            add("file.data", body, exact=False)
    if not requests and (m := ANSWER.match(payload)):
        head, _, body = payload[m.end():].partition("\r\n\r\n")
        add("http.stat_code", m[1])
        add("http.header", head.lstrip("\r\n"), exact=False)
        add("http.server", _header(head + "\r\n", "Server"), exact=False)
        add("http.response_body", body, exact=False, whole=False)
    if raw.get("direction") == "to_client":
        for b in out.get("http.response_body", []):
            add("file.data", b.text, exact=False, whole=b.whole)
    if raw.get("app_proto") == "ftp-data":
        add("file.data", payload, exact=False, whole=False)

    side = "server" if raw.get("direction") == "to_client" else "client"
    greeting = re.match(r"SSH-(\d\.\d+)-([^\r\n]+)", payload)
    add("ssh.software", _at(raw, "ssh", side, "software_version") or (greeting and greeting[2]))
    add("ssh.proto", _at(raw, "ssh", side, "proto_version") or (greeting and greeting[1]))
    for name, path in PATHS.items():
        add(name, _at(raw, *path))
    if "smb.share" not in out:
        for z in related:
            if z.dataset == "smb_mapping":
                add("smb.share", _at(z.raw, "path"), note=" (in Zeek's record of the same connection)")
        add("smb.share", payload if raw.get("app_proto") == "smb" else None, exact=False, wide=True, whole=False, label="Payload")
    return out


# --- the rule ---------------------------------------------------------------------------------------------------------

def parse(rule: str) -> tuple[dict | None, list[Cond]]:
    """The header and the conditions of a Suricata rule. What cannot be read is left out, never guessed."""
    rule = rule[:RULE_LIMIT]
    begin = rule.find("(")
    head = re.match(r"\s*(?:#\s*)?(\w+)\s+([\w.-]+)\s+(\S.*)", rule[:max(0, begin)].rstrip())
    if not head:
        return None, []
    ends = re.sub(r",\s+", ",", head[3]).split()
    header = {"action": head[1], "protocol": head[2].lower(), "first": rule[head.start(1):head.end(2)], "ends": head[3],
              "addresses": ends if len(ends) == 5 and ends[2] in ("->", "<>", "=>") else None}
    conds: list[Cond] = []
    buf, buf_start, changed, last = "", None, False, None
    for name, value, start, end in _options(rule, begin + 1):
        if name in MODIFIERS and last:
            last.mods[name], last.end = value, end
        elif name in ALIASES and name.startswith("http_") and last and value is None:
            last.buf, last.end = ALIASES[name], end
        elif name in TRANSFORMS:
            changed = changed or name != "dotprefix"  # a changed text is not in the record
        elif value is None and (name in ALIASES or name in PLACES or "." in name):
            buf, buf_start, changed, last = ALIASES.get(name, name), start, False, None
        elif name not in NOT_CONDITIONS and name not in MODIFIERS:
            kind = {"threshold": "limit", "detection_filter": "limit"}.get(name, name)
            c = Cond(kind, value or "", start, end, buf="?" + buf if changed else buf, mods={"keyword": name})
            if kind in ("content", "pcre"):
                c.neg = c.value.startswith("!")
                c.value = c.value.lstrip("! ").strip()
                c.value = c.value[1:-1] if len(c.value) > 1 and c.value[0] == c.value[-1] == '"' else c.value
                last = c if kind == "content" else None
                if buf_start is not None:
                    c.start = buf_start
            else:
                last = None
            buf_start = None if kind in ("content", "pcre", "bsize") else buf_start
            conds.append(c)
    for c in conds:
        c.text = rule[c.start:c.end]
    return header, conds[:200]


def _options(rule: str, at: int):
    """(name, value, start, end) of each option. A semicolon ends one, except in quotes or after a backslash."""
    start, quoted = at, False
    while at < len(rule):
        c = rule[at]
        if c == "\\":
            at += 1
        elif c == '"':
            quoted = not quoted
        elif c == ";" and not quoted:
            start += len(rule[start:at]) - len(rule[start:at].lstrip())
            name, colon, value = rule[start:at].partition(":")
            if name.strip():
                yield name.strip().lower(), value.strip() if colon else None, start, start + len(rule[start:at].rstrip())
            start = at + 1
        at += 1


def _bytes(value: str) -> bytes | None:
    """The bytes a `content` stands for: |7f| is hexadecimal, a backslash keeps the next character."""
    out = b""
    for i, piece in enumerate(value.split("|")):
        try:
            out += bytes.fromhex(piece) if i % 2 else re.sub(r"\\(.)", r"\1", piece).encode()
        except ValueError:
            return None
    return out or None


def _shown(value: str) -> str:
    data = _bytes(value) or b""
    if all(32 <= b < 127 for b in data):
        return f"“{data.decode()}”"
    letters = data.replace(b"\0", b"")
    if len(letters) > 1 and all(32 <= b < 127 for b in letters) and len(letters) <= data.count(0) + 1 <= len(letters) + 2:
        return f"“{letters.decode()}” with two bytes per letter"
    return f"“{value}”{BYTES}"


def _steps(tree, n: int) -> float:
    """The most ways this pattern can split `n` characters. Nested repeats give infinity."""
    ways = 1.0
    for op, arg in tree:
        name = str(op)
        if name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            low, high, body = arg
            high = min(int(high), n)
            inner = _steps(body, n)
            if inner > 1 and high > 4:
                return float("inf")
            ways *= sum(inner ** k for k in range(low, high + 1)) if inner > 1 else max(1, high - low + 1)
        elif name == "BRANCH":
            ways *= sum(_steps(b, n) for b in arg[1])
        elif name in ("ASSERT", "ASSERT_NOT"):  # reads the same characters again
            ways *= max(2, _steps(arg[-1], n))
        elif name == "SUBPATTERN":
            ways *= _steps(arg[-1], n)
        elif name == "ATOMIC_GROUP":
            ways *= _steps(arg, n)
        elif name in ("GROUPREF", "GROUPREF_EXISTS"):
            return float("inf")
    return ways


@lru_cache(256)
def _pcre(value: str) -> tuple[re.Pattern, str, int] | None:
    """A `pcre` as a Python pattern, its Suricata flags, and how much text it may search. None: not safe or not the same."""
    m = re.fullmatch(r"/(.*)/([A-Za-z]*)", value, re.S)
    if not m or len(m[1]) > 500 or re.search(r"\[\[:|\\[QEKRGXzZhHvVNpP]|\\[gkx]\{|\(\?[RP&0-9|C]|\(\*", m[1]):
        return None
    if set(m[2]) - set("ismxRBO") - set(PCRE_PLACES):
        return None
    flags = re.A
    for letter, flag in (("i", re.I), ("s", re.S), ("m", re.M), ("x", re.X)):
        flags |= flag if letter in m[2] else 0
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree, pattern = _parser.parse(m[1], flags), re.compile(m[1], flags)
        size = next((n for n in (4096, 2048, 1024, 512, 256) if n * _steps(tree, n) <= WORK), None)
    except (re.error, RecursionError, OverflowError):
        return None
    return (pattern, m[2], size) if size else None


def _content(c: Cond, buf: Buf) -> re.Pattern | None:
    data = _bytes(c.value)
    if not data:
        return None
    known = [b for b in data if 32 <= b < 127 or b in (10, 13)]
    if not buf.exact and len(known) < len(data) and len([b for b in known if b != 46]) < 2:
        return None  # a few dots prove nothing
    if buf.wide and len(known) < len(data):
        return None
    dot = r"(?:%s|\.)"
    one = [re.escape(chr(b)) if buf.exact or b in known else dot % re.escape(chr(b)) for b in data]
    return re.compile((dot % r"\x00" if buf.wide else "").join(one), re.A | (re.I if "nocase" in c.mods else 0))


def _spans(c: Cond, buf: Buf, last: int | None, deadline: float):
    """Where a condition is met, given the end of the match before it."""
    text, mods = buf.text, c.mods
    if c.kind == "pcre":
        found = _pcre(c.value) if time.monotonic() < deadline else None
        if not found or ("R" in found[1] and last is None):
            return
        pattern, flags, size = found
        begin, near = 0, max(0, (last or 0) - size // 2)
        if "R" in flags:
            text, begin = text[last:], last  # so that ^ means the end of the match before
        elif len(text) > size and not re.search(r"(?<!\[)\^", pattern.pattern):
            begin, text = near, text[near:]  # long text: look around the match before
        if len(text) > size and re.search(r"\$|\\b|\(\?<?!", pattern.pattern):
            return
        if m := pattern.search(text[:size]):
            yield begin + m.start(), begin + m.end()
        return
    pattern = _content(c, buf)
    if not pattern:
        return
    try:
        low, high = int(mods.get("offset") or 0), len(text)
        if "depth" in mods:
            high = low + int(mods["depth"])
        if "distance" in mods or "within" in mods:
            if last is None:
                return
            low = max(0, last + int(mods.get("distance") or 0))
            if "within" in mods:
                high = last + int(mods.get("distance") or 0) + int(mods["within"])
    except (TypeError, ValueError):  # a value that another keyword reads from the traffic
        return
    for _ in range(50):
        m = pattern.search(text, low, max(0, min(high, len(text))))
        if not m or ("startswith" in mods and m.start()):
            return
        if "endswith" not in mods or (buf.whole and m.end() == len(text)):
            yield m.start(), m.end()
        low = m.start() + 1


def _search(conds: list[Cond], buf: Buf, deadline: float) -> list[tuple[int, int] | None]:
    """The best way to place all conditions on one part of the record, in the order of the rule."""
    best: list = [None] * len(conds)
    budget = [400]

    def go(i: int, last: int | None, got: list) -> bool:
        nonlocal best
        if i == len(conds):
            if sum(map(bool, got)) > sum(map(bool, best)):
                best = got
            return all(g or c.neg for g, c in zip(got, conds))
        if not conds[i].neg:
            for span in _spans(conds[i], buf, last, deadline):
                budget[0] -= 1
                if span[1] > span[0] and go(i + 1, span[1], [*got, span]):
                    return True
                if budget[0] < 0:
                    return False
        return go(i + 1, last if conds[i].neg else None, [*got, None])

    go(0, None, [])
    return best


def _quote(buf: Buf, start: int, end: int, limit: int = 300) -> str:
    text = buf.shown[start:end]
    return text[:limit] + ("..." if len(text) > limit else "")


def _match_texts(conds: list[Cond], bufs: dict[str, list[Buf]]) -> None:
    groups: dict[str, list[Cond]] = {}
    deadline = time.monotonic() + PATIENCE
    for c in conds:
        if c.kind == "pcre" and (found := _pcre(c.value)) and (letters := set(found[1]) & set(PCRE_PLACES)):
            c.buf = PCRE_PLACES[letters.pop()]
        if c.kind in ("content", "pcre"):
            groups.setdefault(c.buf, []).append(c)
    for name, group in groups.items():
        best: tuple[int, Buf | None, list] = (0, None, [])
        for buf in bufs.get(name, []):
            spans = _search(group, buf, deadline)
            if sum(map(bool, spans)) > best[0]:
                best = sum(map(bool, spans)), buf, spans
        for c, span in zip(group, best[2]):
            if span:
                c.span = best[1], *span
                text = _quote(*c.span)
                c.evidence = text + (DOTS if "." in text and not re.fullmatch(r"[ -~\s]*", best[1].text[slice(*span)])
                                     or _hidden(c, best[1]) else "") + best[1].note
        field_ = bufs.get(name, [])
        for c in group:
            # Only a short field that is stored completely can show that something is absent.
            if c.neg and name and time.monotonic() < deadline and len(field_) == 1 and field_[0].whole and not field_[0].wide and _absent(c, field_[0]):
                c.evidence = f"{_quote(field_[0], 0, LIMIT, 200)} (it is not in there)"


def _hidden(c: Cond, buf: Buf) -> bool:
    return buf.wide or (c.kind == "content" and not buf.exact and any(not 32 <= b < 127 and b not in (10, 13) for b in _bytes(c.value)))


def _absent(c: Cond, buf: Buf) -> bool:
    if c.kind == "content":
        pattern = _content(c, buf)
        return bool(pattern) and not pattern.search(buf.text)
    found = _pcre(c.value)
    return bool(found) and "R" not in found[1] and len(buf.text) <= found[2] and not found[0].search(buf.text)


# --- conditions in plain words ----------------------------------------------------------------------------------------

def _address(a: str) -> str:
    known = {"any": "any address", "$HOME_NET": "an address that the sensor protects ($HOME_NET)",
             "$EXTERNAL_NET": "an address that the sensor treats as outside ($EXTERNAL_NET)",
             "$HTTP_SERVERS": "a web server on the sensor's list ($HTTP_SERVERS)"}
    return known.get(a) or (f"any address except {a[1:]}" if a.startswith("!") else f"the address {a}")


def _port(p: str) -> str:
    if p.startswith("!"):
        return f"any port except {p[1:]}"
    low, colon, high = p.partition(":")
    if colon and (low + high).isdigit():
        return f"ports {low} to {high}" if low and high else f"port {low} or higher" if low else f"port {high} or lower"
    return "any port" if p == "any" else f"port {p}"


def _port_fits(spec: str, port: int | None, seen: int | None) -> bool:
    low, colon, high = spec.partition(":")
    if spec == "any":
        return True
    if colon and re.fullmatch("[0-9]{1,10}", low + high):
        return int(low or 0) <= (port or -1) <= int(high or 65535)
    return port == (int(spec) if re.fullmatch("[0-9]{1,5}", spec) else seen)


def _fits(spec: str, n: int) -> bool | None:
    m = re.fullmatch(r"\s*([<>]=?|!)?\s*([0-9]{1,9})\s*(?:<>\s*([0-9]{1,9}))?\s*", spec.split(",")[0])
    if not m:
        return None
    a = int(m[2])
    if m[3]:
        return a < n < int(m[3])
    return {None: n == a, "!": n != a, ">": n > a, "<": n < a, ">=": n >= a, "<=": n <= a}[m[1]]


def _limit(c: Cond) -> dict | None:
    """type, track, count and seconds of a threshold or detection_filter."""
    pairs = dict(p for p in (x.split() for x in c.value.split(",")) if len(p) == 2)
    if not all(re.fullmatch("[0-9]{1,9}", pairs.get(k, "")) for k in ("count", "seconds")):
        return None
    kind = "filter" if c.mods["keyword"] == "detection_filter" else pairs.get("type", "")
    who = {"by_src": "from one source", "by_dst": "to one target", "by_both": "between the same two computers",
           "by_flow": "in one connection"}.get(pairs.get("track", ""), "in total")
    return {"type": kind, "track": pairs.get("track"), "count": int(pairs["count"]), "seconds": int(pairs["seconds"]), "who": who}


def _times(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}{'es' if noun.endswith('ch') else 's'}"


def _limit_plain(t: dict) -> str:
    n, seconds = _times(t["count"], "match"), _times(t["seconds"], "second")
    if t["type"] == "limit":
        return f"Repeats are limited: at most {_times(t['count'], 'alert')} {t['who']} in {seconds}. One match is enough for the first alert."
    if t["type"] == "threshold":
        return f"One alert for every {n} {t['who']} within {seconds}."
    if t["type"] == "both":
        return f"There must be {n} {t['who']} within {seconds}. Then there is one alert for that time."
    return f"The rule waits for {n} {t['who']} within {seconds}. Only later matches raise an alert."


def _counted(t: dict, alert: Event, near: list[Event], ports: tuple | None) -> tuple[int, str] | None:
    """How many records Naseej holds that the sensor may have counted. It is not the sensor's own count."""
    def same(e: Event) -> bool:
        return {"by_src": e.src == alert.src, "by_dst": e.dst == alert.dst, "by_both": (e.src, e.dst) == (alert.src, alert.dst),
                "by_flow": bool(e.community_id) and e.community_id == alert.community_id}.get(t["track"], False)
    if t["seconds"] > 3600:  # `near` holds one hour
        return None
    window = [e for e in near if alert.ts - t["seconds"] <= e.ts <= alert.ts and same(e)]
    side = {"by_src": f"from {alert.src}", "by_dst": f"to {alert.dst}", "by_both": f"from {alert.src} to {alert.dst}",
            "by_flow": "in this connection"}.get(t["track"], "")
    when = f"in the {_times(t['seconds'], 'second')} up to this alert"
    if t["type"] == "limit":
        n = sum(e.kind == "alert" and e.sid == alert.sid for e in window)
        return n, f"{_times(n, 'alert')} of this rule {side} {when}"
    if t["track"] == "by_flow":
        return None
    spec = ports[4] if ports and ports[2] == "->" else "any"
    n = sum(e.dataset == "conn" and _port_fits(spec, e.dport, alert.dport) for e in window)
    target = f" to {_port(spec)}" if spec != "any" else ""
    return n, f"{_times(n, 'Zeek connection record')} {side}{target} {when}"


def _text_plain(c: Cond) -> str:
    place = _place(c.buf.lstrip("?"))[0]
    if c.kind == "pcre":
        plain = f"{place} must {'not ' if c.neg else ''}fit this search pattern."
    else:
        verb = "start with" if "startswith" in c.mods else "end with" if "endswith" in c.mods else "contain"
        plain = f"{place} must {'not ' if c.neg else ''}{verb} {_shown(c.value)}"
        plain += ", in capital or small letters" if "nocase" in c.mods and re.search("[A-Za-z]", c.value) else ""
        within, distance = c.mods.get("within"), c.mods.get("distance")
        plain += (f", within {within} bytes after the match before it" if within and distance in (None, "0")
                  else ", at a fixed place after the match before it" if within
                  else ", after the match before it" if distance else "")
        plain += f", in the first {c.mods['depth']} bytes" if c.mods.get("depth") and "offset" not in c.mods else ""
        plain += "."
    if c.buf.startswith("?"):
        plain += " The sensor changes the text first, so Naseej does not check this."
    return plain[0].upper() + plain[1:]


def _suricata_parts(rule: str, alert: Event, related: list[Event], near: list[Event], bufs: dict):
    """The parts for the answer, the parsed conditions, and the sentence about counting."""
    raw, (header, conds) = alert.raw, parse(rule)
    if not header:
        return [], [], None
    protocol = PROTOCOLS.get(header["protocol"], header["protocol"].upper())
    named = [p for p in (alert.proto.upper(), PROTOCOLS.get(str(raw.get("app_proto")), str(raw.get("app_proto") or "").upper()))
             if p and p != "FAILED"]
    parts = [{"rule_text": header["first"], "plain": f"Raise an alert for {protocol} traffic.",
              "evidence": ", ".join(named) if protocol in ("IP", *named) else None}]
    if header["addresses"]:
        a, ap, way, b, bp = header["addresses"]
        parts.append({"rule_text": header["ends"],
                      "plain": f"The traffic goes from {_address(a)}, {_port(ap)}, to {_address(b)}, {_port(bp)}."
                               + (" Both directions count." if way == "<>" else ""),
                      "evidence": f"{alert.src} port {alert.sport} to {alert.dst} port {alert.dport}"
                                  if alert.src and alert.dst and alert.sport is not None and alert.dport is not None else None})
    _match_texts(conds, bufs)
    packet, counting = _packet(raw), None
    state = next((s for z in related if z.dataset == "conn" and (s := _at(z.raw, "conn_state"))), None)
    marks = raw["metadata"].get("flowbits") if isinstance(raw.get("metadata"), dict) else None
    marks = [str(m) for m in marks] if isinstance(marks, list) else None
    for c in conds:
        words = [w.strip() for w in c.value.split(",")]
        plain = KEYWORDS.get(c.kind, "Naseej has no plain explanation for this condition, and it does not check it.")
        if c.kind in ("content", "pcre"):
            plain = _text_plain(c)
        elif c.kind == "flow":
            says = {"established": "The connection must be open.", "to_server": "The data goes from the client to the server.",
                    "from_client": "The data goes from the client to the server.",
                    "to_client": "The data goes from the server to the client.",
                    "from_server": "The data goes from the server to the client.", "stateless": "The state of the connection does not matter.",
                    "not_established": "The connection must not be open yet."}
            plain = " ".join(says[w] for w in words if w in says) or plain
            seen = []
            way = {"from_client": "to_server", "from_server": "to_client"}
            wanted = {way.get(w, w) for w in words} & {"to_server", "to_client"}
            if wanted == {raw.get("direction")}:
                seen.append(f"direction {raw['direction']}")
            if "established" in words and state in ("SF", "S1", "S2", "S3", "RSTO", "RSTR"):
                seen.append(f"Zeek recorded an open connection (state {state})")
            c.evidence = ", ".join(seen) or None
        elif c.kind == "flags":
            spec, mask = words[0], words[1] if len(words) > 1 else ""
            letters = [x for x in spec.upper() if x in FLAGS]
            ignored = sum(v for k, v in {"1": 128, "2": 64, "C": 128, "E": 64}.items() if k in mask.upper())
            want = sum(FLAGS[x][1] for x in letters)
            plain = ("The packet asks to open a connection (SYN)." if letters == ["S"] and spec.upper() == "S" else
                     "The packet must carry certain TCP flags: " + ", ".join(FLAGS[x][0] for x in letters) + ".")
            have = getattr(packet, "flags", None)
            if isinstance(have, int) and spec.isalpha() and len(letters) == len(spec) and have & ~ignored == want:
                c.evidence = "TCP flags in the packet: " + ", ".join(n for n, bit in FLAGS.values() if have & bit)
        elif c.kind == "limit" and (t := _limit(c)):
            plain = _limit_plain(t)
            if found := _counted(t, alert, near, header["addresses"]):
                c.evidence = found[1] if found[0] >= (1 if t["type"] == "limit" else t["count"]) else None
                if t["type"] != "limit":
                    counting = f"{plain} The sensor counts them itself. Naseej holds {found[1]}."
        elif c.kind == "flowbits":
            mark = words[1] if len(words) > 1 else ""
            plain = {"set": f"When everything fits, the sensor puts the mark {mark} on this connection. This is not a condition.",
                     "isset": f"An earlier rule must have put the mark {mark} on this connection.",
                     "isnotset": f"This connection must not have the mark {mark}.",
                     "noalert": "The rule only sets a mark. It raises no alert."}.get(words[0], plain)
            if marks is not None and words[0] in ("set", "isset") and mark in marks:
                c.evidence = f"marks on this connection: {', '.join(marks)}"[:300]
        elif c.kind in ("dsize", "bsize", "urilen"):
            field_ = bufs.get("http.uri.raw" if c.kind == "urilen" else c.buf, [])
            size = len(packet.data) if c.kind == "dsize" and isinstance(getattr(packet, "data", None), bytes) else \
                len(field_[0].text) if c.kind != "dsize" and len(field_) == 1 and field_[0].whole else None
            plain = "The size is checked, in bytes."
            c.evidence = f"{size} bytes" if size is not None and _fits(c.value, size) else None
        parts.append({"rule_text": c.text, "plain": plain, "evidence": c.evidence or None})
    return parts, conds, counting


def _looks_for(rule: str | None, name: str) -> str:
    """One sentence about any Suricata rule, made from its conditions."""
    header, conds = parse(rule or "")
    fallback = f"Looks for traffic that fits the rule named “{name}”."
    if not header:
        return fallback
    texts = [c for c in conds if c.kind == "content" and not c.neg and not c.buf.startswith("?")]
    protocol = PROTOCOLS.get(header["protocol"], header["protocol"].upper())
    port = header["addresses"][4] if header["addresses"] else "any"
    if texts:
        found: dict[str, list[str]] = {}
        for c in texts[:3]:
            found.setdefault(_place(c.buf)[0], []).append(_shown(c.value).replace(BYTES, ""))
        out = f"Looks for {protocol} traffic where " + _list([f"{place} contains {_list(t)}" for place, t in found.items()]) + "."
        out += " Numbers between | and | are bytes." if any(BYTES in _shown(c.value) for c in texts[:3]) else ""
        out += " The rule has more conditions." if len(texts) > 3 else ""
    elif any(c.kind == "flags" and c.value.upper().startswith("S") for c in conds):
        out = f"Looks for attempts to open a connection to {_port(port)}."
    else:
        return fallback
    limits = [t for c in conds if c.kind == "limit" and (t := _limit(c)) and t["type"] != "limit"]
    return out + (f" It needs {_times(limits[0]['count'], 'match')} {limits[0]['who']} within {_times(limits[0]['seconds'], 'second')}."
                  if limits else "")


def _list(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


# --- Zeek -------------------------------------------------------------------------------------------------------------

def zeek_script(note: str) -> str | None:
    """The settings, tables and event handler behind one of our notices, cut out of our script."""
    source = SCRIPT.read_text(encoding="utf-8")
    kind = note.removeprefix("Naseej::")
    handler = next((h for h in re.findall(r"^event .*?^\t\}$", source, re.M | re.S) if re.search(rf"\$note = {re.escape(kind)}\b", h)), None)
    if handler is None:
        return None
    settings = [m[0] for m in re.finditer(r"(?:^\t##.*\n)*^\tconst (\w+)\b.*;$|(?:^\t##.*\n)+(?=\tconst)", source, re.M)
                if m[1] and re.search(rf"\b{m[1]}\b", handler)]
    tables = [m[0] for m in re.finditer(r"^global (\w+):.*;$", source, re.M) if re.search(rf"\b{m[1]}\b", handler)]
    types = [m[0] for m in re.finditer(r"^type (\w+): .*?^\};$", source, re.M | re.S) if re.search(rf"\b{m[1]}\b", handler)]
    names = re.findall(r"^\tredef enum Notice::Type .*$", source, re.M)
    return "\n\n".join([*names, "\n".join(settings), *types, *tables, handler]).replace("\n\n\n", "\n\n")


def _zeek_parts(alert: Event, text: str, near: list[Event]) -> list[dict]:
    """The thresholds of our script, each next to the value that Zeek measured."""
    msg, sub = _at(alert.raw, "msg") or "", _at(alert.raw, "sub") or ""

    def seen(pattern: str, where: str = msg) -> str | None:
        m = re.search(pattern, where[:LIMIT])
        return m[0] if m else None

    def long_name(length: float) -> str | None:
        domain = seen(r"(?<= under )\S+$")
        return next((q for e in near if domain and e.dataset == "dns" and e.src == alert.src and alert.ts - 300 <= e.ts <= alert.ts + 1
                     and (q := _at(e.raw, "query")) and q.endswith("." + domain) and len(q.split(".")[0]) >= length), None)

    settings = {
        "beacon_checkins": ("There must be {} contacts in a row.", lambda v: seen(r"\d+ times")),
        "beacon_spread": ("The times between the contacts must be nearly equal. Their spread may be {} at most. A spread of 0 "
                          "means exactly equal.", lambda v: seen(r"spread [\d.]+", sub)),
        "beacon_min_gap": ("After two contacts that are less than {} s apart, the count starts again.", lambda v: seen(r"every [\d.]+ seconds")),
        "tunnel_names": ("There must be {} different long names under one domain.", lambda v: seen(r"\d+ different long names")),
        "tunnel_label_length": ("The first part of each name must have at least {} characters.", long_name),
    }
    parts = []
    for m in re.finditer(r"const (\w+) = ([\d.]+) &redef;", text):
        if m[1] in settings:
            plain, find = settings[m[1]]
            parts.append({"rule_text": m[0], "plain": plain.format(m[2].removesuffix(".0")), "evidence": find(float(m[2]))})
    for code, plain, evidence in (
            (r"/\\(ADMIN|C)\$$/i in path", "The name of the shared folder must end with ADMIN$ or C$.", seen(r"(?i)\S*\\(ADMIN|C)\$$")),
            ("Site::is_local_addr(c$id$orig_h)", "The computer that opens it must be inside the network.", alert.src or None),
            ("c$id$orig_h !in share_admins", "The computer must not be on the list of allowed administrators.", None)):
        if code in text:
            parts.append({"rule_text": code, "plain": plain, "evidence": evidence})
    return parts


def _zeek_why(alert: Event, parts: list[dict]) -> list[str]:
    msg, sub = (_at(alert.raw, "msg") or "")[:LIMIT], (_at(alert.raw, "sub") or "")[:200]
    src = _who(alert.src)
    limit = {p["rule_text"].split()[1]: p["rule_text"].split()[3] for p in parts if p["rule_text"].startswith("const ")}
    if alert.name == "Naseej::Beaconing" and (m := re.search(r"(\d+) times, every ([\d.]+) seconds", msg)):
        out = [f"{src} contacted {_who(alert.dst)}, port {alert.dport}, {m[1]} times in a row, about every {m[2]} seconds."]
        if (s := re.search(r"spread ([\d.]+)", sub)) and "beacon_spread" in limit:
            out.append(f"The times between the contacts were nearly equal: their spread was {s[1]}, and the rule allows up to {limit['beacon_spread']}.")
        return out
    if alert.name == "Naseej::DNS_Tunnel" and (m := re.search(r"(\d+) different long names under (\S+)", msg)):
        return [f"{src} looked up {m[1]} different long names under the domain {m[2][:200]}."] + (
            [f"The first part of each name had at least {limit['tunnel_label_length']} characters. Most normal names are much shorter."]
            if "tunnel_label_length" in limit else [])
    if alert.name == "Naseej::Admin_Share" and (m := re.search(r"administrative share (\S+)", msg)):
        return [f"{src} opened the hidden administrator share {m[1][:200]} on {_who(alert.dst)}."]
    if not msg:
        return [f"Zeek raised the notice {alert.name}, but the record holds no message."]
    out = [f"Zeek reported: “{msg[:300]}”"]
    if alert.name == "SSH::Password_Guessing":
        out.append("Zeek counts failed SSH logins for each address. It raises this notice when there are too many.")
    elif alert.name.startswith("CaptureLoss::"):
        out.append("This notice is about the sensor itself. It does not describe an attack.")
    else:
        out.append("This notice comes from a script inside Zeek. Naseej cannot read that script here.")
    return out


# --- the answer -------------------------------------------------------------------------------------------------------

_cache: dict[str, tuple[float, dict | None]] = {}
_pause = 0.0


def _look_up(lookup, sid: int) -> dict | None:
    """What Security Onion keeps about a rule. When it is down or very slow, the next 30 seconds do without it."""
    global _pause
    start, key = time.monotonic(), str(sid)
    if key in _cache and _cache[key][0] > start:
        return _cache[key][1]
    if lookup is None or start < _pause:
        return None
    try:
        found = lookup(key)
    except Exception:  # any failure of the source must leave the rest of the answer standing
        _pause = time.monotonic() + 30
        return None
    found = found if isinstance(found, dict) else None
    end = time.monotonic()
    if found is None and end - start > 2:
        _pause = end + 30
    for old in [k for k, (until, _) in _cache.items() if until < end]:
        del _cache[old]
    _cache[key] = end + (600 if found else 60), found
    return found


def _repository() -> dict[int, str]:
    lines = OURS.read_text(encoding="utf-8").splitlines()
    return {int(m[1]): line for line in lines if not line.startswith("#") and (m := re.search(r"\bsid:\s*(\d+)", line))}


def _detections() -> dict[int | str, str]:
    """Every detection that our tests rely on, and its technique."""
    return {rule: t for t in inventory()["techniques"] for rule in [*expected(t).suricata, *expected(t).zeek]}


def _technique(id_: str | None, name: str | None = None) -> dict | None:
    if not id_ or not re.fullmatch(r"T\d{4}(\.\d{3})?", id_):
        return None
    known = inventory()["techniques"].get(id_, {}).get("name")
    return {"id": id_, "name": known or (name or id_)[:80].replace("_", " ")}


def _info(engine: str, sid: int | None, name: str, alert: Event | None, kept: dict | None) -> dict:
    ours, raw = _detections(), alert.raw if alert else {}
    a = raw.get("alert") if isinstance(raw.get("alert"), dict) else {}
    text = origin = why = None
    if engine == "suricata":
        kind = "suricata"
        for text, origin in ((a.get("rule"), "stored with this alert by Security Onion"),
                             ((kept or {}).get("content"), "Security Onion detections, read-only"),
                             (_repository().get(sid), "Naseej repository")):
            if isinstance(text, str) and text.strip():
                break
        else:
            text, origin, why = None, None, "The alert does not carry the text of its rule, and Naseej could not read it from Security Onion."
    elif text := zeek_script(name) if name.startswith("Naseej::") else None:
        kind, origin = "zeek-script", "Naseej repository, detections/zeek/naseej.zeek (only the part for this notice)"
    else:
        kind, origin = "zeek-builtin", "Built into Zeek"
        why = "This notice comes from a script inside Zeek. Zeek's built-in script is not available through this access."
    written = re.search(r"(?:attack_technique|mitre_technique_id)\s+(T[\d.]+)", text or "")
    meta = a.get("metadata")
    technique = (_technique(ours.get(sid or name))
                 or _technique(_at(meta, "attack_technique") or _at(meta, "mitre_technique_id") or (written and written[1]),
                               _at(meta, "mitre_technique_name")))
    rev = a.get("rev") if isinstance(a.get("rev"), int) else (m := re.search(r"\brev:\s*(\d+)", text or "")) and int(m[1])
    kept = kept or {}
    return {"key": str(sid) if sid else name, "kind": kind, "name": name[:300], "sid": sid,
            "rev": rev if engine == "suricata" else None, "engine": engine, "category": (alert.category or None) if alert else None,
            "severity": alert.severity if alert else None, "technique": technique, "text": text and text[:RULE_LIMIT],
            "origin": origin, "why_no_text": why,
            "ruleset": kept["ruleset"] if isinstance(kept.get("ruleset"), str) else None,
            "enabled": kept["isEnabled"] if isinstance(kept.get("isEnabled"), bool) else None, "ours": (sid or name) in ours}


def _tuning(kept: dict | None, asked: bool, sid: int | None, db: DB, now: float) -> list[str]:
    out = []
    if sid and asked and kept is None:
        out.append("Naseej could not read the settings of this rule from Security Onion, so tuning there is unknown.")
    if (kept or {}).get("isEnabled") is False:
        out.append("The rule is switched off in Security Onion now.")
    overrides = (kept or {}).get("overrides")
    for o in overrides if isinstance(overrides, list) else []:
        if not isinstance(o, dict):
            continue
        side = {"by_src": "the source", "by_dst": "the target"}.get(o.get("track"), "either side")
        words = {"suppress": f"no alert when {side} is {o.get('ip')}",
                 "threshold": f"{o.get('thresholdType')} of {o.get('count')} in {o.get('seconds')} seconds, counted by {side}",
                 "modify": "the text of the rule is changed"}.get(o.get("type"), f"a change of type {o.get('type')}")
        out.append(f"Security Onion tuning{' (switched off)' if o.get('isEnabled') is False else ''}: {words}."[:300])
    for s in db.all("suppression") if sid else []:
        if s.get("active") and s.get("scope", {}).get("sid") == sid and s.get("expires", now + 1) > now:
            out.append(f"Active Naseej suppression: {s.get('words')}. Reason: {s.get('reason')}"[:300])
    return out


def _false_positive(alert: Event, info: dict, own: str | None, client: str, related: list[Event], near: list[Event]) -> dict:
    if own or is_heartbeat(alert):
        what = f"our own test {own}" if own else "our own heartbeat, a harmless test packet"
        return {"likely": "yes", "reasons": [f"This alert comes from {what}. The rule worked as it should."]}
    reasons, technique = [], (info["technique"] or {}).get("id")
    if alert.name.startswith("CaptureLoss::"):
        reasons.append("This notice is about the sensor itself, not about an attack.")
    if duty := next((h.get("duty") for h in inventory()["hosts"].values() if h["ip"] == client), None):
        reasons.append(f"{host_name(client)} has a regular job: it {duty}. Check if this traffic belongs to that job.")
    if alert.severity >= 3:
        reasons.append("The alert is informational. Alerts like this are often normal traffic.")
    elif _at(alert.raw, "alert", "metadata", "signature_severity") == "Informational":
        reasons.append("The author of the rule marks it as informational.")
    conns = [z for z in related if z.dataset == "conn"]
    if conns and technique != "T1046" and not any((_num(c.raw.get(k)) or 0) for c in conns for k in ("orig_bytes", "resp_bytes")):
        reasons.append("Zeek's record of this connection shows no data.")
    logins = [z for z in near if z.dataset == "ssh" and z.src == client and abs(z.ts - alert.ts) <= GAP]
    failed = [z for z in logins if z.raw.get("auth_success") is False]
    if technique == "T1110" and len(failed) == 1 and (_num(failed[0].raw.get("auth_attempts")) or 1) <= 1:
        reasons.append("Zeek recorded only one failed login from this address within 10 minutes.")
    if reasons:
        return {"likely": "possible", "reasons": reasons}
    return {"likely": "unlikely", "reasons": ["Naseej found no sign of a false alarm in the stored records. A person must still check."]}


def _why(alert: Event, conds: list[Cond], counting: str | None) -> list[str]:
    raw = alert.raw
    app = str(raw.get("app_proto") or "")
    over = f" over {PROTOCOLS.get(app, app.upper())}" if app and app != "failed" else ""
    port = f", port {alert.dport}," if alert.dport is not None else ""
    if not alert.src or not alert.dst:
        out = ["The record does not name both computers."]
    elif any(c.kind == "flags" and c.value.upper().startswith("S") and c.evidence for c in conds):
        out = [f"{_who(alert.src)} asked {_who(alert.dst)} to open a connection{' to port ' + str(alert.dport) if port else ''}."]
    elif raw.get("direction") == "to_client":
        out = [f"{_who(alert.src)} answered {_who(alert.dst)}{over}."]
    else:
        out = [f"{_who(alert.src)} sent data to {_who(alert.dst)}{port}{over}."]
    out[0] = out[0].replace(",.", ".")
    found: dict[str, list[str]] = {}
    for c in conds:
        if c.span:
            text = " ".join(_quote(*c.span, 80).split())
            seen = found.setdefault(_place(c.span[0].name)[0], []) if text.strip(".") else []
            if text.strip(".") and f"“{text}”" not in seen:
                seen.append(f"“{text}”")
    texts = [c for c in conds if c.kind in ("content", "pcre") and not c.neg]
    if found:
        line = "The rule found what it looks for: " + _list([f"{place} contains {_list(t[:3])}" for place, t in found.items()])
        out.append(line + (DOTS if any(c.evidence and DOTS in c.evidence for c in conds) else "") + ".")
        if any(not c.span for c in texts):
            out[-1] += " Naseej could not find or check every part of the match in the stored record."
    elif texts:
        out.append("The rule looks for certain text, but the stored record does not show it. The sensor saw more than it stored.")
    if counting:
        out.append(counting)
    return out


def _evidence(alert: Event, conds: list[Cond], bufs: dict[str, list[Buf]], parts: list[dict]) -> list[dict]:
    blocks: dict[tuple[str, str], list] = {}
    for c in conds:
        if c.span:
            blocks.setdefault((c.span[0].label, c.span[0].shown), []).append((c.span[1], c.span[2]))
    for name in ("http.uri", ""):
        for b in bufs.get(name, [])[:1]:
            blocks.setdefault((b.label, b.shown), [])
    files = alert.raw.get("files")
    for f in files[:5] if isinstance(files, list) else []:
        if name := _at(f, "filename"):
            size = _at(f, "size")
            blocks.setdefault(("File", Buf("", name).shown + (f" ({size} bytes)" if size else "")), [])
    if alert.engine == "zeek":
        wanted = [p["evidence"] for p in parts if p["evidence"]]
        for label, key in (("Notice message", "msg"), ("Notice details", "sub")):
            if text := _at(alert.raw, key):
                shown = Buf("", text).shown
                blocks[label, shown] = [(at, at + len(w)) for w in wanted if (at := shown.find(w)) >= 0]
        for p in parts:
            if "tunnel_label_length" in p["rule_text"] and p["evidence"]:
                blocks["One of the names (from Zeek's DNS record)", p["evidence"]] = [(0, p["evidence"].index("."))]
    out = []
    for (label, text), marks in blocks.items():
        merged: list[list[int]] = []
        for a, b in sorted(marks):
            if merged and a <= merged[-1][1]:
                merged[-1][1] = max(b, merged[-1][1])
            else:
                merged.append([a, b])
        out.append({"label": label, "text": text, "marks": merged})
    return out


def _fields(alert: Event, related: list[Event], bufs: dict[str, list[Buf]]) -> list[dict]:
    raw, conn = alert.raw, next((z for z in related if z.dataset == "conn"), None)
    try:
        when = datetime.fromtimestamp(alert.ts, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        when = None
    rows = {"Time": when, "Source": _who(alert.src) if alert.src else None, "Source port": alert.sport,
            "Destination": _who(alert.dst) if alert.dst else None, "Destination port": alert.dport,
            "Protocol": alert.proto.upper() or None,
            "Application protocol": _at(raw, "app_proto") or (_at(conn.raw, "service") if conn else None),
            "Direction": _at(raw, "direction"), "Sensor interface": _at(raw, "in_iface"), "Flow ID": _at(raw, "flow_id"),
            "Community ID": alert.community_id, "Zeek UID": alert.uid or (conn.uid if conn else None)}
    for label, name in (("Web address", "http.uri.raw"), ("Host", "http.host"), ("User agent", "http.user_agent"), ("File", "file.name")):
        if name in bufs:
            rows[label] = bufs[name][0].shown
    return [{"label": k, "value": None if v is None else str(v)[:500]} for k, v in rows.items()]


def _related(alert: Event, near: list[Event]) -> list[Event]:
    zeek = [e for e in near if e.kind == "zeek"]
    uids = {alert.uid} | {e.uid for e in zeek if alert.community_id and e.community_id == alert.community_id}
    uids.discard(None)
    found = [e for e in zeek if e.uid in uids or (alert.community_id and e.community_id == alert.community_id)]
    found = sorted(found, key=lambda e: abs(e.ts - alert.ts))[:40]
    return sorted(found, key=lambda e: e.ts)


def explain(db: DB, alert: Event, *, now: float, lookup=None) -> dict:
    """Everything a person needs to see why this alert was raised."""
    near = [e for e in db.events(since=alert.ts - 3600, until=alert.ts + 3600, host=alert.src or alert.dst or None)
            if e.id != alert.id] if alert.src or alert.dst else []
    if alert.dst and alert.dst != alert.src and "by_dst" in str(_at(alert.raw, "alert", "rule")):
        have = {e.id for e in near}
        near += [e for e in db.events(since=alert.ts - 3600, until=alert.ts, host=alert.dst) if e.id not in have | {alert.id}]
    related = _related(alert, near)
    kept = _look_up(lookup, alert.sid) if lookup and alert.sid else None
    info = _info(alert.engine, alert.sid, alert.name, alert, kept)
    bufs = _buffers(alert, related) if alert.engine == "suricata" else {}
    conds, counting, limits = [], None, []
    if alert.engine == "suricata":
        parts, conds, counting = _suricata_parts(info["text"] or "", alert, related, [*near, alert], bufs)
        why = _why(alert, conds, counting)
        limits = [_limit_plain(t) for c in conds if c.kind == "limit" and (t := _limit(c))]
    else:
        parts = _zeek_parts(alert, info["text"] or "", near)
        why = _zeek_why(alert, parts)
        if seconds := _num(alert.raw.get("suppress_for")):
            limits = [f"After this notice, Zeek stays silent about the same case for {_times(round(seconds / 60), 'minute')}."]
    means, steps = TECHNIQUES.get((info["technique"] or {}).get("id"), (None, GENERAL))
    steps = SENSOR if alert.name.startswith("CaptureLoss::") else steps
    if means:
        why.append(means)
    elif alert.engine == "suricata":
        why.append(f"The rule is named “{alert.name[:200]}”." + (f" Its category is “{alert.category[:100]}”." if alert.category else ""))

    own = Labels(db.ledger(), Settings.clock_tolerance).run_of(alert)
    client, server = (alert.dst, alert.src) if alert.raw.get("direction") == "to_client" else (alert.src, alert.dst)
    # The inventory says for each technique which side of the connection is the machine to protect.
    side = inventory()["techniques"].get((info["technique"] or {}).get("id"), {}).get("victim", "dst")
    host, other = (client, server) if side == "src" else (server, client)
    steps = [s.format(host=host_name(host) if host else "the target", other=host_name(other) if other else "the other computer") for s in steps]
    if own or is_heartbeat(alert):
        steps = ["This was our own test. You do not need to do anything on the computers.",
                 "Compare the evidence with the rule, to learn what this kind of traffic looks like.", *steps[:2]]
    return {
        "event": alert.model_dump(), "source": alert.source, "own_test": own,
        "actor": host_name(alert.src) if alert.src else None, "victim": host_name(alert.dst) if alert.dst else None,
        "rule": info, "parts": parts, "why": why[:4], "fields": _fields(alert, related, bufs),
        "evidence": _evidence(alert, conds, bufs, parts),
        "filters": {
            "rule": limits, "tuning": _tuning(kept, lookup is not None, alert.sid, db, now),
            "dashboard": ["Naseej never shows its own heartbeat packets in the list of alerts. This is a filter of the screen, not a rule.",
                          "Alerts from our own tests have a label, and the list of alerts hides them at first."
                          + (" This alert is one of them." if own else " This alert is not one of them.")],
            "correlation": [f"Naseej puts alerts from the same computer into one group until {GAP // 60} minutes pass without a new one. "
                            "This happens after the detection and changes no rule.",
                            "Alerts from our own tests always get their own group."]},
        "related": [e.model_dump() for e in related],
        "false_positive": _false_positive(alert, info, own, client, related, near), "next_steps": steps}


def rules(db: DB, *, now: float, lookup=None) -> list[dict]:
    """Our own detections, and every other rule that raised an alert in the last 24 hours."""
    seen = {(sid or name): (id_, count, ts) for sid, name, id_, count, ts in db._read(
        "select json_extract(json,'$.sid') s, json_extract(json,'$.name') n, id, count(*), max(ts) from events "
        "where kind='alert' and ts>? and ts<=? group by coalesce(s, n)", (now - 86400, now))}
    seen.pop(HEARTBEAT_SID, None)
    repository, out = _repository(), []
    for key in [*_detections(), *(k for k in seen if k not in _detections())]:
        id_, count, ts = seen.get(key, (None, 0, None))
        alert = db.event(id_) if id_ else None
        sid = key if isinstance(key, int) else None
        written = re.search(r'\bmsg:\s*"((?:[^"\\]|\\.)*)"', repository.get(key, ""))
        name = alert.name if alert else written[1] if written else str(key)
        kept = _look_up(lookup, sid) if lookup and sid else None
        info = _info("suricata" if sid else "zeek", sid, name, alert, kept)
        plain = PLAIN.get(key) or (_looks_for(info["text"], name) if sid else
                                   "Reports something that Zeek noticed by itself. Naseej has no description of this notice.")
        out.append(info | {"plain": plain, "count_24h": count, "last_seen": ts, "last_alert": id_})
    return sorted(out, key=lambda r: (not r["ours"], -r["count_24h"], r["name"]))
