"""Shadow Suricata and Zeek: Security Onion's own images, run over one capture at a time."""
import hashlib
import json
import shutil
import struct
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta
from functools import cache
from pathlib import Path

from . import pcap
from .config import DATA, ROOT, SURICATA_IMAGE, ZEEK_IMAGE
from .model import Event, Source

RUN_LIMIT = 120  # seconds of parse time allowed for one capture
ZEEK_LOGS = ("conn", "dns", "http", "ssh", "ftp", "files", "smb_mapping", "smb_files", "weird", "notice")
# $1 capture, $2 output folder. Suricata reports nothing useful when a file ends, but it works through its queue in
# order: once it opens the log of the one-packet sentinel queued behind the capture, the capture is finished.
SURICATA_RUN = """
q() { /opt/suricata/bin/suricatasc -c "pcap-file $1 $2" /tmp/s.sock | grep -q OK || exit 3; }
mkdir -p "$2/after"
q "$1" "$2"
q /x/sentinel.pcap "$2/after"
until [ -e "$2/after/eve.json" ]; do sleep 0.05; done
"""


def docker(*args: str, timeout: float = 60, check: bool = True) -> subprocess.CompletedProcess:
    p = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f"docker {args[0]} failed ({p.returncode}): {(p.stderr or p.stdout).strip()[-400:]}")
    return p


def rules_path() -> Path:
    """Rules exported from Security Onion win over the downloaded open ruleset."""
    exported = DATA / "rules/security-onion.rules"
    return exported if exported.exists() else DATA / "rules/all.rules"


@cache
def _digest(path: Path, mtime: int, size: int) -> bytes:
    return hashlib.sha256(path.read_bytes()).digest()


def files_hash(*paths: Path) -> str:
    """One hash over several files, reading a file again only when it changed."""
    stats = [(p, p.stat()) for p in map(Path, paths)]
    return hashlib.sha256(b"".join(_digest(p, st.st_mtime_ns, st.st_size) for p, st in stats)).hexdigest()


def ruleset_hash() -> str:
    return files_hash(rules_path(), ROOT / "detections/suricata/naseej.rules", ROOT / "detections/zeek/naseej.zeek",
                      ROOT / "detections/suricata/shadow.yaml")[:16]


def move_clock(capture: Path, out: Path, start: int) -> int:
    """Copy a capture so that it begins at `start`; returns the seconds added."""
    data = bytearray(capture.read_bytes())
    order = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    pos, added = 24, None
    while pos + 16 <= len(data):
        ts, _, size = struct.unpack_from(order + "III", data, pos)
        added = start - ts if added is None else added
        struct.pack_into(order + "I", data, pos, max(0, ts + added))
        pos += 16 + size
    out.write_bytes(data)
    return added or 0


class Engine:
    def __init__(self, name: str = "naseej", threshold: str = "", rules: Path = ROOT / "detections/suricata/naseej.rules",
                 base: Path | None = None, on_demand: bool = False):
        """`base` is the large shared ruleset, `rules` our own file next to it. `on_demand` starts a stopped engine when
        it is needed; the development pipeline must not, because there a stopped engine is a stopped sensor."""
        self.on_demand = on_demand
        self.name, self.threshold, self.rules, self.base = name, threshold, rules, base
        self.work = DATA / "engine" / name
        self.lock = threading.RLock()
        self.clock = DATA / "engine" / f"{name}.clock"

    def running(self, engine: str) -> bool:
        p = docker("inspect", "-f", "{{.State.Running}}", f"{self.name}-{engine}", check=False)
        return p.stdout.strip() == "true"

    def stop(self, engine: str) -> None:
        docker("rm", "-f", f"{self.name}-{engine}", check=False)

    def _files_hash(self) -> str:
        return files_hash(self.base or rules_path(), self.rules, ROOT / "detections/suricata/shadow.yaml")

    def start(self, engines: tuple[str, ...] = ("suricata", "zeek")) -> None:
        """Start what is not running, and bring a container left from before into line with our rules and tuning."""
        with self.lock:
            self._start(engines)

    def _start(self, engines: tuple[str, ...]) -> None:
        self.work.mkdir(parents=True, exist_ok=True)
        pcap.write(self.work / "sentinel.pcap", pcap.render([
            pcap.Flow("udp", ("10.77.0.1", 9), ("10.77.0.1", 9), [pcap.Msg(1.0, True, b"-")])]))
        loaded = self.work / "loaded"
        for engine in engines:
            if self.running(engine):
                if engine == "zeek":
                    continue  # reads its scripts afresh for every capture
                if loaded.exists() and loaded.read_text() == self._files_hash():
                    self.set_threshold(self.threshold)
                    continue
            self.stop(engine)
            (self.work / "threshold.config").write_text(self.threshold, newline="\n")
            mounts = ["-v", f"{self.work}:/x", "-v", f"{ROOT / 'detections'}:/detections:ro"]
            base = ["run", "-d", "--name", f"{self.name}-{engine}", "--network", "none", "--no-healthcheck",
                    "--entrypoint"]
            if engine == "zeek":
                docker(*base, "sleep", *mounts, ZEEK_IMAGE, "infinity")
                continue
            self.clock.unlink(missing_ok=True)
            docker(*base, "/opt/suricata/bin/suricata", *mounts, "-v", f"{self.base or rules_path()}:/rules/all.rules:ro",
                   "-v", f"{self.rules}:/rules/naseej.rules:ro",
                   SURICATA_IMAGE, "-c", "/detections/suricata/shadow.yaml", "--unix-socket=/tmp/s.sock",
                   "--runmode", "single",  # with worker threads the order of flows, and so of rate limits, varies
                   "--set", "threshold-file=/x/threshold.config")
            self._await_suricata()
            loaded.write_text(self._files_hash())

    def _ctl(self, command: str) -> subprocess.CompletedProcess:
        return docker("exec", f"{self.name}-suricata", "/opt/suricata/bin/suricatasc", "-c", command, "/tmp/s.sock",
                      check=False, timeout=RUN_LIMIT)

    def _await_suricata(self) -> None:
        deadline = time.time() + RUN_LIMIT
        while time.time() < deadline:
            p = self._ctl("uptime")
            if '"OK"' in p.stdout:
                broken = self._ctl("ruleset-failed-rules").stdout
                if "naseej.rules" in broken:
                    raise RuntimeError(f"Suricata rejected one of our rules: {broken[:600]}")
                return
            if not self.running("suricata"):
                break
            time.sleep(1)
        logs = docker("logs", "--tail", "5", f"{self.name}-suricata", check=False)
        raise RuntimeError(f"Suricata did not start: {(logs.stdout + logs.stderr)[-600:]}")

    def set_threshold(self, text: str) -> None:
        """Change suppressions without a restart. Takes about half a minute with the full ruleset."""
        file = self.work / "threshold.config"
        if text == self.threshold and file.exists() and file.read_text() == text:
            return
        with self.lock:
            before = file.read_text() if file.exists() else ""
            file.write_text(text, newline="\n")
            if self.running("suricata") and '"OK"' not in self._ctl("ruleset-reload-rules").stdout:
                file.write_text(before, newline="\n")  # so that the next call tries again
                raise RuntimeError("Suricata did not accept the new suppressions")
            self.threshold = text

    def _next_start(self) -> int:
        """Rate-limited rules remember sources for up to an hour, across captures. Suricata therefore sees every
        capture two hours after the previous one, so that no run can influence the next."""
        last = int(self.clock.read_text()) if self.clock.exists() else 10 * 365 * 86400
        start = last + 2 * 3600
        if start > 2**32 - 10 * 86400:
            raise RuntimeError("The shadow engine has used up its clock. Restart it with `naseej down` and `naseej up`.")
        self.clock.write_text(str(start))
        return start

    def run(self, capture: Path, engines: tuple[str, ...] = ("suricata", "zeek"), prefix: str = "") -> list[Event]:
        """Events for one capture. `prefix` makes event IDs unique when the same traffic is analysed again."""
        if capture.stat().st_size > pcap.MAX_BYTES:
            raise ValueError(f"{capture.name} is too large to analyse")
        if self.on_demand:
            self.start(engines)
        for engine in engines:
            if not self.running(engine):
                raise RuntimeError(f"{engine.title()} is not running")
        run_id = uuid.uuid4().hex[:12]
        out = self.work / run_id
        out.mkdir()
        try:
            with self.lock:
                shutil.copyfile(capture, out / "in.pcap")
                if "suricata" in engines:
                    added = move_clock(capture, out / "moved.pcap", self._next_start())
                    docker("exec", f"{self.name}-suricata", "timeout", str(RUN_LIMIT), "sh", "-c", SURICATA_RUN, "sh",
                           f"/x/{run_id}/moved.pcap", f"/x/{run_id}", timeout=RUN_LIMIT + 10)
                if "zeek" in engines:
                    docker("exec", "-w", f"/x/{run_id}", f"{self.name}-zeek", "timeout", str(RUN_LIMIT),
                           "/opt/zeek/bin/zeek", "-C", "-r", "in.pcap", "/detections/zeek/local.zeek",
                           timeout=RUN_LIMIT + 10)
            events = []
            for r in _lines(out / "eve.json"):
                if r.get("event_type") == "alert":
                    seen = datetime.fromisoformat(r["timestamp"]) - timedelta(seconds=added)
                    events.append(suricata_event(r | {"timestamp": seen.isoformat()}, prefix))
            for log in ZEEK_LOGS:
                events += [zeek_event(log, r, prefix) for r in _lines(out / f"{log}.log")]
            return sorted(events, key=lambda e: e.ts)
        finally:
            shutil.rmtree(out, ignore_errors=True)


def _lines(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with open(path, encoding="utf-8", errors="replace") as f:
        return [json.loads(line) for line in f if line.startswith("{")]


def _id(prefix: str, *parts) -> str:
    return hashlib.sha256("|".join(map(str, (prefix, *parts))).encode()).hexdigest()[:20]


def suricata_event(r: dict, prefix: str = "", source: Source = "dev-pipeline") -> Event:
    a = r["alert"]
    return Event(
        id=_id(prefix, "s", r["timestamp"], r.get("flow_id"), a["signature_id"], r.get("src_port"), r.get("dest_port")),
        ts=datetime.fromisoformat(r["timestamp"]).timestamp(), source=source, kind="alert", engine="suricata",
        dataset="alert", src=r.get("src_ip", ""), sport=r.get("src_port"), dst=r.get("dest_ip", ""),
        dport=r.get("dest_port"), proto=r.get("proto", "").lower(), community_id=r.get("community_id"),
        sid=a["signature_id"], name=a["signature"], category=a.get("category", ""), severity=a.get("severity", 3),
        raw=r)


def zeek_event(log: str, r: dict, prefix: str = "", source: Source = "dev-pipeline") -> Event:
    notice = log == "notice"
    return Event(
        id=_id(prefix, "z", log, r.get("ts"), r.get("uid") or r.get("fuid"), r.get("note"), r.get("msg"), r.get("query"),
               r.get("uri")),
        ts=r["ts"], source=source, kind="alert" if notice else "zeek", engine="zeek", dataset=log,
        src=r.get("id.orig_h") or r.get("src") or "", sport=r.get("id.orig_p"),
        dst=r.get("id.resp_h") or r.get("dst") or "", dport=r.get("id.resp_p") or r.get("p"),
        proto=r.get("proto", ""), uid=r.get("uid"), community_id=r.get("community_id"),
        name=r["note"] if notice else log, category="Zeek behaviour" if notice else "", severity=2 if notice else 3,
        raw=r)
