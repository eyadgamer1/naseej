"""Runs programs inside lab containers: on Docker Desktop in development, on the two lab machines otherwise."""
import shlex
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .config import ROOT, Settings
from .pcap import MAX_BYTES


class Lab:
    def __init__(self, vm: bool | None = None):
        self.vm = Settings.load().source == "security-onion" if vm is None else vm
        self.interface = "lab0" if self.vm else "br-naseej"  # what the tap listens on

    def _docker(self, host: str, *args: str, stdin: bytes | None = None, timeout: float = 60) -> subprocess.CompletedProcess:
        argv = ["docker", *args]
        if self.vm:
            # ssh hands one string to a shell on the lab machine, so every argument is quoted for it.
            machine = "attacker" if host in ("attacker", "tap") else "targets"
            argv = ["ssh", "-F", str(ROOT / "lab/vm/ssh_config"), "-o", "BatchMode=yes", machine, shlex.join(argv)]
        return subprocess.run(argv, input=stdin, stdin=subprocess.DEVNULL if stdin is None else None,
                              capture_output=True, timeout=timeout)

    def exec(self, host: str, argv: list[str], timeout: float = 300) -> subprocess.CompletedProcess:
        p = self._docker(host, "exec", f"naseej-{host}", *argv, timeout=timeout)
        p.stdout, p.stderr = (b.decode("utf-8", "replace") for b in (p.stdout, p.stderr))
        return p

    def send(self, capture: bytes, wait: float) -> None:
        """Replay packets onto the lab wire, starting `wait` seconds from now."""
        script = (ROOT / "lab/image/send.py").read_text(encoding="utf-8")
        p = self._docker("tap", "exec", "-i", "naseej-tap", "python3", "-c", script, f"{wait:.3f}", stdin=capture,
                         timeout=300)
        if p.returncode:
            raise RuntimeError(f"The lab could not send test packets: {p.stderr.decode('utf-8', 'replace')[-300:]}")

    @contextmanager
    def capture(self, out: Path) -> Iterator[None]:
        """Record lab traffic from the tap while the body runs."""
        remote = f"/tmp/{out.stem}.pcap"
        started = self._docker("tap", "exec", "-d", "naseej-tap", "timeout", "600", "tcpdump", "-i", self.interface, "-s0",
                               "-U", "-B", "8192", "-w", remote, "net 10.77.0.0/24 and (tcp or udp)")
        if started.returncode:
            raise RuntimeError(f"The lab tap is not reachable: {started.stderr.decode('utf-8', 'replace')[-300:]}")
        deadline = time.time() + 15
        while self.exec("tap", ["test", "-s", remote]).returncode:
            if time.time() > deadline:
                raise RuntimeError("The lab tap did not start capturing")
            time.sleep(0.2)
        try:
            yield
        finally:
            time.sleep(1)  # let the last packets reach the file
            self.exec("tap", ["pkill", "-INT", "-f", remote])
            time.sleep(0.5)
            copied = self._docker("tap", "exec", "naseej-tap", "head", "-c", str(MAX_BYTES + 1), remote, timeout=300)
            self.exec("tap", ["rm", "-f", remote])
            if copied.returncode:
                raise RuntimeError("The lab tap lost its recording")
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(copied.stdout)
