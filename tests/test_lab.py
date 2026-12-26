import shlex
import struct
import subprocess
import sys

import pytest

from naseej import lab, pcap
from naseej.config import ROOT


@pytest.fixture
def calls(monkeypatch):
    seen = []

    def fake(argv, **kw):
        seen.append((argv, kw))
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    monkeypatch.setattr(lab.subprocess, "run", fake)
    return seen


def test_dev_lab_calls_docker_directly(calls):
    lab.Lab(vm=False).exec("web-01", ["echo", "a b"])
    assert calls[0][0] == ["docker", "exec", "naseej-web-01", "echo", "a b"]


@pytest.mark.parametrize("host,machine", [("attacker", "attacker"), ("tap", "attacker"), ("web-01", "targets")])
def test_vm_lab_runs_on_the_right_machine(calls, host, machine):
    lab.Lab(vm=True).exec(host, ["id"])
    assert calls[0][0][0] == "ssh" and calls[0][0][-2] == machine


def test_arguments_survive_the_remote_shell_unchanged(calls):
    nasty = ["curl", "http://10.77.0.20/?q=1' OR '1'='1", "$(id)", "a;b", "`x`", "", "line\nbreak"]
    lab.Lab(vm=True).exec("attacker", nasty)
    assert shlex.split(calls[0][0][-1]) == ["docker", "exec", "naseej-attacker", *nasty]


def test_sender_reads_frames_and_keeps_their_timing(tmp_path):
    sys.path.insert(0, str(ROOT / "lab/image"))
    import send
    f = tmp_path / "x.pcap"
    flow = pcap.Flow("udp", ("10.77.0.200", 40000), ("10.77.0.20", 53), [pcap.Msg(5.0, True, b"a"), pcap.Msg(5.5, True, b"b")])
    pcap.write(f, pcap.render([flow]))
    frames = send.frames(f.read_bytes())
    assert [round(t, 3) for t, _ in frames] == [0, 0.5]
    assert struct.unpack(">H", frames[0][1][12:14])[0] == 0x0800
