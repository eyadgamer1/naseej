"""Engine and command-line behaviour that needs no container."""
import subprocess
import time

import pytest

from naseej import cli, engine
from naseej.engine import Engine
from naseej.sources import DevSource


@pytest.fixture
def quiet(monkeypatch, tmp_path):
    monkeypatch.setattr(engine, "DATA", tmp_path)
    monkeypatch.setattr(Engine, "running", lambda self, e: True)
    answers = []
    monkeypatch.setattr(Engine, "_ctl", lambda self, c: subprocess.CompletedProcess([], 0, answers.pop(0), ""))
    e = Engine("x")
    e.work.mkdir(parents=True)
    return e, answers


def test_a_failed_reload_is_tried_again(quiet):
    e, answers = quiet
    answers += ["NOK", '"OK"']
    with pytest.raises(RuntimeError, match="did not accept"):
        e.set_threshold("suppress gen_id 1, sig_id 5")
    assert e.threshold == ""
    e.set_threshold("suppress gen_id 1, sig_id 5")
    assert answers == [] and e.threshold == "suppress gen_id 1, sig_id 5"


def test_a_run_is_not_scored_while_an_engine_is_stopped(monkeypatch, tmp_path):
    monkeypatch.setattr(Engine, "running", lambda self, e: e == "suricata")
    with pytest.raises(RuntimeError, match="Zeek is not running"):
        DevSource(None, Engine("x")).observe(tmp_path / "a.pcap", "r", 0, 1)


def test_a_restart_carries_the_time_it_happened(monkeypatch):
    monkeypatch.setattr("naseej.sources.docker", lambda *a, **k: subprocess.CompletedProcess(
        [], 0, "2026-12-26T09:00:00.123456789Z true\n", ""))
    at = DevSource(None, Engine("x")).restarts()["zeek"]
    assert time.gmtime(float(at))[:5] == (2026, 12, 26, 9, 0)


def test_down_never_ends_a_program_that_only_inherited_the_number(monkeypatch, tmp_path):
    killed = []
    monkeypatch.setattr(cli, "DATA", tmp_path)
    monkeypatch.setattr(cli, "ROOT", tmp_path)
    monkeypatch.setattr(cli, "PORT", 1)  # nothing answers there
    monkeypatch.setattr(cli.os, "kill", lambda *a: killed.append(a))
    monkeypatch.setattr(Engine, "stop", lambda self, e: None)
    (tmp_path / "naseej.pid").write_text("4242")
    cli.down(None)
    assert killed == [] and not (tmp_path / "naseej.pid").exists()


def test_a_second_naseej_does_not_start_over_a_running_one(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "DATA", tmp_path)
    monkeypatch.setattr(cli, "answers", lambda: True)
    (tmp_path / "naseej.pid").write_text("1")
    with pytest.raises(SystemExit, match="already"):
        cli.serve(None)
    assert (tmp_path / "naseej.pid").read_text() == "1"
