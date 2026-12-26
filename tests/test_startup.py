"""Start-up: build freshness, the health report, the port and the browser. No build, server or network is used."""
import os
import subprocess
import time
from types import SimpleNamespace

import pytest

from naseej import cli, startup
from naseej.config import ROOT, Settings
from naseej.engine import Engine
from naseej.replay import _Recorded


@pytest.fixture
def front(tmp_path, monkeypatch):
    for name in ("src/a.ts", "src/a.test.ts", "index.html", "package-lock.json", "node_modules/.package-lock.json"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("1")
    monkeypatch.setattr(startup, "FRONTEND", tmp_path)
    monkeypatch.setattr(startup, "_npm", lambda: ["npm"])
    monkeypatch.setattr(startup, "_failed", None)
    return tmp_path


def fake_npm(front, monkeypatch, code=0):
    calls = []

    def run(argv, **kw):
        assert isinstance(argv, list) and kw["cwd"] == front and not kw.get("shell")
        calls.append(argv[1:])
        if "build" in argv:
            (front / "dist.new").mkdir(exist_ok=True)
            (front / "dist.new/index.html").write_text("new")
        return subprocess.CompletedProcess(argv, code, "boom", "")
    monkeypatch.setattr(startup.subprocess, "run", run)
    return calls


def test_build_runs_only_when_sources_change(front, monkeypatch):
    calls = fake_npm(front, monkeypatch)
    assert startup.build_state()["fresh"] is False and startup.build_state()["built"] is None
    assert startup.ensure_build() and startup.build_state()["fresh"]
    assert calls == [["run", "build", "--", "--outDir", "dist.new", "--emptyOutDir"]]
    (front / "src/a.test.ts").write_text("2")
    assert startup.ensure_build() and len(calls) == 1
    (front / "src/a.ts").write_text("2")
    os.utime(front / "package-lock.json", (time.time() + 100,) * 2)
    assert not startup.build_state()["fresh"] and startup.ensure_build() and calls[1] == ["ci"]


def test_failed_build_keeps_the_old_one(front, monkeypatch):
    (front / "dist").mkdir()
    (front / "dist/index.html").write_text("old")
    fake_npm(front, monkeypatch, code=1)
    assert not startup.ensure_build()
    assert (front / "dist/index.html").read_text() == "old" and not (front / "dist.new").exists()
    assert "failed" in startup.build_state()["detail"]
    monkeypatch.setattr(startup, "_npm", lambda: None)
    assert not startup.ensure_build() and "npm was not found" in startup.build_state()["detail"]


def service(source=None, health=None, **settings):
    return SimpleNamespace(source=source, health=health, settings=Settings(source="security-onion", **settings))


def by_id(report):
    return {c["id"]: c for c in report["checks"]}


def test_report_answers_at_once_then_fills_in(front, monkeypatch):
    monkeypatch.setattr(startup, "docker", lambda *a, **k: (time.sleep(0.3), SimpleNamespace(returncode=1))[1])
    s = service(es_url="https://127.0.0.1:1")
    first = startup.report(s)
    assert by_id(first)["docker"]["ok"] is None and first["mode"] == "live" and first["pid"] == os.getpid()
    assert first["folder"] == str(ROOT) and set(by_id(first)) == {
        "backend", "build", "docker", "security-onion", "elasticsearch", "suricata", "zeek"}
    end = time.time() + 10
    while s._checked["busy"] and time.time() < end:
        time.sleep(0.05)
    later = by_id(startup.report(s))
    assert later["docker"]["ok"] is False and later["docker"]["needed"] is False
    assert later["security-onion"]["ok"] is False and later["elasticsearch"]["ok"] is None
    assert not s._checked["busy"]  # not asked again within 15 seconds


def test_report_engines_and_recordings(front, monkeypatch):
    monkeypatch.setattr(startup, "_slow", lambda settings: {"seen": {}})
    now = time.time()
    health = SimpleNamespace(heard={"suricata": now - 12}, down={"suricata": False, "zeek": True}, limit=60)
    live = by_id(startup.report(service(health=health)))
    assert live["suricata"]["ok"] is True and live["suricata"]["detail"] == "Last test packet 12 seconds ago."
    assert live["zeek"]["ok"] is False and live["zeek"]["fix"]
    replayed = startup.report(service(_Recorded("security-onion")))
    assert replayed["mode"] == "recorded" and by_id(replayed)["zeek"]["ok"] is None
    assert by_id(replayed)["docker"]["detail"] == "Not used in a recording."


def test_browser_prefers_firefox_without_a_shell(monkeypatch, tmp_path):
    opened = []
    monkeypatch.setattr(startup.os, "environ", {})
    monkeypatch.setattr(startup.shutil, "which", lambda name: "firefox")
    monkeypatch.setattr(startup.subprocess, "Popen", lambda argv: opened.append(argv))
    monkeypatch.setattr(startup.webbrowser, "open", lambda url: opened.append(url))
    startup.open_browser("u")
    monkeypatch.setattr(startup.shutil, "which", lambda name: None)
    startup.open_browser("u")
    assert opened == [["firefox", "u"], "u"]


@pytest.mark.parametrize("found, code", [({"folder": str(ROOT)}, 0), ({"folder": "C:/elsewhere"}, "elsewhere"),
                                         (None, "older")])
def test_up_when_the_port_is_taken(monkeypatch, found, code):
    opened = []
    monkeypatch.setattr(cli, "answers", lambda: True)
    monkeypatch.setattr(startup, "running", lambda url: found)
    monkeypatch.setattr(startup, "open_browser", opened.append)
    monkeypatch.delenv("NASEEJ_NO_OPEN", raising=False)
    with pytest.raises(SystemExit) as e:
        cli.up(SimpleNamespace(no_open=False, demo_times=False))
    assert e.value.code == 0 if code == 0 else code in e.value.code
    assert bool(opened) == (code == 0)


@pytest.mark.parametrize("found, kills", [({"folder": str(ROOT), "pid": 4242}, True),
                                          ({"folder": str(ROOT), "pid": 7}, False),
                                          ({"folder": "C:/elsewhere", "pid": 4242}, False), (None, False)])
def test_down_only_ends_this_folders_server(monkeypatch, tmp_path, found, kills):
    killed = []
    monkeypatch.setattr(cli, "DATA", tmp_path)
    monkeypatch.setattr(cli, "ROOT", tmp_path)
    monkeypatch.setattr(cli, "answers", lambda: True)
    monkeypatch.setattr(startup, "running", lambda url: found)
    monkeypatch.setattr(cli.os, "kill", lambda pid, sig: killed.append(pid))
    monkeypatch.setattr(Engine, "stop", lambda self, e: None)
    (tmp_path / "naseej.pid").write_text("4242")
    try:
        cli.down(None)
    except SystemExit:
        assert not kills
    assert killed == ([4242] if kills else [])
    assert (tmp_path / "naseej.pid").exists() != kills
