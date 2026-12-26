import shlex
import subprocess
import sys

import pytest

from naseej.config import ROOT

sys.path.insert(0, str(ROOT / "lab/vm"))
import build_lab  # noqa: E402
import onion  # noqa: E402


@pytest.fixture
def sent(monkeypatch):
    calls = []
    monkeypatch.setattr(onion, "read_env", lambda: {"SO_OS_PASSWORD": "secret-word"})
    monkeypatch.setattr(build_lab.subprocess, "run", lambda argv, **kw: calls.append((argv, kw)) or
                        subprocess.CompletedProcess(argv, 0, b"", b""))
    return calls


def test_root_command_reaches_the_root_shell_unchanged(sent):
    command = """grep "a b" $HOME/x | awk '{print $1}'; echo `id`"""
    onion.root(command)
    assert shlex.split(sent[0][0][-1])[-1] == command


def test_password_is_only_on_standard_input(sent):
    onion.root("id")
    assert "secret-word" not in " ".join(sent[0][0]) and sent[0][1]["input"] == b"secret-word\n"
