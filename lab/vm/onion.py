"""Administer this project's Security Onion machine over SSH.

uv run python lab/vm/onion.py key                 install the lab's SSH key once (uses SO_OS_PASSWORD from .env)
uv run python lab/vm/onion.py run '<command>'     run one quoted command as root and print its output
"""
import os
import shlex
import subprocess
import sys

from build_lab import HERE, KEYS, ssh
from naseej.config import read_env


def key() -> None:
    env = os.environ | {"SSH_ASKPASS_REQUIRE": "force", "SSH_ASKPASS": str(HERE / "askpass.sh"),
                        "NASEEJ_ASK": read_env()["SO_OS_PASSWORD"]}
    subprocess.run(["ssh", "-F", str(HERE / "ssh_config"), "so", "umask 077; mkdir -p ~/.ssh; cat >> ~/.ssh/authorized_keys"],
                   input=(KEYS / "lab.pub").read_bytes(), env=env, check=True)


def root(command: str, stdin: bytes = b"", timeout: float = 3600) -> str:
    """Run a command as root; a failure anywhere in a pipe counts. The password goes through standard input, so it is in
    no process list, and -k makes sudo always read it, so it can never reach the command itself."""
    return ssh("so", f"sudo -k -S -p '' bash -o pipefail -c {shlex.quote(command)}",
               read_env()["SO_OS_PASSWORD"].encode() + b"\n" + stdin, timeout)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if sys.argv[1:] == ["key"]:
        key()
    elif len(sys.argv) == 3 and sys.argv[1] == "run":
        print(root(sys.argv[2]))
    else:
        sys.exit(__doc__)
