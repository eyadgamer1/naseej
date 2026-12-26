"""Paths, settings and the lab inventory."""
import os
from dataclasses import dataclass
from functools import cache
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DATA = Path(os.environ.get("NASEEJ_DATA", ROOT / "data"))
PCAPS = ROOT / "pcaps"
SO_IMAGE = "ghcr.io/security-onion-solutions/so-"
SURICATA_IMAGE = SO_IMAGE + "suricata@sha256:6f31e176aa6d9e609ee279bb25cfc259b613bd5ae9fa1863a8b2b3bc7e4e145b"
ZEEK_IMAGE = SO_IMAGE + "zeek@sha256:5cc38f260c37fbb4d27bc9f9518af35614592d2002899a8de003172d48b6e4d4"


def read_env(path: Path = ROOT / ".env") -> dict[str, str]:
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    pairs = (line.split("=", 1) for line in lines if "=" in line and not line.lstrip().startswith("#"))
    return {k.strip(): v.strip() for k, v in pairs} | dict(os.environ)


@dataclass
class Settings:
    """All times in seconds. Defaults suit a real day; the demo profile shortens them and says so on screen."""
    source: str = "dev-pipeline"
    demo: bool = False
    proof_ttl: float = 24 * 3600
    canary_timeout: float = 120
    heartbeat_every: float = 60
    canary_every: float = 1800  # one cell at a time, so all 32 cells are retested well within a day; 0 turns it off
    clock_tolerance: float = 5
    es_url: str = ""
    es_user: str = ""
    es_password: str = ""
    es_ca: str = ""

    @classmethod
    def load(cls) -> "Settings":
        env = read_env()
        s = cls()
        if env.get("NASEEJ_DEMO") == "1":
            s = cls(demo=True, proof_ttl=15 * 60, heartbeat_every=15, canary_timeout=30, canary_every=0)
        for name, kind in cls.__annotations__.items():
            if (value := env.get("NASEEJ_" + name.upper())) is not None and name != "demo":
                setattr(s, name, kind(value))
        if s.source not in ("dev-pipeline", "security-onion"):
            raise ValueError(f"NASEEJ_SOURCE must be dev-pipeline or security-onion, not {s.source!r}")
        return s


@cache
def inventory() -> dict:
    return yaml.safe_load((ROOT / "lab/inventory.yml").read_text(encoding="utf-8"))


def host_ip(name: str) -> str:
    inv = inventory()
    return (inv["hosts"] | inv["others"])[name]["ip"]


def host_name(ip: str) -> str:
    inv = inventory()
    return next((n for n, h in (inv["hosts"] | inv["others"]).items() if h["ip"] == ip), ip)
