"""Where events come from. Both sources offer the same methods, so the rest of the app cannot tell them apart."""
import time
from datetime import datetime
from pathlib import Path

from . import pcap
from .config import DATA
from .db import DB
from .engine import Engine, docker, ruleset_hash
from .model import Event


class DevSource:
    """Development pipeline: captures go through local Suricata and Zeek containers. Not Security Onion."""
    label = "dev-pipeline"

    def __init__(self, db: DB, engine: Engine):
        self.db, self.engine = db, engine

    def wire(self, flows: list[pcap.Flow], run_id: str) -> None:
        file = DATA / "runs" / f"{run_id}.pcap"
        pcap.write(file, pcap.render(flows))
        self._analyse(file, run_id)

    def _analyse(self, file: Path, run_id: str) -> list[Event]:
        # Like a real sensor, a stopped engine does not complain. It just stays silent.
        up = tuple(e for e in ("suricata", "zeek") if self.engine.running(e))
        events = self.engine.run(file, up, prefix=run_id) if up else []
        now = time.time()
        events = [e.model_copy(update={"ingested": now}) for e in events]
        self.db.add_events(events)
        return events

    def observe(self, capture: Path, run_id: str, start: float, end: float, scenario=None) -> list[Event]:
        for engine in ("suricata", "zeek"):
            if not self.engine.running(engine):
                raise RuntimeError(f"{engine.title()} is not running, so this run cannot be scored.")
        return self._analyse(capture, run_id)

    def poll(self) -> int:
        return 0  # wire() stores events directly

    def ruleset(self) -> str:
        if self.engine.running("suricata"):
            self.engine.start(("suricata",))  # restarts it when the rule files changed since it loaded them
        return ruleset_hash()

    def restarts(self) -> dict[str, str]:
        out = {}
        for engine in ("suricata", "zeek"):
            p = docker("inspect", "-f", "{{.State.StartedAt}} {{.State.Running}}", f"{self.engine.name}-{engine}",
                       check=False)
            started, _, running = p.stdout.strip().partition(" ")
            if running == "true":
                out[engine] = str(datetime.fromisoformat(started).timestamp())
        return out

    def apply_tuning(self, lines: list[str]) -> str | None:
        self.engine.set_threshold("\n".join(lines))
        return None
