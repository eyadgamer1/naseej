"""Recordings: a copy of a real database plus the moments worth showing. Replaying needs neither lab nor engines."""
import json
import shutil
import tempfile
from pathlib import Path

from .config import ROOT, Settings
from .db import DB
from .service import Service

DEFAULT = ROOT / "recordings" / "demo"


class _Recorded:
    """Stands in for the event source; only its label is ever asked for."""

    def __init__(self, label: str):
        self.label = label


def save(db: DB, folder: Path, source: str, steps: list[dict], rules: list[dict], settings: dict) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / "naseej.db"
    target.unlink(missing_ok=True)
    with db.lock:
        db.con.execute("vacuum into ?", (str(target),))
    (folder / "recording.json").write_text(json.dumps(
        {"source": source, "steps": steps, "rules": rules, "settings": settings}, indent=1), encoding="utf-8")


def load(folder: Path = DEFAULT) -> tuple[Service, dict]:
    if not (folder / "recording.json").exists():
        raise SystemExit(f"There is no recording in {folder}. Make one with scripts/record_demo.py while the lab runs.")
    rec = json.loads((folder / "recording.json").read_text(encoding="utf-8"))
    copy = Path(tempfile.mkdtemp(prefix="naseej-")) / "naseej.db"
    shutil.copy(folder / "naseej.db", copy)
    settings = Settings(source=rec["source"], **rec["settings"])
    return Service(settings, DB(copy), _Recorded(rec["source"]), engine=None), rec
