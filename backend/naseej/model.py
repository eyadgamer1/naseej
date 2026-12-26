"""The one record type both data sources produce."""
from typing import Any, Literal

from pydantic import BaseModel

Source = Literal["security-onion", "dev-pipeline"]


class Event(BaseModel):
    id: str
    ts: float
    source: Source
    kind: Literal["alert", "zeek"]
    engine: Literal["suricata", "zeek"]
    dataset: str
    src: str = ""
    sport: int | None = None
    dst: str = ""
    dport: int | None = None
    proto: str = ""
    uid: str | None = None
    community_id: str | None = None
    sid: int | None = None
    name: str = ""
    category: str = ""
    severity: int = 3  # 1 is most severe, as in Suricata
    ingested: float | None = None
    raw: dict[str, Any]
