"""SQLite storage: normalised events, the append-only ledger, and small JSON documents."""
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .model import Event

SCHEMA = """
create table if not exists events(
  id text primary key, ts real not null, kind text not null, src text, dst text, json text not null);
create index if not exists events_ts on events(ts);
create table if not exists ledger(
  n integer primary key, ts real not null, kind text not null, host text, technique text, data text not null);
create index if not exists ledger_ts on ledger(ts);
create table if not exists docs(kind text, id text, ts real not null, json text not null, primary key(kind, id));
"""


class DB:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.con = sqlite3.connect(path, check_same_thread=False)
        self.con.execute("pragma journal_mode=wal")
        self.con.executescript(SCHEMA)
        self.version = 0  # bumped on every write; the live stream watches it

    def close(self) -> None:
        self.con.close()

    def _write(self, sql: str, rows: list[tuple]) -> int:
        with self.lock, self.con:
            n = self.con.executemany(sql, rows).rowcount
            self.version += 1
            return n

    def _read(self, sql: str, args: list | tuple = ()) -> list[tuple]:
        with self.lock:
            return self.con.execute(sql, args).fetchall()

    def add_events(self, events: list[Event]) -> int:
        if not events:
            return 0
        return self._write("insert or ignore into events values(?,?,?,?,?,?)",
                           [(e.id, e.ts, e.kind, e.src, e.dst, e.model_dump_json()) for e in events])

    # shortcut: the newest 50,000 of the kind asked for; page through them if a network ever has more alerts than that
    def events(self, since: float = 0, until: float = 1e12, host: str | None = None, kind: str | None = None,
               limit: int = 50_000) -> list[Event]:
        sql, args = "select json from events where ts>=? and ts<=?", [since, until]
        if host:
            sql, args = sql + " and (src=? or dst=?)", [*args, host, host]
        if kind:
            sql, args = sql + " and kind=?", [*args, kind]
        rows = self._read(sql + " order by ts desc limit ?", [*args, limit])
        return [Event.model_validate_json(r[0]) for r in reversed(rows)]

    def event(self, id: str) -> Event | None:
        rows = self._read("select json from events where id=?", (id,))
        return Event.model_validate_json(rows[0][0]) if rows else None

    def log(self, kind: str, ts: float | None = None, host: str | None = None, technique: str | None = None,
            data: dict[str, Any] | None = None) -> None:
        self._write("insert into ledger(ts,kind,host,technique,data) values(?,?,?,?,?)",
                    [(time.time() if ts is None else ts, kind, host, technique, json.dumps(data or {}))])

    def ledger(self) -> list[dict]:
        return [{"n": n, "ts": ts, "kind": k, "host": h, "technique": t, "data": json.loads(d)}
                for n, ts, k, h, t, d in self._read("select * from ledger order by ts, n")]

    def put(self, kind: str, id: str, doc: dict) -> None:
        self._write("insert into docs values(?,?,?,?) on conflict(kind,id) do update set json=excluded.json",
                    [(kind, id, time.time(), json.dumps(doc))])

    def get(self, kind: str, id: str) -> dict | None:
        rows = self._read("select json from docs where kind=? and id=?", (kind, id))
        return json.loads(rows[0][0]) if rows else None

    def all(self, kind: str) -> list[dict]:
        return [json.loads(r[0]) for r in self._read("select json from docs where kind=? order by ts desc", (kind,))]

    def fail_orphans(self) -> None:
        """Jobs do not survive a restart; say so instead of showing them as running for ever."""
        for job_id, body in self._read("select id, json from docs where kind='job'"):
            job = json.loads(body)
            if job["state"] == "running":
                self.put("job", job_id, job | {"state": "failed", "error": "Naseej restarted while this was running."})
