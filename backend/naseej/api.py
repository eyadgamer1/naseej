"""HTTP API and static files. Reads are plain GETs; anything that acts needs our own request header."""
import asyncio
import json
import logging
import sqlite3
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import replay as recordings
from . import sim
from .config import ROOT
from .regret import Scope
from .service import ENGINES, Refused, Service

log = logging.getLogger("naseej")
PREPARE_WAIT = 2  # seconds the tuning page waits before it says that the test set is still being replayed
NOT_REPLAYED = ("The rules are new and the test set could not be replayed with them. Start Docker Desktop "
                "and open this page again.")
SECURITY = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                               "font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
}


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CanaryBody(Body):
    host: str
    technique: str


class SimBody(Body):
    scenario: str


class FrayBody(Body):
    alert: str


class PreviewBody(Scope):
    model_config = ConfigDict(extra="forbid")


class SuppressBody(Body):
    preview: str
    owner: str = Field(min_length=1, max_length=80)
    reason: str = Field(min_length=3, max_length=300)
    days: int = Field(ge=1, le=365)


class Recorded:
    """The recording as a second, read-only app. It is loaded on the first request."""

    def __init__(self, open_recording):
        self.open, self.app, self.lock = open_recording, None, threading.Lock()

    def load(self) -> None:
        with self.lock:
            if self.app:
                return
            try:
                service, replay = self.open()
                self.app = create_app(service, monitor=False, replay=replay, top=False)
            except SystemExit:  # there is no recording
                pass
            except (OSError, ValueError, KeyError, sqlite3.Error):
                log.exception("the recording could not be read")

    async def __call__(self, scope, receive, send):
        if not self.app:
            await run_in_threadpool(self.load)
        app = self.app or JSONResponse({"detail": "There is no recording to show. Make one with "
                                                  "scripts/record_demo.py while the lab runs."}, 404)
        await app(scope, receive, send)


class Preparation:
    """Replays the test set in one background thread, so that no request has to wait for Docker."""

    def __init__(self, service: Service):
        self.service, self.lock, self.thread, self.failed = service, threading.Lock(), None, False

    def ready(self) -> bool:
        lib = self.service.library
        if "baseline" in vars(lib):
            return True
        with self.lock:
            if not self.failed and not (self.thread and self.thread.is_alive()):
                self.thread = threading.Thread(target=self._run, args=(lib,), daemon=True, name="baseline")
                self.thread.start()
            thread = self.thread
        thread.join(PREPARE_WAIT)  # a stored baseline is read within this, so the page is complete at once
        with self.lock:
            if self.failed:
                self.failed = False  # said once; the next request tries again
                raise Refused(NOT_REPLAYED)
        return "baseline" in vars(lib)

    def _run(self, lib) -> None:
        try:
            lib.baseline  # noqa: B018
            self.service.db.put("kv", "baseline", {"ts": time.time()})  # the live stream tells open pages
        except Exception:
            log.exception("the test set could not be replayed")
            self.failed = True


def create_app(service: Service, monitor: bool = True, replay: dict | None = None, recorded: Path | None = None,
               top: bool = True) -> FastAPI:
    """`replay`: serve a recorded database read-only, at the moments listed in the recording. `recorded`: the folder
    of the recording shown at /recorded. `top` is off for that inner app, which has no pages of its own."""
    @asynccontextmanager
    async def life(_: FastAPI):
        if monitor:
            service.start()
        yield
        service.stop()

    def moment(now: float | None) -> float:
        return now or (replay["steps"][0]["at"] if replay else time.time())

    def lookup():
        """The rule as Security Onion keeps it, when the source can tell. An answer without it is still an answer."""
        find = getattr(service.source, "detection", None)

        def safe(public_id: str) -> dict | None:
            try:
                return find(public_id)
            except Exception:
                log.warning("the rule %s could not be looked up", public_id, exc_info=True)
                return None
        return safe if find else None

    preparation, built = Preparation(service), {}

    app = FastAPI(title="Naseej", lifespan=life, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # Browsers do not let another site send this header without our permission, which we never give.
        if request.method != "GET" and request.headers.get("x-naseej") != "1":
            return JSONResponse({"detail": "This request did not come from Naseej."}, 403)
        if request.method != "GET" and replay:
            return JSONResponse({"detail": "This is a replay of recorded runs, so nothing can be changed."}, 409)
        path = request.url.path  # includes /recorded in the inner app
        if path.startswith(("/api/", "/recorded/")) and request.headers.get("sec-fetch-site", "none") not in (
                "same-origin", "none"):
            return JSONResponse({"detail": "Another website may not use Naseej."}, 403)
        response = await call_next(request)
        response.headers.update(SECURITY)
        if path in ("/", "/index.html"):  # or an old interface stays on screen after an update
            response.headers["Cache-Control"] = "no-cache"
        elif path.startswith("/assets/") and response.status_code in (200, 304):  # their names change with them
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response

    @app.exception_handler(ValueError)
    async def refused(_: Request, e: ValueError):
        if isinstance(e, Refused | sim.OutsideLab):
            return JSONResponse({"detail": str(e)}, 409)
        raise e

    @app.get("/api/cloth")
    def cloth(hours: float = Query(24, ge=1, le=72), now: float | None = None):
        return service.cloth(hours, moment(now)) | {"replay": bool(replay)}

    @app.get("/api/threads")
    def get_threads(hours: float = Query(24, ge=1, le=72), now: float | None = None):
        until = moment(now)
        live = abs(time.time() - until) < 60
        key = (service.db.version, hours, int(until // 60) if live else until)
        found = built.get(key)
        if found is None:
            if len(built) >= 4:
                built.clear()
            found = built[key] = service.threads(until - hours * 3600, until)
        return found

    @app.get("/api/events")
    def events(id: list[str] = Query(max_length=400)):
        return [e for i in id if (e := service.db.event(i))]

    @app.get("/api/explain/{event_id}")
    def get_explain(event_id: str, now: float | None = None):
        from . import explain
        event = service.db.event(event_id)
        if event is None:
            raise HTTPException(404, "There is no event with that ID.")
        if event.kind != "alert":
            raise HTTPException(409, "This event is not an alert, so there is no detection to explain.")
        return explain.explain(service.db, event, now=moment(now), lookup=lookup())

    @app.get("/api/rules")
    def get_rules(now: float | None = None):
        from . import explain
        return explain.rules(service.db, now=moment(now), lookup=lookup())

    @app.get("/api/validations")
    def validations(limit: int = Query(50, ge=1, le=500)):
        return service.validations(limit)

    @app.get("/api/health")
    def health():
        from . import startup
        return startup.report(service) | ({"mode": "recorded"} if replay else {})

    @app.get("/api/lab")
    def lab():
        return {"scenarios": [s.model_dump() for s in sim.load_all().values()], "runs": service.db.all("run")[:200],
                "health": {e: service.health.heard.get(e) for e in ENGINES} if service.health else {}, "settings": {
                    k: getattr(service.settings, k) for k in ("source", "demo", "proof_ttl", "canary_timeout",
                                                              "heartbeat_every")},
                "ledger": [{k: v for k, v in e.items() if k != "data"} | {"data": {
                    k: v for k, v in e["data"].items() if k != "flows"}} for e in service.db.ledger()[-200:]]}

    @app.get("/api/tuning")
    def tuning():
        rules: dict = {}
        preparing = False
        if replay:
            rules = {r["sid"]: r for r in replay["rules"]}
        else:
            preparing = not preparation.ready()
        ready = not replay and not preparing
        for t in service.library.scenarios.values() if ready else []:
            for e in service.library.baseline.get(t.id, []):
                if e.sid:
                    row = rules.setdefault(e.sid, {"sid": e.sid, "name": e.name, "attack": 0, "benign": 0, "live": 0})
                    row[t.kind] += 1
        for e in service.db.events(since=time.time() - 86400, kind="alert") if ready else []:
            if e.sid in rules:
                rules[e.sid]["live"] += 1
        # A recording contains its own rules. Opening the live library would
        # fingerprint a local ruleset that a replay-only machine need not have.
        scenarios = sim.load_all() if replay else service.library.scenarios
        manual = service.db.get("kv", "manual") or {}
        return {"preparing": preparing, "manual": manual.get("text"), "rules": sorted(rules.values(), key=lambda r: -r["benign"]), "suppressions": service.db.all("suppression"),
                "test_set": [{"title": s.title, "kind": s.kind} for s in scenarios.values()]}

    @app.get("/api/fray/{alert}")
    def get_fray(alert: str):
        return service.fray_result(alert)

    @app.get("/api/jobs")
    def jobs():
        return service.db.all("job")[:20]

    @app.get("/api/jobs/{job}")
    def job(job: str):
        found = service.db.get("job", job)
        if not found:
            raise HTTPException(404, "There is no job with that ID.")
        return found

    @app.get("/api/replay")
    def get_replay():
        return replay

    @app.post("/api/canary")
    def prove(b: CanaryBody):
        return service.prove(b.host, b.technique)

    @app.post("/api/sim")
    def simulate(b: SimBody):
        return service.simulate(b.scenario)

    @app.post("/api/fray")
    def fray(b: FrayBody):
        return service.fray(b.alert)

    @app.post("/api/preview")
    def preview(b: PreviewBody):
        return service.preview(Scope(**b.model_dump()))

    @app.post("/api/suppressions")
    def suppress(b: SuppressBody):
        return service.suppress(b.preview, b.owner, b.reason, b.days)

    @app.delete("/api/suppressions/{sid}")
    def unsuppress(sid: str):
        return service.unsuppress(sid)

    @app.get("/api/stream")
    async def stream(request: Request, once: bool = False):
        async def body():
            last = None
            while not await request.is_disconnected():
                version = service.db.version
                if version != last:
                    last = version
                    active = [j for j in service.db.all("job")[:20]
                              if j["state"] == "running" or time.time() - (j["ended"] or 0) < 30]
                    yield f"data: {json.dumps({'version': version, 'jobs': active})}\n\n"
                if once:
                    return
                await asyncio.sleep(0.4)
        return StreamingResponse(body(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})

    @app.api_route("/api/{rest:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"])
    def unknown(rest: str):  # or the pages below would answer for a route that does not exist
        raise HTTPException(404, "There is nothing at this address.")

    if not top:
        return app
    app.mount("/recorded", Recorded(
        (lambda: (service, replay)) if replay else (lambda: recordings.load(recorded or recordings.DEFAULT))))
    dist = ROOT / "frontend/dist"
    if dist.exists():
        app.mount("/", StaticFiles(directory=dist, html=True))
    return app
