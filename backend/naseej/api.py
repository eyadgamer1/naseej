"""HTTP API and static files. Reads are plain GETs; anything that acts needs our own request header."""
import asyncio
import json
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import sim
from .config import ROOT
from .regret import Scope
from .service import ENGINES, Refused, Service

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


def create_app(service: Service, monitor: bool = True, replay: dict | None = None) -> FastAPI:
    """`replay`: serve a recorded database read-only, at the moments listed in the recording."""
    @asynccontextmanager
    async def life(_: FastAPI):
        if monitor:
            service.start()
        yield
        service.stop()

    def moment(now: float | None) -> float:
        return now or (replay["steps"][0]["at"] if replay else time.time())

    app = FastAPI(title="Naseej", lifespan=life, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # Browsers do not let another site send this header without our permission, which we never give.
        if request.method != "GET" and request.headers.get("x-naseej") != "1":
            return JSONResponse({"detail": "This request did not come from Naseej."}, 403)
        if request.method != "GET" and replay:
            return JSONResponse({"detail": "This is a replay of recorded runs, so nothing can be changed."}, 409)
        if request.url.path.startswith("/api/") and request.headers.get("sec-fetch-site", "none") not in (
                "same-origin", "none"):
            return JSONResponse({"detail": "Another website may not use Naseej."}, 403)
        response = await call_next(request)
        response.headers.update(SECURITY)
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
        return service.threads(until - hours * 3600, until)

    @app.get("/api/events")
    def events(id: list[str] = Query(max_length=400)):
        return [e for i in id if (e := service.db.event(i))]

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
        if replay:
            rules = {r["sid"]: r for r in replay["rules"]}
        else:
            try:
                service.library.baseline  # noqa: B018 - replays the test set when the rules are new
            except (RuntimeError, OSError) as e:
                raise Refused("The rules are new and the test set could not be replayed with them. Start Docker Desktop "
                              "and open this page again.") from e
        for t in [] if replay else service.library.scenarios.values():
            for e in service.library.baseline.get(t.id, []):
                if e.sid:
                    row = rules.setdefault(e.sid, {"sid": e.sid, "name": e.name, "attack": 0, "benign": 0, "live": 0})
                    row[t.kind] += 1
        for e in [] if replay else service.db.events(since=time.time() - 86400, kind="alert"):
            if e.sid in rules:
                rules[e.sid]["live"] += 1
        # A recording contains its own rules. Opening the live library would
        # fingerprint a local ruleset that a replay-only machine need not have.
        scenarios = sim.load_all() if replay else service.library.scenarios
        manual = service.db.get("kv", "manual") or {}
        return {"manual": manual.get("text"), "rules": sorted(rules.values(), key=lambda r: -r["benign"]), "suppressions": service.db.all("suppression"),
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

    dist = ROOT / "frontend/dist"
    if dist.exists():
        app.mount("/", StaticFiles(directory=dist, html=True))
    return app
