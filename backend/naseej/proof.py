"""Quiet proof: what the ledger says about one host and technique at one moment."""
import ipaddress
from dataclasses import dataclass


@dataclass
class Cell:
    state: str  # proven, stale, untested, blind, down
    since: float | None
    reason: str
    proven_at: float | None = None


def _suppression_matches(data: dict, sids: list[int], ip: str) -> bool:
    if data["sid"] not in sids:
        return False
    if not data.get("ip"):
        return True
    # The canary's peer is chosen per run, so only a scope that covers this host is known to match.
    return ipaddress.ip_address(ip) in ipaddress.ip_network(data["ip"], strict=False)


def _span(seconds: float) -> str:
    return f"{seconds / 3600:g} hours" if seconds >= 3600 else f"{seconds / 60:g} minutes"


def state_at(ledger: list[dict], host: str, technique: str, t: float, engines: list[str], ttl: float,
             ip: str) -> Cell:
    """Pure function of the ledger, so the cloth can be redrawn for any past moment."""
    open_gap: dict[str, float] = {}
    result: Cell | None = None
    sids: list[int] = []
    provers: list[str] = []

    def lose(ts: float, why: str) -> None:
        nonlocal result
        if result and result.state == "proven":
            result = Cell("stale", ts, why, result.proven_at)

    # A proof speaks for the moment its test was sent: whatever changed while the alert was on its way came after it.
    sent = {e["data"].get("run"): e["ts"] for e in ledger if e["kind"] == "canary_sent"}
    for e in sorted((e for e in ledger if e["ts"] <= t), key=lambda e: (
            sent.get(e["data"].get("run"), e["ts"]) if e["kind"] == "canary_seen" else e["ts"])):
        ts, kind, data = e["ts"], e["kind"], e["data"]
        mine = e["host"] == host and e["technique"] == technique
        if result and result.state == "proven" and ts > result.proven_at + ttl:
            lose(result.proven_at + ttl, f"The proof is older than {_span(ttl)}.")
        if kind == "canary_seen" and mine:
            result, sids = Cell("proven", ts, "A test attack was seen end to end.", ts), data["sids"]
            provers = data["engines"]
            # A gap starts at the last heartbeat, so it can lie before this proof and still be open.
            if silent := open_gap.keys() & set(provers):
                lose(ts, f"{min(silent).title()} was not delivering reliably around the last test.")
        elif kind == "canary_missed" and mine:
            result = Cell("blind", ts, "A test attack was sent and no alert arrived.", result and result.proven_at)
        elif kind == "ruleset_change":
            lose(ts, "The detection rules changed after the last proof.")
        elif kind == "sensor_restart" and data["engine"] in provers:
            lose(ts, f"{data['engine'].title()} stopped or restarted after the last proof.")
        elif kind == "suppression_added" and _suppression_matches(data, sids, ip):
            lose(ts, "A new suppression covers the alert that proved this.")
        elif kind == "fray_gap" and mine:
            lose(ts, f"Only {data['held']} of {data['total']} variations were caught.")
        elif kind == "gap_start" and data["engine"] in engines:
            open_gap.setdefault(data["engine"], ts)
            if data["engine"] in provers:
                lose(ts, f"{data['engine'].title()} stopped delivering after the last proof.")
        elif kind == "gap_end":
            open_gap.pop(data["engine"], None)

    if len(open_gap) == len(engines):
        names = " and ".join(e.title() for e in engines)
        return Cell("down", max(open_gap.values()), f"{names} {'is' if len(engines) == 1 else 'are'} not delivering events.", result and result.proven_at)
    if result is None:
        return Cell("untested", None, "No test has been run.")
    if result.state == "proven" and t > result.proven_at + ttl:
        lose(result.proven_at + ttl, f"The proof is older than {_span(ttl)}.")
    return result
