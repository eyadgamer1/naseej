"""Every custom detection fires on its own attack capture and stays quiet on a benign one."""
import pytest

from naseej import sim
from naseej.config import PCAPS
from naseej.engine import Engine

pytestmark = pytest.mark.engine
# detection: (capture that must fire it, benign capture that must not)
PAIRS = {
    9000001: ("ssh-guess", "admin-typos"),
    9000002: ("web-inject", "update-client"),
    9000003: ("tool-download", "update-client"),
    9000004: ("smb-lateral", "backup"),
    9000005: ("exfil", "backup"),
    9000006: ("scan", "update-client"),
    "Naseej::Beaconing": ("beacon", "backup"),
    "Naseej::DNS_Tunnel": ("dns-tunnel", "update-client"),
    "Naseej::Admin_Share": ("smb-lateral", "backup"),
}


@pytest.fixture(scope="module")
def fired():
    engine = Engine("naseej-test")
    engine.start()
    yield {s: {e.sid or e.name for e in engine.run(PCAPS / f"{s}.pcap") if e.kind == "alert"} for s in sim.load_all()}
    engine.stop("suricata")
    engine.stop("zeek")


@pytest.mark.parametrize("detection", PAIRS)
def test_fires_on_attack_and_not_on_benign(fired, detection):
    attack, benign = PAIRS[detection]
    assert detection in fired[attack]
    assert detection not in fired[benign]


@pytest.mark.parametrize("scenario", ["beacon", "dns-tunnel"])
def test_behaviour_only_attacks_are_missed_by_suricata(fired, scenario):
    assert not [d for d in fired[scenario] if isinstance(d, int)]
    assert [d for d in fired[scenario] if isinstance(d, str)]


def test_known_false_positives_are_still_there_to_be_measured(fired):
    # The steady update client looks like a beacon and the inventory scan like a scan. The report counts both.
    assert "Naseej::Beaconing" in fired["update-client"]
    assert 9000006 in fired["inventory-scan"]
