"""Configure this project's Security Onion for Naseej. Safe to run again.

uv run python lab/vm/deploy.py settings   Zeek on, our Zeek policy, our Suricata rules, firewall; then a highstate
uv run python lab/vm/deploy.py zeek       our Zeek script only, after a change
uv run python lab/vm/deploy.py reader     read-only Elasticsearch user, and Security Onion's CA certificate
uv run python lab/vm/deploy.py rules      copy the rules Security Onion really loaded into data/rules

Every setting is one that Security Onion Console offers under Administration > Configuration, written to the same files.
"""
import json
import secrets
import shlex
import sys

import yaml
from naseej.config import DATA, ROOT, read_env
from onion import root

PILLAR = "/opt/so/saltstack/local/pillar"
ZEEK = "/opt/so/saltstack/local/salt/zeek/policy/custom/naseej"
RULES = "/nsm/rules/custom-local-repos/local-suricata"
APP_HOST = "192.168.18.1"  # this computer's address on the host-only network
READER = "naseej_reader"


def put(path: str, text: str) -> None:
    root(f"mkdir -p {path.rsplit('/', 1)[0]}; cat > {path}; chown socore:socore {path}", text.encode())


def setting(file: str, key: str, value) -> None:
    put("/tmp/naseej-value.yaml", yaml.safe_dump(value))
    root(f"touch {PILLAR}/{file} && so-yaml.py replace {PILLAR}/{file} {key} file:/tmp/naseej-value.yaml")


def policy() -> None:
    put(f"{ZEEK}/__load__.zeek", "@load ./naseej\n")
    put(f"{ZEEK}/naseej.zeek", (ROOT / "detections/zeek/naseej.zeek").read_text(encoding="utf-8"))


def zeek() -> None:
    policy()
    print(root("salt-call state.apply zeek -l error | grep -E 'Succeeded|Failed:|Result: False'; so-zeek-restart | tail -1"))


def settings() -> None:
    policy()
    put(f"{RULES}/naseej.rules", (ROOT / "detections/suricata/naseej.rules").read_text(encoding="utf-8"))
    git = f"sudo -u socore git -C {RULES} -c user.name=naseej -c user.email=naseej@naseej.lab"
    root(f"{git} add naseej.rules; {git} diff --cached --quiet || {git} commit -qm 'Naseej rules'")
    setting("global/soc_global.sls", "global.mdengine", "ZEEK")
    defaults = yaml.safe_load(root("cat /opt/so/saltstack/default/salt/zeek/defaults.yaml"))
    setting("zeek/soc_zeek.sls", "zeek.config.local.load",
            [*defaults["zeek"]["config"]["local"]["load"], "custom/naseej"])
    setting("firewall/soc_firewall.sls", "firewall.hostgroups.elasticsearch_rest", [APP_HOST])
    # By default a new alert can wait 30 seconds before searches find it.
    for index in ("so-zeek", "so-suricata", "so-suricata_x_alerts"):
        setting("elasticsearch/soc_elasticsearch.sls",
                f"elasticsearch.index_settings.{index}.index_template.template.settings.index.refresh_interval", "2s")
    # The 600 MB that setup chose is too little for its own rule import (circuit_breaking_exception).
    setting("minions/so-eval_eval.sls", "elasticsearch.esheap", "1000m")
    # File analysis is not used here, and the machine has the minimum memory.
    for part in ("backend", "filestream", "frontend", "manager", "coordinator", "gatekeeper"):
        setting("minions/so-eval_eval.sls", f"strelka.{part}.enabled", False)
    print(root("salt-call state.highstate -l error | tee /tmp/naseej-highstate.log |"
               " grep -E 'Succeeded|Failed:|Result: False|Total run' "))
    # A template only reaches new indices, so an index with the old setting makes room for a new one.
    for stream in ("logs-suricata.alerts-so", "logs-zeek-so"):
        live = json.loads(root(f"so-elasticsearch-query {stream}/_settings"))
        if live[max(live)]["settings"]["index"].get("refresh_interval") != "2s":
            root(f"so-elasticsearch-query {stream}/_rollover -X POST")


def query(path: str, body: dict) -> None:
    answer = root(f"so-elasticsearch-query {shlex.quote(path)} -X PUT -d @-", json.dumps(body).encode())
    if "error" in json.loads(answer):
        raise RuntimeError(answer[:600])


def reader() -> None:
    if "NASEEJ_ES_PASSWORD" not in read_env():
        with open(ROOT / ".env", "a", encoding="utf-8") as f:
            f.write(f"NASEEJ_ES_URL=https://192.168.18.10:9200\nNASEEJ_ES_USER={READER}\n"
                    f"NASEEJ_ES_PASSWORD={secrets.token_urlsafe(24)}\nNASEEJ_ES_CA={(DATA / 'so-ca.crt').as_posix()}\n")
    query(f"_security/role/{READER}", {"cluster": [], "indices": [
        {"names": ["logs-*", "so-detection"], "privileges": ["read", "view_index_metadata"]}]})
    query(f"_security/user/{READER}", {"password": read_env()["NASEEJ_ES_PASSWORD"], "roles": [READER],
                                      "full_name": "Naseej, read only"})
    (DATA / "so-ca.crt").write_text(root("cat /etc/pki/ca.crt"), newline="\n")
    print("Read-only user", READER, "is ready")


def rules() -> None:
    out = DATA / "rules/security-onion.rules"
    out.parent.mkdir(parents=True, exist_ok=True)
    text = root("cat /opt/so/rules/suricata/*.rules")
    out.write_text("\n".join(line for line in text.splitlines() if "sid:90000" not in line) + "\n", encoding="utf-8",
                   newline="\n")
    print(sum(line.startswith("alert") for line in text.splitlines()), "active rules exported")


if __name__ == "__main__":
    {"settings": settings, "zeek": zeek, "reader": reader, "rules": rules}[sys.argv[1]]()
