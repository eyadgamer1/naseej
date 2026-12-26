"""Give a running Naseej something to show: test some cells, then run every scenario. All results are real runs."""
import sys
import time

import httpx

api = httpx.Client(base_url="http://127.0.0.1:8700/api", headers={"X-Naseej": "1"}, timeout=60)


def do(path, **body):
    r = api.post(path, json=body)
    if r.status_code != 200:
        print(path, body, r.json()["detail"])
        return None
    job = r.json()
    while job["state"] == "running":
        time.sleep(0.5)
        job = api.get(f"/jobs/{job['id']}").json()
    print(path, body, job["state"], job["error"] or {k: v for k, v in job["result"].items() if k in (
        "seen", "engines", "latency", "error", "score")}, flush=True)
    return job


if "canaries" in sys.argv:
    for cell in api.get("/cloth?hours=1").json()["cells"]:
        if cell["host"] != "inventory":  # left untested on purpose: the cloth should show honest gaps
            do("/canary", host=cell["host"], technique=cell["technique"])
if "sims" in sys.argv:
    for s in api.get("/lab").json()["scenarios"]:
        do("/sim", scenario=s["id"])
