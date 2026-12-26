"""Download the Security Onion ISO in parallel chunks, resuming after interruption.

The result is only usable once `gpg --verify` accepts it; this script does not judge it.
"""
import json
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

URL = "https://download.securityonion.net/file/securityonion/securityonion-3.5.0-20261222.iso"
SIZE = 12_840_861_696
CHUNK = 32 * 1024 * 1024
lock = threading.Lock()


def main(target: Path) -> None:
    state = target.with_suffix(".chunks.json")
    # A file without a state file came from a sequential download: whole leading chunks are valid.
    if state.exists():
        done = set(json.loads(state.read_text()))
    else:
        done = set(range((target.stat().st_size if target.exists() else 0) // CHUNK))
    with open(target, "ab") as f:
        f.truncate(SIZE)

    def fetch(i: int) -> None:
        start, end = i * CHUNK, min((i + 1) * CHUNK, SIZE) - 1
        while True:
            try:
                req = urllib.request.Request(URL, headers={"Range": f"bytes={start}-{end}", "User-Agent": "curl/8"})
                with urllib.request.urlopen(req, timeout=60) as r:
                    data = r.read()
                if r.status == 206 and len(data) == end - start + 1:
                    break
            except OSError:
                pass
            except Exception as e:  # a short read raises http.client.IncompleteRead
                print("retry", i, type(e).__name__, flush=True)
            time.sleep(3)
        with lock, open(target, "r+b") as f:
            f.seek(start)
            f.write(data)
            done.add(i)
            state.write_text(json.dumps(sorted(done)))

    todo = [i for i in range((SIZE + CHUNK - 1) // CHUNK) if i not in done]
    with ThreadPoolExecutor(12) as pool:
        list(pool.map(fetch, todo))
    print("complete", target, SIZE)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
