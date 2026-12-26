"""Serve one recording on a chosen port: uv run python scripts/serve_recording.py recordings/demo 8702"""
import sys
from pathlib import Path

import uvicorn
from naseej import replay
from naseej.api import create_app

service, recording = replay.load(Path(sys.argv[1]))
uvicorn.run(create_app(service, monitor=False, replay=recording), host="127.0.0.1", port=int(sys.argv[2]),
            log_level="warning")
