"""Exercise the launcher with a temporary journal command and a loopback socket."""

import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


def test_local_start_and_replay(tmp_path):
    root = Path(__file__).resolve().parents[1]
    (tmp_path / "console").symlink_to(root / "console", target_is_directory=True)
    journal = tmp_path / "journalctl"
    journal.write_text(
        """#!/usr/bin/env python3
import json, sys, time
if '-n' in sys.argv:
    print(json.dumps({'__REALTIME_TIMESTAMP': str(int(time.time()) * 1000000)}))
    sys.exit(0)
if '--follow' not in sys.argv:
    sys.exit(1)
row = {
    '__CURSOR': 'local-fixture',
    '__REALTIME_TIMESTAMP': str(int(time.time()) * 1000000),
    'MESSAGE': 'Invalid user tester from 1.1.1.1 port 5678',
}
for _ in range(2):
    print(json.dumps(row), flush=True)
time.sleep(60)
"""
    )
    journal.chmod(0o700)
    env = dict(os.environ, PYTHONPATH=str(root), PATH=f"{tmp_path}:{os.environ['PATH']}")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    for _ in range(2):
        worker = subprocess.Popen(
            [sys.executable, "-m", "sshwatch", "--port", str(port)],
            cwd=tmp_path,
            env=env,
        )
        try:
            for _attempt in range(100):
                assert worker.poll() is None
                try:
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/summary", timeout=2
                    ) as response:
                        result = json.load(response)
                    if result["events"] and result["live"]:
                        break
                except urllib.error.URLError:
                    pass
                time.sleep(0.1)
            else:
                raise AssertionError("collector or API did not become ready")
            assert result["live"] and result["events"] == 1
        finally:
            worker.send_signal(signal.SIGTERM)
            worker.wait(timeout=10)
        assert worker.returncode == 0
