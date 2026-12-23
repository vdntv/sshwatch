"""Local entry point. Production deployments run the two processes separately."""

import argparse
import os
import shutil
import signal
import socket
import subprocess
import sys
import time


def run():
    parser = argparse.ArgumentParser(
        prog="python -m sshwatch",
        description="Read the local SSH journal and serve SSHWatch on loopback.",
    )
    parser.add_argument("--port", type=int, default=8743)
    args = parser.parse_args()
    if not shutil.which("journalctl"):
        parser.error("journalctl is required. See the README for the hosted dashboard.")
    if not 1 <= args.port <= 65535:
        parser.error("Choose a port between 1 and 65535.")
    with socket.socket() as check:
        check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            check.bind(("127.0.0.1", args.port))
        except OSError as exc:
            parser.error(f"{exc}. Try --port with an unused port.")

    os.umask(0o077)
    workers = []

    def shutdown(_signal, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, shutdown)
    try:
        for cmd in [
            ["sshwatch.collector"],
            [
                "uvicorn",
                "sshwatch.api:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(args.port),
                "--no-access-log",
            ],
        ]:
            workers.append(
                subprocess.Popen([sys.executable, "-m", *cmd], start_new_session=True)
            )
        while all(worker.poll() is None for worker in workers):
            time.sleep(0.5)
        raise SystemExit("A worker stopped. Check the error above.")
    except KeyboardInterrupt:
        pass
    finally:
        for worker in workers:
            try:
                os.killpg(worker.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        for worker in workers:
            worker.wait()


if __name__ == "__main__":
    run()
