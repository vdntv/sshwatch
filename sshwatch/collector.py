"""Follow OpenSSH records. Retain structured fields and discard message bodies."""

import hmac
import ipaddress
import json
import os
import re
import select
import sqlite3
import subprocess
import time
from pathlib import Path

from sshwatch import pipeline
from sshwatch.enforcement import BanReader

DAY = 86400
WINDOW = int(os.getenv("WINDOW_SECONDS", "600"))
HIGH = int(os.getenv("HIGH", "3"))
CRITICAL = int(os.getenv("CRITICAL", "6"))
if not (1 <= HIGH < CRITICAL <= 10000 and 1 <= WINDOW <= DAY):
    raise ValueError("Check HIGH, CRITICAL and WINDOW_SECONDS")

AUTH = re.compile(
    r"(?P<kind>Invalid user|Failed [\w@./+-]+ for|Accepted [\w@./+-]+ for|"
    r"(?:error: )?maximum authentication attempts exceeded for) "
    r"(?:invalid user )?(?P<user>.*?) from (?P<ip>\S+) port \d+"
    r"(?: ssh\d+(?:: .*)?)?(?: \[preauth\])?"
)


def parse(message):
    if not isinstance(message, str) or not (m := AUTH.fullmatch(message)):
        return
    try:
        addr = ipaddress.ip_address(m["ip"])
    except ValueError:
        return
    kind = m["kind"]
    outcomes = {"Accepted": "accepted", "Invalid": "invalid", "Failed": "failed"}
    outcome = outcomes.get(kind.split()[0], "limit")
    return str(getattr(addr, "ipv4_mapped", None) or addr), m["user"], outcome


def initialize(db):
    schema = Path(__file__).with_name("schema.sql")
    db.executescript(schema.read_text(encoding="utf-8"))


def timestamp(record):
    """Split journald realtime microseconds at the UTC second boundary."""
    match = re.fullmatch(r"([0-9]+)[0-9]{6}", record["__REALTIME_TIMESTAMP"])
    if not match:
        raise ValueError("Invalid journal timestamp")
    return int(match[1])


def public_username(user):
    if not user:
        return "[empty]"
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,32}", user) or re.fullmatch(
        r"(?:[0-9a-fA-F]{20,}|(?:ghp_|github_pat_|sk-|AKIA|xox[baprs]-).*)", user
    ):
        return "[redacted]"
    return user


def exclude(db, key, address):
    db.execute(
        "INSERT OR IGNORE INTO protected VALUES(?)",
        (hmac.digest(key, address.encode(), "sha256"),),
    )
    for table in ("events", "bans", "reputation"):
        db.execute(f"DELETE FROM {table} WHERE source=?", (address,))


def ingest(db, key, record, archive=None):
    parsed = parse(record.get("MESSAGE"))
    if not parsed:
        return
    address, user, outcome = parsed
    ts = timestamp(record)

    if archive is not None:
        archive.execute(
            "INSERT OR IGNORE INTO evidence VALUES(?,?,?,?,?)",
            (record["__CURSOR"], ts, address, public_username(user), outcome),
        )
    ip = ipaddress.ip_address(address)
    if not ip.is_global or ip.is_multicast or "%" in address:
        return
    digest = hmac.digest(key, address.encode(), "sha256")
    if outcome == "accepted":
        exclude(db, key, address)
        return
    if db.execute("SELECT 1 FROM protected WHERE digest=?", (digest,)).fetchone():
        return
    source = address
    target = public_username(user)
    count = (
        db.execute(
            """
        SELECT count(*) FROM (SELECT 1 FROM events WHERE source=?
        AND ts BETWEEN ? AND ? LIMIT ?)
    """,
            (source, ts - WINDOW, ts, CRITICAL),
        ).fetchone()[0]
        + 1
    )
    severity = "critical" if count >= CRITICAL else "high" if count >= HIGH else "observed"
    inserted = db.execute(
        """INSERT OR IGNORE INTO events(cursor,ts,source,target,outcome,severity)
                  VALUES(?,?,?,?,?,?)""",
        (record["__CURSOR"], ts, source, target, outcome, severity),
    )
    if inserted.rowcount:
        pipeline.record_ingestion(db, ts, int(time.time()))


def journal_fields():
    """Trust only the root-owned SSH daemon in the configured unit."""
    unit = os.getenv("SSH_UNIT", "ssh.service")
    return [f"_SYSTEMD_UNIT={unit}", "_COMM=sshd", "_COMM=sshd-session", "_UID=0"]


def main():
    Path("data").mkdir(mode=0o750, exist_ok=True)
    Path("private").mkdir(mode=0o700, exist_ok=True)
    secret = Path("private/alias.key")
    if not secret.exists():
        if Path("data/watch3.db").exists():
            raise RuntimeError("Restore the alias key before resuming collection")
        with secret.open("xb") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(os.urandom(32))
    key = secret.read_bytes()
    if len(key) != 32:
        raise ValueError("Invalid alias key")
    db = sqlite3.connect("data/watch3.db")
    initialize(db)
    archive = sqlite3.connect("private/evidence.db")
    archive.executescript("""
        CREATE TABLE IF NOT EXISTS evidence(cursor TEXT PRIMARY KEY,ts INTEGER,source TEXT,target TEXT,outcome TEXT);
        CREATE INDEX IF NOT EXISTS evidence_time ON evidence(ts);
    """)
    reader = BanReader()
    state = db.execute("SELECT checkpoint FROM state").fetchone()
    now = int(time.time())
    start = max(now - 90 * DAY, int(state[0]) - 60) if state else now - 90 * DAY
    cmd = [
        "journalctl",
        "--no-pager",
        "--follow",
        "--no-tail",
        "--since",
        f"@{start}",
        "--output=json",
        "--output-fields=MESSAGE",
        *journal_fields(),
    ]
    # Seed exclusions before any historical failures become visible.
    accepted_cmd = [
        "journalctl",
        "--no-pager",
        "--grep=^Accepted ",
        "--output=json",
        "--output-fields=MESSAGE",
        *journal_fields(),
    ]
    with db:
        db.execute("REPLACE INTO metadata VALUES('catching_up',1)")
    with db:
        for value in os.getenv("PRIVATE_IPS", "").split():
            addr = ipaddress.ip_address(value)
            addr = str(getattr(addr, "ipv4_mapped", None) or addr)
            exclude(db, key, addr)
        with subprocess.Popen(accepted_cmd, stdout=subprocess.PIPE) as seed:
            for line in seed.stdout:
                ingest(db, key, json.loads(line))
            if seed.wait() not in (0, 1):
                raise RuntimeError("Could not read SSH login history")
    # Mark the current end before following. A heartbeat during a backfill
    # would make partial history look complete to API readers.
    head = subprocess.check_output(
        [
            "journalctl",
            "--no-pager",
            "--since",
            f"@{start}",
            "-n",
            "1",
            "--output=json",
            "--output-fields=__REALTIME_TIMESTAMP",
            *journal_fields(),
        ]
    ).strip()
    until = int(json.loads(head)["__REALTIME_TIMESTAMP"]) if head else 0
    child = subprocess.Popen(cmd, stdout=subprocess.PIPE)
    buf = b""
    checkpoint = int(state[0]) if state else start
    refresh = prune = 0
    while True:
        if select.select([child.stdout], [], [], 2)[0]:
            chunk = os.read(child.stdout.fileno(), 65536)
            if not chunk:
                raise RuntimeError("journalctl exited")
            *lines, buf = (buf + chunk).split(b"\n")
            with db, archive:
                for line in lines:
                    record = json.loads(line)
                    checkpoint = timestamp(record)
                    if until and int(record["__REALTIME_TIMESTAMP"]) >= until:
                        until = 0
                    db.execute(
                        "INSERT OR IGNORE INTO metadata VALUES('coverage',?)",
                        (checkpoint,),
                    )
                    ingest(db, key, record, archive)
        now = int(time.time())
        if not until and now >= refresh:
            with db, archive:
                reader.sync(db, key, now)
                if now >= prune:
                    archive.execute("DELETE FROM evidence WHERE ts < ?", (now - 90 * DAY,))
                    db.execute("DELETE FROM bans WHERE started < ?", (now - 90 * DAY,))
                    db.execute("DELETE FROM reputation WHERE checked < ?", (now - 7 * DAY,))
                    db.execute("DELETE FROM events WHERE ts < ?", (now - 90 * DAY,))
                    db.execute("DELETE FROM reader_minutes WHERE minute < ?", (now - 2 * DAY,))
                    db.execute("DELETE FROM reader_gaps WHERE resumed < ?", (now - 90 * DAY,))
                    prune = now + 3600
                rss = int(Path("/proc/self/statm").read_text().split()[1]) * os.sysconf(
                    "SC_PAGE_SIZE"
                )
                pipeline.pulse(
                    db,
                    now,
                    int(time.process_time() * 1000),
                    rss,
                    (WINDOW, HIGH, CRITICAL),
                    checkpoint,
                )
            refresh = now + 10


if __name__ == "__main__":
    main()
