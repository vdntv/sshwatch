"""Compare live responses to the local journal without printing identifiers."""

import hmac
import ipaddress
import json
import os
import sqlite3
import subprocess
import time
import urllib.request
from collections import Counter
from pathlib import Path

from sshwatch import collector as c

BASE = os.getenv("SSHWATCH_URL", "http://127.0.0.1:8743")


def get(path):
    time.sleep(0.28)
    with urllib.request.urlopen(BASE + path, timeout=10) as response:
        assert response.status == 200
        return json.load(response)


assert get("/api/health") == {"status": "ok"}
db = sqlite3.connect("file:data/watch3.db?mode=ro", uri=True)
assert db.execute("PRAGMA quick_check").fetchone()[0] == "ok"
key = Path("private/alias.key").read_bytes()
hidden = {row[0] for row in db.execute("SELECT digest FROM protected")}
for period in ("1h", "24h", "7d"):
    s = get("/api/summary?period=" + period)
    journal = subprocess.check_output(
        [
            "journalctl",
            "--no-pager",
            *c.journal_fields(),
            "--since",
            "@" + str(s["start"]),
            "--until",
            "@" + str(s["now"]) + ".999999",
            "-o",
            "json",
            "--output-fields=MESSAGE",
        ]
    )
    expected = Counter()
    for line in journal.splitlines():
        record = json.loads(line)
        row = c.parse(record.get("MESSAGE"))
        if row is None:
            continue
        source, user, outcome = row
        ip = ipaddress.ip_address(source)
        if not ip.is_global or ip.is_multicast or "%" in source:
            continue
        excluded = hmac.digest(key, source.encode(), "sha256") in hidden
        if outcome == "accepted":
            assert excluded
        if not excluded:
            expected[c.timestamp(record), source, c.public_username(user), outcome] += 1
    assert expected.total() == s["events"], (period, expected.total(), s["events"])
    counts = Counter()
    locations = Counter()
    actual = Counter()
    for offset in range(0, max(1, s["events"]), 100):
        events = get(f"/api/events?limit=100&period={period}&until={s['now']}&offset={offset}")
        for event in events["events"]:
            assert set(event) == {
                "ts",
                "source",
                "target",
                "outcome",
                "severity",
                "network",
            }
            assert event["outcome"] in {"invalid", "failed", "limit"}
            actual[event["ts"], event["source"], event["target"], event["outcome"]] += 1
            counts[event["severity"]] += 1
            locations[event["network"]["country"]] += 1
    assert actual == expected
    assert locations == {item["name"]: item["count"] for item in s["countries"]}
    for level in ["observed", "high", "critical"]:
        assert sum(b[level] for b in s["timeline"]) == counts[level]
    print(
        period,
        "verified",
        counts.total(),
        "public events across",
        len(locations),
        "country groups",
    )
