"""Check the local dashboard and audit v3 totals without printing IP addresses."""

import csv
import io
import json
import os
import time
import urllib.request
from collections import Counter
from statistics import median
from urllib.parse import urlencode

HOST = os.getenv("SSHWATCH_URL", "http://127.0.0.1:8743")


def get(path, host=HOST):
    time.sleep(0.3)
    with urllib.request.urlopen(host + path, timeout=12) as r:
        assert r.status == 200
        return r.read().decode()


assert "console/app.js" in get("/")
reader = json.loads(get("/api/pipeline"))
assert reader["live"] and reader["database_bytes"] > 0
assert len(reader["minutes"]) == 60 and len(reader["activity"]) == 24
assert reader["now"] - reader["heartbeat"] < reader["stale_after"]
end = int(time.time()) - 15
for period in ["1h", "24h", "7d", "30d", "90d"]:
    query = "?" + urlencode({"period": period, "end": end})
    data = json.loads(get("/api/report" + query))
    log = json.loads(get("/api/log" + query))
    rows = json.loads(get("/api/export/json" + query))
    csvrows = list(csv.DictReader(io.StringIO(get("/api/export/csv" + query))))
    assert data["live"]
    issued = [b for b in data["bans"] if not b["restored"] and b["start"] >= data["start"]]
    matched = [b for b in issued if b["first"] is not None]
    repeat = Counter(b["ip"] for b in issued)
    assert data["enforcement"] == {
        "issued": len(issued),
        "matched": len(matched),
        "repeat_ips": sum(count >= 2 for count in repeat.values()),
        "median_seconds": median(b["start"] - b["first"] for b in matched) if matched else None,
        "median_attempts": median(b["attempts"] for b in matched) if matched else None,
    }
    if data["incidents"]:
        item = data["incidents"][0]
        key = urlencode(dict(source=item["ip"], first=item["first"], last=item["last"]))
        timeline = json.loads(get("/api/incident" + query + "&" + key))
        assert timeline["total"] >= item["count"]
        assert [m["ts"] for m in timeline["milestones"] if m["action"] == "first"] == [
            item["first"]
        ]
        assert all(r["ts"] <= end for r in timeline["entries"])
        assert timeline["level"] == item["level"]
    assert (
        log["total"]
        == len(rows)
        == len(csvrows)
        == data["events"]
        == sum(map(sum, data["timeline"]))
    )
    assert log["rows"] == rows[:25]
    assert len(data["sources"]) == len({r["ip"] for r in rows})
    assert sum(n for code, country, n in data["countries"]) == len(rows)
    assert Counter(r["username"] for r in rows) == dict(data["targets"])
    assert all(r["outcome"] in {"failed", "limit", "invalid"} for r in rows)
    assert all(
        0 <= r["risk"] == sum(r["parts"].values()) <= 100
        for r in data["incidents"] + data["sources"]
    )
    for i, k in enumerate(["observed", "high", "critical"]):
        assert sum(bucket[i] for bucket in data["timeline"]) == sum(
            r["severity"] == k for r in rows
        )
    print(
        period,
        len(rows),
        "events",
        len(data["incidents"]),
        "incidents",
        len(data["patterns"]),
        "matches",
        len(data["bans"]),
        "ban records",
        flush=True,
    )
