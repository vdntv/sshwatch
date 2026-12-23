"""Check the local dashboard and audit v3 totals without printing IP addresses."""

import csv
import io
import json
import os
import time
import urllib.request
from collections import Counter
from urllib.parse import urlencode

HOST = os.getenv("SSHWATCH_URL", "http://127.0.0.1:8743")


def get(path, host=HOST):
    time.sleep(0.3)
    with urllib.request.urlopen(host + path, timeout=12) as r:
        assert r.status == 200
        return r.read().decode()


assert "console/app.js" in get("/")
end = int(time.time()) - 15
for period in ["1h", "24h", "7d", "30d", "90d"]:
    query = "?" + urlencode({"period": period, "end": end})
    data = json.loads(get("/api/report" + query))
    log = json.loads(get("/api/log" + query))
    rows = json.loads(get("/api/export/json" + query))
    csvrows = list(csv.DictReader(io.StringIO(get("/api/export/csv" + query))))
    assert data["live"]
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
