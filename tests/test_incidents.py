"""Local regression coverage for the v3 collector and public API."""

import csv
import io
import sqlite3
from time import time

import pytest
from fastapi.testclient import TestClient

from sshwatch import api, collector, integrations
from sshwatch.detection import detect, peak, score
from sshwatch.enforcement import BanReader
from sshwatch.reporting import Filters, report

KEY = b"test-only"
IP = "1.1.1.1"
OTHER = "8.8.8.8"


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = tmp_path / "t.db"
    conn = sqlite3.connect(path)
    collector.initialize(conn)
    monkeypatch.setattr(api, "DB", path.as_uri() + "?mode=ro")
    now = int(time())
    with conn:
        conn.execute("INSERT INTO state VALUES(1,?,600,3,6,?)", (now, now))
        conn.execute("INSERT INTO metadata VALUES('coverage',?)", (now - 90 * 86400,))
    yield conn
    conn.close()


def add(db, i, age=5, name="admin", ip=IP, archive=None, accepted=False):
    kind = "Accepted publickey for" if accepted else "Invalid user"
    with db:
        collector.ingest(
            db,
            KEY,
            {
                "__CURSOR": "private-" + str(i),
                "__REALTIME_TIMESTAMP": str((int(time()) - age) * 1000000),
                "MESSAGE": f"{kind} {name} from {ip} port 1234 ssh2",
            },
            archive,
        )


def test_routes(db):
    client = TestClient(api.app)
    assert "SSH activity" in client.get("/").text
    assert "console/app.js" in client.get("/").text
    for path in (
        "/private/evidence.db",
        "/data/watch3.db",
        "/integrations.py",
        "/console/%2e%2e/private/alias.key",
    ):
        assert client.get(path).status_code == 404


def test_session_edges():
    assert peak([0, 60, 61], 60) == 2
    groups = {IP: [(t, "a", "high") for t in [0, 300, 600, 1201, 1202, 1203]]}
    rows, patterns = detect(groups, 600, 3, 6, 1203)
    assert len(rows) == 2 and rows[0]["active"] and not rows[1]["active"]
    assert not patterns and sum(score(100, 100, 100, 86400, True).values()) == 100


def test_pattern_and_slow_groups():
    seq = [(i, str(i % 3), "critical") for i in range(12)]
    slow = [(i * 901, "one", "observed") for i in range(11)]
    rows, matches = detect({IP: seq, OTHER: seq, "a": slow}, 600, 3, 6, 10000)
    assert len(matches) == 1 and matches[0]["count"] == 24
    assert sorted(i["level"] for i in rows) == ["Critical", "Critical", "Slow"]
    assert all(i["parts"]["Shared pattern"] == 15 for i in rows if i["level"] == "Critical")
    assert not detect({IP: seq, OTHER: seq[:-1]}, 600, 3, 6, 12)[1]


def test_archive_stays_private(db):
    archive = sqlite3.connect(":memory:")
    archive.execute("CREATE TABLE evidence(cursor PRIMARY KEY,ts,source,target,outcome)")
    for i in range(6):
        add(db, i, archive=archive)
    assert db.execute("SELECT sum(n) FROM hours").fetchone()[0] == 6
    add(db, 6, archive=archive, accepted=True)
    assert not db.execute("SELECT 1 FROM events").fetchone()
    assert not db.execute("SELECT 1 FROM hours").fetchone()
    assert archive.execute("SELECT count(*) FROM evidence").fetchone()[0] == 7
    assert "accepted" not in TestClient(api.app).get("/api/report").text


def test_ban_history_and_replay(db, tmp_path):
    path = tmp_path / "f.log"
    line = "2026-12-19 20:11:41,252 fail2ban.actions [1234]: NOTICE  [sshd] Ban 1.1.1.1\n"
    path.write_text(line + line.replace("sshd", "nginx") + line.replace("1.1.1.1", "10.10.0.9"))
    reader = BanReader(path)
    reader.sync(db, KEY, 111)
    with path.open("a") as f:
        f.write(line.replace("20:11", "21:11").replace("Ban ", "Unban "))
    reader.sync(db, KEY, 112)
    BanReader(path).sync(db, KEY, 113)
    assert db.execute("SELECT source,ended-started FROM bans").fetchall() == [(IP, 3600)]
    collector.exclude(db, KEY, IP)
    BanReader(path).sync(db, KEY, 114)
    assert not db.execute("SELECT * FROM bans").fetchone()


@pytest.mark.parametrize("period", ["1h", "24h", "7d", "30d", "90d"])
def test_buckets_and_comparison(db, period):
    now = int(time())
    for i in range(50):
        add(db, i, i * 12345)
    result = report(db, Filters(period=period), api.network, api.status, now + 1)
    assert sum(map(sum, result["timeline"])) == result["events"]
    assert sum(x[2] for x in result["countries"]) == result["events"]
    assert result["sources"][0]["risk"] == sum(result["sources"][0]["parts"].values())
    if period == "90d":
        assert result["previous"] is None


def test_log_filters_exports(db):
    client = TestClient(api.app)
    for i in range(35):
        add(db, i, name="-value" if i % 2 else "root")
    net = api.network(IP)
    params = {"ip": IP, "username": "-value", "q": "VaL"}
    if net.asn:
        params.update(country=net.code, asn=net.asn)
    log = client.get("/api/log", params=params).json()
    assert log["total"] == 17
    assert len(client.get("/api/log?page=2").json()["rows"]) == 10
    assert client.get("/api/export/json", params=params).json() == log["rows"]
    csv_rows = list(
        csv.DictReader(io.StringIO(client.get("/api/export/csv", params=params).text))
    )
    assert len(csv_rows) == 17 and csv_rows[0]["username"] == "'-value"
    assert client.get("/api/log?country=ZZ&username=missing").json()["total"] == 0
    assert client.get("/api/report?start=100&end=99").status_code == 422
    assert client.get("/api/report?country=AbCd").status_code == 422
    assert client.get("/api/export/xml").status_code == 422


def test_opt_in_and_cache(db, monkeypatch):
    calls = []

    def fake(url, body=None, headers=None):
        calls.append(url.split("/")[2])
        return {"ok": True, "data": {"abuseConfidenceScore": 32, "totalReports": 11}}

    monkeypatch.setattr(integrations, "request", fake)
    for i in range(9):
        add(db, i)
    now = int(time())
    integrations.check(db, {}, now)
    assert calls == []
    config = {
        "ABUSEIPDB_KEY": "dummy",
        "TELEGRAM_TOKEN": "123:dummy",
        "TELEGRAM_CHAT_ID": "test",
        "DISCORD_WEBHOOK": "https://discord.com/api/webhooks/123/dummy",
    }
    integrations.check(db, config, now)
    integrations.check(db, config, now + 60)
    assert sorted(calls) == ["api.abuseipdb.com", "api.telegram.org", "discord.com"]
    assert db.execute("SELECT score FROM reputation").fetchone()[0] == 32
