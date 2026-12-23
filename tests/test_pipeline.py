"""Synthetic fixtures only run inside pytest's temporary directory."""

import sqlite3

import pytest
from fastapi.testclient import TestClient

from sshwatch import api
from sshwatch import collector as c

KEY = b"x" * 32
MESSAGE = "Invalid user confidential from 1.1.1.1 port 12345"
NOW = 1800000000


@pytest.mark.parametrize(
    "message,expected",
    [
        (MESSAGE, ("1.1.1.1", "confidential", "invalid")),
        (
            "Failed publickey for invalid user alice from 2001:0db8::1 port 321 ssh2: RSA SHA256:x",
            ("2001:db8::1", "alice", "failed"),
        ),
        (
            "Failed password for root from ::ffff:192.0.2.1 port 1 ssh2",
            ("192.0.2.1", "root", "failed"),
        ),
        (
            "error: maximum authentication attempts exceeded for invalid user a from 192.0.2.1 port 22 ssh2 [preauth]",
            ("192.0.2.1", "a", "limit"),
        ),
        (
            "Accepted publickey for a from 192.0.2.1 port 22 ssh2: ED25519 SHA256:abc",
            ("192.0.2.1", "a", "accepted"),
        ),
        ("Invalid user a from 999.0.0.1 port 12", None),
        ("Connection closed by invalid user a 192.0.2.1 port 22 [preauth]", None),
        ("untrusted " + MESSAGE, None),
        (None, None),
    ],
)
def test_messages(message, expected):
    assert c.parse(message) == expected


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = tmp_path / "test.db"
    conn = sqlite3.connect(path)
    c.initialize(conn)
    monkeypatch.setattr(api, "DB", path.as_uri() + "?mode=ro")
    monkeypatch.setattr(api, "time", lambda: NOW)
    monkeypatch.setattr(c, "HIGH", 3)
    monkeypatch.setattr(c, "CRITICAL", 6)
    monkeypatch.setattr(c, "WINDOW", 600)
    with conn:
        conn.execute("INSERT INTO state VALUES(1,?,600,3,6,?)", (NOW, NOW))
    yield conn
    conn.close()


def add(db, i, ts=NOW, message=MESSAGE):
    with db:
        c.ingest(
            db,
            KEY,
            {
                "__CURSOR": str(i),
                "__REALTIME_TIMESTAMP": str(ts * 1000000),
                "MESSAGE": message,
            },
        )


def test_window_and_replay(db):
    add(db, 1, NOW - 601)
    add(db, 2, NOW - 600)
    add(db, 3)
    add(db, 3)
    add(db, 4, message=MESSAGE.replace("1.1.1.1", "8.8.8.8"))
    add(db, 5, message=MESSAGE.replace("Invalid user", "Failed password for"))
    for i in range(6, 10):
        add(db, i)
    assert [r[0] for r in db.execute("SELECT severity FROM events ORDER BY id")] == [
        "observed",
        "observed",
        "observed",
        "observed",
        "high",
        "high",
        "high",
        "critical",
        "critical",
    ]


def test_config(db, monkeypatch):
    monkeypatch.setattr(c, "HIGH", 2)
    monkeypatch.setattr(c, "CRITICAL", 3)
    for i in range(3):
        add(db, i)
    assert [r[0] for r in db.execute("SELECT severity FROM events ORDER BY id")] == [
        "observed",
        "high",
        "critical",
    ]


def test_public_api(db):
    client = TestClient(api.app)
    add(db, 0, NOW - 3600)
    add(db, 1, NOW - 3599)
    for i in range(2, 9):
        add(db, i)
    add(db, 9, message="Accepted publickey for private from 8.8.4.4 port 22 ssh2")
    res = client.get("/api/summary?period=1h")
    s = res.json()
    assert s["events"] == 8 and s["targets"] == s["sources"] == 1
    assert s["critical"] == 2 and s["high"] == 3
    assert sum(sum(b[k] for k in ("observed", "high", "critical")) for b in s["timeline"]) == 8
    assert s["top_sources"][0]["count"] == 8
    alias = s["top_targets"][0]["name"]
    result = client.get(
        "/api/events", params={"q": alias.upper(), "limit": 2, "severity": "critical"}
    )
    assert len(result.json()["events"]) == 2 and not result.json()["more"]
    page = client.get("/api/events?offset=1&limit=1")
    assert page.json()["more"]
    assert not client.get("/api/events?q=%25").json()["events"]
    for raw in ["8.8.4.4", "private", "accepted", "cursor", "MESSAGE"]:
        assert raw not in res.text + client.get("/api/events").text
    assert client.get("/api/events?limit=101").status_code == 422
    assert client.get("/api/events?offset=-1").status_code == 422
    assert client.get("/api/summary?period=9h").status_code == 422
    assert client.get("/static/../private/alias.key").status_code == 404


def test_empty_and_stale(db):
    client = TestClient(api.app)
    assert client.get("/api/health").status_code == 200
    with db:
        db.execute("UPDATE state SET heartbeat=heartbeat-40")
    assert client.get("/api/health").status_code == 503
    s = client.get("/api/summary").json()
    assert s["events"] == 0 and not s["live"] and s["top_sources"] == []
    assert client.get("/api/events").json() == {"events": [], "more": False}


def test_no_database(monkeypatch, tmp_path):
    monkeypatch.setattr(api, "DB", (tmp_path / "missing").as_uri() + "?mode=ro")
    assert TestClient(api.app).get("/api/health").status_code == 503
    assert not (tmp_path / "missing").exists()


def test_timestamp():
    assert c.timestamp({"__REALTIME_TIMESTAMP": "1797885099123456"}) == 1797885099
    with pytest.raises(ValueError):
        c.timestamp({"__REALTIME_TIMESTAMP": "broken"})


def test_private_login_purges_prior_rejections(db):
    add(db, 1)
    add(db, 2, message="Accepted password for private from 1.1.1.1 port 22 ssh2")
    add(db, 3)
    add(db, 4, message=MESSAGE.replace("1.1.1.1", "10.1.2.3"))
    assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 0
    assert db.execute("SELECT count(*) FROM protected").fetchone()[0] == 1
    assert TestClient(api.app).get("/api/summary").json()["events"] == 0


def test_source_history(db):
    add(db, 1)
    add(db, 2, message=MESSAGE.replace("1.1.1.1", "8.8.8.8"))
    client = TestClient(api.app)
    s = client.get("/api/summary?source=1.1.1.1").json()
    assert s["sources"] == s["events"] == 1
    assert s["first_seen"] == s["last_seen"] == NOW
    assert sum(c["count"] for c in s["countries"]) == 1
    assert s["top_sources"][0]["ip"] == "1.1.1.1"
    assert s["top_targets"][0]["name"] == "confidential"
    rows = client.get("/api/events?source=1.1.1.1&target=confidential").json()["events"]
    assert len(rows) == 1 and rows[0]["source"] == "1.1.1.1"
    assert client.get("/api/summary?source=example.com").status_code == 422
    assert not client.get("/api/events?target=conf").json()["events"]


@pytest.mark.parametrize(
    "value,expected",
    [
        ("root", "root"),
        ("", "[empty]"),
        ("name@example.org", "[redacted]"),
        ("<script>", "[redacted]"),
        ("a" * 33, "[redacted]"),
    ],
)
def test_username(value, expected):
    assert c.public_username(value) == expected


def test_head(db):
    client = TestClient(api.app)
    for path in ["/", "/docs", "/api/health", "/api/summary", "/api/events"]:
        reply = client.head(path)
        assert reply.status_code == 200
        assert not reply.content
