"""Contract tests for the public evidence and private monitoring paths."""

import sqlite3
from time import time

import pytest
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from prometheus_client import CollectorRegistry, generate_latest

from sshwatch import api, collector, pipeline, telemetry

NOW = int(time())
IP = "1.1.1.1"


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = tmp_path / "app.db"
    conn = sqlite3.connect(path)
    collector.initialize(conn)
    pipeline.pulse(conn, NOW, 1, 4096, (600, 3, 6), NOW)
    conn.execute("INSERT INTO metadata VALUES('coverage',?)", (NOW - 30 * 86400,))
    conn.commit()
    monkeypatch.setattr(api, "DB", path.as_uri() + "?mode=ro")
    yield conn
    conn.close()


def insert(db, times, ip=IP):
    db.executemany(
        "INSERT INTO events(cursor,ts,source,target,outcome,severity) VALUES(?,?,?,'operator','failed','observed')",
        [(ip + str(t), t, ip) for t in times],
    )
    db.commit()


def test_medians_ignore_unmatched_restores_and_carry_in(db):
    insert(db, [NOW - 400, NOW - 310, NOW - 299, NOW - 201, NOW - 121, NOW - 103])
    db.executemany(
        "INSERT INTO bans VALUES(?,?,?,?)",
        [
            (IP, NOW - 500, NOW - 325, 0),
            (IP, NOW - 300, NOW - 205, 0),
            (IP, NOW - 200, NOW - 129, 1),
            (IP, NOW - 100, NOW, 0),
            ("8.8.8.8", NOW - 40, None, 0),
        ],
    )
    db.commit()
    r = TestClient(api.app).get(f"/api/report?start={NOW - 360}&end={NOW - 5}&username=someone")
    assert r.status_code == 200
    data = r.json()
    assert data["events"] == 0
    assert data["enforcement"] == dict(
        issued=3, matched=2, median_seconds=15.5, median_attempts=1.5, repeat_ips=1
    )
    assert [b["attempts"] for b in data["bans"]] == [None, 2, None, 1, None]
    assert data["bans"][1]["end"] is None


def test_replay_and_reader_gaps(db):
    record = {
        "__CURSOR": "replayed",
        "__REALTIME_TIMESTAMP": str((NOW - 1) * 1000000),
        "MESSAGE": "Invalid user operator from 1.1.1.1 port 1234",
    }
    for _ in range(2):
        collector.ingest(db, b"test", record)
    assert db.execute("SELECT value FROM metadata WHERE name='ingested_total'").fetchone() == (
        1,
    )
    assert pipeline.measurements(db, NOW + 39)["live"]
    assert not pipeline.measurements(db, NOW + 40)["live"]
    pipeline.pulse(db, NOW + 67, 5, 8192, (600, 3, 6), NOW)
    d = pipeline.details(db, NOW + 68)
    assert d["gaps"] == [{"last": NOW, "resumed": NOW + 67}]
    assert d["ingested_5m"] is None
    assert len(d["minutes"]) == 60 and len(d["activity"]) == 24
    assert IP not in str(d)
    db.execute("INSERT INTO metadata VALUES('catching_up',1)")
    assert not pipeline.measurements(db, NOW + 68)["live"]


def test_full_hours_exclude_partial_windows_and_heartbeat_gaps(db):
    hour = (NOW // 3600 - 1) * 3600
    for i in range(1, 169):
        insert(db, [hour - i * 3600 + j for j in range(6)])
    insert(db, [hour + j for j in range(12)])
    insert(db, [hour + 3600])
    a = pipeline.traffic(db, NOW, hour - 170 * 3600)[0]
    assert a == dict(hour=hour, count=12, samples=168, p95=6, threshold=12, unusual=True)
    assert pipeline.traffic(db, NOW, hour - 71 * 3600)[0]["unusual"] is None
    db.execute("INSERT INTO reader_gaps VALUES(?,?)", (hour + 1, hour + 70))
    assert pipeline.traffic(db, NOW, hour - 170 * 3600)[0]["count"] is None


def test_open_gap_makes_a_quiet_hour_unknown_before_recovery(db):
    hour = NOW // 3600 * 3600 - 3600
    db.execute("UPDATE state SET heartbeat=?", (hour + 60,))
    latest = pipeline.traffic(db, NOW, hour - 180 * 3600, history=2)
    assert latest[-2]["count"] == 0
    assert latest[-1]["count"] is None
    assert latest[-1]["unusual"] is None
    pipeline.pulse(db, NOW, 1, 4096, (600, 3, 6), NOW)
    assert pipeline.traffic(db, NOW, hour - 180 * 3600, history=2) == latest


def test_timeline_keeps_session_membership_and_honors_cutoff(db):
    t = NOW - 16000
    slow = [t + i * 1300 for i in range(11)]
    burst = [t + 640, t + 651, t + 660]
    insert(db, slow + burst)
    db.execute("INSERT INTO bans VALUES(?,?,?,0)", (IP, t + 700, t + 1100))
    db.commit()
    client = TestClient(api.app)
    args = dict(period="24h", source=IP, first=slow[0], last=slow[-1])
    r = client.get("/api/incident", params=args).json()
    assert r["level"] == "Slow"
    assert [e["ts"] for e in r["entries"] if e["action"] == "rejection"] == slow
    assert r["total"] == 13
    assert [e["action"] for e in r["milestones"]] == ["first", "ban", "release", "last"]
    args.update(first=burst[0], last=burst[-1], end=t + 720)
    r = client.get("/api/incident", params=args).json()
    assert [e["action"] for e in r["entries"]] == ["rejection"] * 3 + ["ban"]
    for update in [dict(username="other"), dict(ip="8.8.8.8"), dict(last=t)]:
        assert client.get("/api/incident", params=args | update).status_code == 404


def test_paged_evidence_disappears_after_exclusion(db):
    t = NOW - 200
    insert(db, range(t, t + 90))
    client = TestClient(api.app)
    args = dict(source=IP, first=t, last=t + 89)
    first = client.get("/api/incident", params=args).json()
    second = client.get("/api/incident", params=args | {"offset": 50}).json()
    assert [e["ts"] for e in first["entries"] + second["entries"]] == list(range(t, t + 90))
    assert first["milestones"] == second["milestones"]
    assert [(e["action"], e["ts"]) for e in first["milestones"]] == [
        ("first", t),
        ("high", t + 2),
        ("critical", t + 5),
        ("last", t + 89),
    ]
    collector.exclude(db, b"test", IP)
    db.commit()
    assert client.get("/api/incident", params=args).status_code == 404


def test_first_crossing_in_a_sliding_window(db):
    t = NOW - 1000
    insert(db, [t, t + 500, t + 601, t + 602])
    for i in range(5):
        db.execute("INSERT INTO bans VALUES(?,?,?,0)", (IP, t + 620 + 2 * i, t + 621 + 2 * i))
    db.commit()
    args = dict(source=IP, first=t, last=t + 602)
    report = TestClient(api.app).get("/api/incident", params=args).json()
    assert report["milestones"][1] == dict(action="high", ts=t + 602, count=3)
    assert report["remaining_actions"] == 2
    assert len(report["entries"]) == 14


def test_traces_and_metrics_do_not_contain_identifiers(db, monkeypatch):
    insert(db, [NOW - 1])
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(telemetry, "tracer", provider.get_tracer("test"))
    client = TestClient(api.app)
    assert client.get(f"/api/report?ip={IP}&username=operator").status_code == 200
    assert client.get("/api/report?ip=invalid").status_code == 422
    assert client.get("/metrics").status_code == 404
    spans = exporter.get_finished_spans()
    root = next(s for s in spans if s.name == "GET /api/report")
    assert any(
        s.name == "sqlite SELECT" and s.context.trace_id == root.context.trace_id for s in spans
    )
    assert any(s.name == "group incidents" for s in spans)
    formatted = generate_latest(telemetry.registry).decode() + "".join(
        s.to_json() for s in spans
    )
    assert "sshwatch_http_requests_total" in formatted
    for word in [IP, "operator", "?ip=", "FROM events", "invalid"]:
        assert word not in formatted
    provider.shutdown()


def test_scrape_survives_missing_database_and_stale_reader(db, tmp_path):
    def scrape(path):
        registry = CollectorRegistry()
        registry.register(telemetry.Reader(path))
        return generate_latest(registry)

    assert b"sshwatch_database_up 0.0" in scrape((tmp_path / "missing").as_uri() + "?mode=ro")
    db.execute("UPDATE state SET heartbeat=heartbeat-120")
    db.commit()
    data = scrape(api.DB)
    assert b"sshwatch_database_up 1.0" in data
    assert b"sshwatch_collector_live 0.0" in data
    assert TestClient(api.app).get("/api/health").status_code == 503
    assert TestClient(api.app).get("/api/pipeline").json()["live"] is False
