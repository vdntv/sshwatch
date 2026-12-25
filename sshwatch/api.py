"""Public, read-only views of rejected SSH authentication events."""

import sqlite3
from collections import Counter
from contextlib import closing, contextmanager
from functools import lru_cache
from time import time
from typing import Annotated, Literal

import maxminddb
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, IPvAnyAddress

from sshwatch import pipeline, reporting, telemetry

DB = "file:data/watch3.db?mode=ro"
app = FastAPI(
    title="SSHWatch",
    version="3.1.0",
    lifespan=telemetry.lifespan,
    docs_url=None,
    redoc_url=None,
    description="Public SSH rejection events. Times are Unix seconds in UTC.",
)
app.state.database = DB
app.add_middleware(telemetry.Requests)
app.mount("/console", StaticFiles(directory="console"), name="console")
Period = Literal["1h", "24h", "7d"]
STEPS = {"1h": (60, 60), "24h": (1800, 48), "7d": (10800, 56)}
PUBLIC = "outcome IN ('invalid','failed','limit') AND ts BETWEEN ? AND ?"


Target = Annotated[str, Field(pattern=r"^(?:[a-zA-Z0-9_.-]{1,32}|\[empty\]|\[redacted\])$")]


class Network(BaseModel):
    country: str
    code: str | None
    provider: str | None
    asn: int | None


def open_geo(name):
    try:
        return maxminddb.open_database(f"geo/{name}.mmdb")
    except FileNotFoundError:
        return None


countries = open_geo("country")
networks = open_geo("asn")


@lru_cache(maxsize=4096)
def network(ip):
    country = ((countries.get(ip) or {}) if countries else {}).get("country", {})
    asn = (networks.get(ip) or {}) if networks else {}
    return Network(
        country=country.get("names", {}).get("en", "Unknown"),
        code=country.get("iso_code"),
        provider=asn.get("autonomous_system_organization"),
        asn=asn.get("autonomous_system_number"),
    )


class Rank(BaseModel):
    name: str
    count: int


class SourceRank(BaseModel):
    ip: IPvAnyAddress
    count: int
    network: Network


class Bucket(BaseModel):
    ts: int
    observed: int
    high: int
    critical: int


class Summary(BaseModel):
    now: int
    start: int
    live: bool
    window: int
    high_threshold: int
    critical_threshold: int
    events: int
    sources: int
    targets: int
    high: int
    critical: int
    step: int
    timeline: list[Bucket]
    top_sources: list[SourceRank]
    countries: list[Rank]
    first_seen: int | None
    last_seen: int | None
    top_targets: list[Rank]


class Event(BaseModel):
    ts: int
    source: IPvAnyAddress
    network: Network
    target: Target
    outcome: Literal["invalid", "failed", "limit"]
    severity: Literal["observed", "high", "critical"]


class Results(BaseModel):
    events: list[Event]
    more: bool


@contextmanager
def snapshot():
    try:
        with closing(
            sqlite3.connect(
                DB, uri=True, timeout=1, check_same_thread=False, factory=telemetry.Connection
            )
        ) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            yield db
    except sqlite3.Error:
        raise HTTPException(503, "Data unavailable") from None


def status(db, now):
    row = db.execute("SELECT heartbeat,seconds,high,critical FROM state").fetchone()
    if not row:
        raise HTTPException(503, "Collector starting")
    recovering = db.execute("SELECT 1 FROM metadata WHERE name='catching_up'").fetchone()
    return {
        "live": 0 <= now - row[0] < pipeline.STALE and recovering is None,
        "window": row[1],
        "high_threshold": row[2],
        "critical_threshold": row[3],
    }


@app.head("/api/health", include_in_schema=False)
@app.get("/api/health")
def health():
    """Return HTTP 503 when the journal reader heartbeat is stale."""
    with snapshot() as db:
        if not status(db, int(time()))["live"]:
            raise HTTPException(503, "Collector offline")
    return {"status": "ok"}


@app.get("/api/pipeline")
def pipeline_status():
    """Reader heartbeat, observed gaps, intake and hourly baselines for this host."""
    with snapshot() as db:
        return pipeline.details(db, int(time()))


@app.head("/api/summary", include_in_schema=False)
@app.get("/api/summary")
def summary(period: Period = "24h", source: IPvAnyAddress | None = None) -> Summary:
    """Rolling totals, per-event severity buckets and source history and geographic distribution."""
    step, size = STEPS[period]
    now = int(time())
    start = now - step * size + 1
    bounds = (start, now)
    where = PUBLIC
    if source:
        where += " AND source=?"
        bounds += (str(source),)
    with snapshot() as db:
        info = status(db, now)
        counts = db.execute(
            f"""
            SELECT min(ts) first_seen,max(ts) last_seen,count(*) events,count(DISTINCT source) sources,
            count(DISTINCT target) targets, total(severity='high') high,
            total(severity='critical') critical FROM events WHERE {where}
        """,
            bounds,
        ).fetchone()
        timeline = [
            {"ts": start + i * step, "observed": 0, "high": 0, "critical": 0}
            for i in range(size)
        ]
        for i, level, count in db.execute(
            f"""
            SELECT (ts-?)/?, severity, count(*) FROM events WHERE {where}
            GROUP BY 1,2
        """,
            (start, step, *bounds),
        ):
            timeline[i][level] = count

        top_sources = []
        distribution = Counter()
        for ip, n in db.execute(
            f"SELECT source,count(*) FROM events WHERE {where} GROUP BY source ORDER BY 2 DESC,1",
            bounds,
        ):
            info_ip = network(ip)
            distribution[info_ip.country] += n
            if len(top_sources) < 5:
                top_sources.append(SourceRank(ip=ip, count=n, network=info_ip))
        targets = [
            Rank(name=name, count=n)
            for name, n in db.execute(
                f"SELECT target,count(*) FROM events WHERE {where} GROUP BY target ORDER BY 2 DESC,1 LIMIT 5",
                bounds,
            )
        ]
        return Summary(
            now=now,
            start=start,
            step=step,
            **info,
            **dict(counts),
            timeline=timeline,
            top_sources=top_sources,
            countries=[Rank(name=k, count=v) for k, v in distribution.most_common()],
            top_targets=targets,
        )


@app.head("/api/events", include_in_schema=False)
@app.get("/api/events")
def events(
    period: Period = "24h",
    source: IPvAnyAddress | None = None,
    target: Target | None = None,
    q: str = Query("", max_length=48),
    severity: Literal["all", "observed", "high", "critical"] = "all",
    offset: int = Query(0, ge=0, le=1000000),
    limit: int = Query(12, ge=1, le=100),
    until: int | None = Query(None, ge=0, le=9999999999),
) -> Results:
    """Newest first. Search IP addresses, usernames or outcomes. Freeze pagination with summary.now as until."""
    step, size = STEPS[period]
    now = int(time())
    end = now if until is None else min(now, until)
    start = max(now - 8 * 86400 + 1, end - step * size + 1)
    query = f"SELECT ts,source,target,outcome,severity FROM events WHERE {PUBLIC}"
    args = [start, end]
    if source:
        query += " AND source=?"
        args.append(str(source))
    if target:
        query += " AND target=?"
        args.append(target)
    if q.strip():
        query += " AND (instr(source,?) OR instr(lower(target),?) OR instr(outcome,?))"
        args.extend([q.strip().lower()] * 3)
    if severity != "all":
        query += " AND severity=?"
        args.append(severity)
    with snapshot() as db:
        rows = db.execute(
            query + " ORDER BY ts DESC,id DESC LIMIT ? OFFSET ?",
            (*args, limit + 1, offset),
        ).fetchall()
        return Results(
            events=[Event(**dict(r), network=network(r["source"])) for r in rows[:limit]],
            more=len(rows) > limit,
        )


@app.head("/", include_in_schema=False)
@app.get("/", include_in_schema=False)
def home():
    return FileResponse("console/index.html")


@app.head("/docs", include_in_schema=False)
@app.get("/docs", include_in_schema=False)
def docs():
    return FileResponse("console/docs.html")


@app.head("/observability", include_in_schema=False)
@app.get("/observability", include_in_schema=False)
def observability():
    """Static field notes from Winterfox. No dependency on the monitoring services."""
    return FileResponse("console/observability.html")


@app.head("/observability.pdf", include_in_schema=False)
@app.get("/observability.pdf", include_in_schema=False)
def case_study():
    name = "SSHWatch-Case-Study.pdf"
    return FileResponse(
        f"console/observability/{name}", filename=name, content_disposition_type="inline"
    )


reporting.install(app, snapshot, network, status)
