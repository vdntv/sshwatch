"""Windowed reports, exact filters and export streams."""

import csv
import io
import json
import threading
from collections import Counter, defaultdict
from time import time
from typing import Annotated, Literal

from fastapi import HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, IPvAnyAddress

from sshwatch.detection import detect, iso, peak, score

DAY = 86400
RANGES = {"1h": 3600, "24h": DAY, "7d": 7 * DAY, "30d": 30 * DAY, "90d": 90 * DAY}
gate = threading.BoundedSemaphore(2)


class Filters(BaseModel):
    period: Literal["1h", "24h", "7d", "30d", "90d"] = "24h"
    start: int | None = Field(None, ge=0, le=9999999999)
    end: int | None = Field(None, ge=0, le=9999999999)
    ip: IPvAnyAddress | None = None
    username: str = Field("", max_length=32)
    country: str = Field("", pattern="^([A-Z]{2})?$")
    asn: int | None = Field(None, ge=1, le=4294967295)
    severity: Literal["", "observed", "high", "critical"] = ""
    outcome: Literal["", "invalid", "failed", "limit"] = ""
    q: str = Field("", max_length=64)
    page: int = Field(1, ge=1, le=1000000)

    def bounds(self, now):
        end = min(self.end if self.end is not None else now, now)
        start = self.start if self.start is not None else end - RANGES[self.period] + 1
        if start > end or end - start >= 90 * DAY or end < now - 90 * DAY:
            raise HTTPException(422, "Choose an interval within the last 90 days.")
        return max(now - 90 * DAY + 1, start), end


def query(f, start, end):
    sql = "SELECT ts,source,target,outcome,severity FROM events WHERE ts BETWEEN ? AND ?"
    args = [start, end]
    for column, val in [
        ("source", f.ip),
        ("target", f.username),
        ("severity", f.severity),
        ("outcome", f.outcome),
    ]:
        if val:
            sql += " AND " + column + "=?"
            args.append(str(val))
    if f.q.strip():
        sql += " AND (instr(source,?) OR instr(lower(target),?) OR instr(outcome,?))"
        args.extend([f.q.strip().lower()] * 3)
    return sql, args


def records(db, f, start, end, network, reverse=False):
    sql, args = query(f, start, end)
    order = "DESC" if reverse else "ASC"
    for ts, ip, name, result, level in db.execute(
        sql + f" ORDER BY ts {order},id {order}", args
    ):
        net = network(ip)
        if (f.country and (net.code or "ZZ") != f.country) or (f.asn and net.asn != f.asn):
            continue
        yield ts, ip, name, result, level, net


def event(row):
    t, ip, name, result, level, net = row
    return {
        "utc": iso(t),
        "ip": ip,
        "username": name,
        "outcome": result,
        "severity": level,
        "country": net.country,
        "code": net.code,
        "asn": net.asn,
        "provider": net.provider,
    }


def report(db, f, network, status, now):
    start, end = f.bounds(now)
    meta = dict(db.execute("SELECT name,value FROM metadata"))
    coverage = max(meta.get("coverage", now), now - 90 * DAY + 1)
    size = end - start + 1
    step = next(
        x for x in [60, 300, 900, 1800, 3600, 10800, 21600, 43200, 86400] if size <= 96 * x
    )
    steps = (size + step - 1) // step
    timeline = [[0, 0, 0] for _ in range(steps)]
    labels = {"observed": 0, "high": 1, "critical": 2}
    info = status(db, now)
    groups = defaultdict(list)
    names = Counter()
    places = Counter()
    counts = Counter()
    # Whole hours use the materialized totals. Edge buckets use exact seconds.
    hourly = step >= 3600 and not any(
        [f.ip, f.country, f.asn, f.username, f.q, f.severity, f.outcome]
    )
    origin = (start // step) * step if hourly else start
    if hourly:
        timeline = [[0, 0, 0] for _ in range((end - origin) // step + 1)]
        lower = ((start + 3599) // 3600) * 3600
        upper = ((end + 1) // 3600) * 3600
        for hour, level, n in db.execute(
            "SELECT hour,severity,sum(n) FROM hours WHERE hour>=? AND hour<? GROUP BY hour,severity",
            (lower, upper),
        ):
            timeline[(hour - origin) // step][labels[level]] += n
    for ts, ip, user, _outcome, level, net in records(db, f, start, end, network):
        groups[ip].append((ts, user, level))
        names[user] += 1
        places[(net.code or "ZZ", net.country)] += 1
        counts[level] += 1
        if not hourly or not lower <= ts < upper:
            timeline[(ts - origin) // step][labels[level]] += 1
    incidents, patterns = detect(
        groups, info["window"], info["high_threshold"], info["critical_threshold"], end
    )
    previous = None
    if start - size >= coverage:
        previous = Counter()
        prev_ips = set()
        for _ts, ip, _user, _outcome, level, _net in records(
            db, f, start - size, start - 1, network
        ):
            previous["events"] += 1
            previous[level] += 1
            prev_ips.add(ip)
        previous = {
            "events": previous["events"],
            "sources": len(prev_ips),
            "critical": previous["critical"],
        }
    bans = []
    for row in db.execute(
        "SELECT source,started,ended,restored FROM bans WHERE started<=? AND (ended>=? OR ended IS NULL) ORDER BY started DESC",
        (end, start),
    ):
        ip, t, finish, restored = row
        net = network(ip)
        if (
            f.ip
            and str(f.ip) != ip
            or f.country
            and (net.code or "ZZ") != f.country
            or f.asn
            and net.asn != f.asn
        ):
            continue
        bans.append(
            {
                "ip": ip,
                "start": t,
                "end": finish,
                "restored": bool(restored),
                "network": net.model_dump(),
            }
        )
    scores = {
        row[0]: {"score": row[1], "reports": row[2], "checked": row[3]}
        for row in db.execute("SELECT * FROM reputation WHERE checked>?", (now - DAY,))
    }
    matched_ips = {item["ip"] for item in incidents if item["peers"]}
    sources = []
    for ip, rows in sorted(groups.items(), key=lambda p: -len(p[1])):
        parts = score(
            len(rows),
            peak((r[0] for r in rows), 60),
            len({r[1] for r in rows}),
            rows[-1][0] - rows[0][0],
            ip in matched_ips,
        )
        sources.append(
            {
                "ip": ip,
                "count": len(rows),
                "risk": sum(parts.values()),
                "parts": parts,
                "first": rows[0][0],
                "last": rows[-1][0],
                "network": network(ip).model_dump(),
                "reputation": scores.get(ip),
            }
        )
    return dict(
        **info,
        now=now,
        start=start,
        end=end,
        coverage=coverage,
        step=step,
        origin=origin,
        timeline=timeline,
        previous=previous,
        events=sum(counts.values()),
        high=counts["high"],
        critical=counts["critical"],
        sources=sources,
        targets=names.most_common(),
        countries=[[a, b, n] for (a, b), n in places.most_common()],
        incidents=incidents,
        patterns=patterns,
        bans=bans,
        bans_read=meta.get("bans_read"),
        bans_since=meta.get("bans_since"),
    )


def install(app, snapshot, network, status):
    @app.get("/api/report")
    def overview(filters: Annotated[Filters, Query()]):
        """Public incident groups, score components, geographic distribution, SSH jail history and period comparison."""
        with gate, snapshot() as db:
            return report(db, filters, network, status, int(time()))

    @app.get("/api/log")
    def log(filters: Annotated[Filters, Query()]):
        """Filtered public log, 25 entries per page."""
        start, end = filters.bounds(int(time()))
        offset = (filters.page - 1) * 25
        with gate, snapshot() as db:
            page = []
            total = 0
            for row in records(db, filters, start, end, network, True):
                if offset <= total < offset + 25:
                    page.append(event(row))
                total += 1
            return {"total": total, "rows": page, "end": end}

    @app.get("/api/export/{fmt}")
    def export(fmt: Literal["csv", "json"], filters: Annotated[Filters, Query()]):
        """Download the complete filtered selection, independent of pagination."""
        start, end = filters.bounds(int(time()))

        def rows_json():
            out = io.StringIO()
            writer = csv.writer(out)
            if fmt == "json":
                yield "["
            else:
                yield "utc,ip,username,outcome,severity,country,code,asn,provider\r\n"
            with snapshot() as db:
                for i, row in enumerate(records(db, filters, start, end, network, True)):
                    obj = event(row)
                    if fmt == "json":
                        yield ("," if i else "") + json.dumps(obj)
                    else:
                        out.seek(0)
                        out.truncate()
                        writer.writerow(
                            [
                                "'" + v
                                if isinstance(v, str)
                                and v.lstrip().startswith(("=", "+", "-", "@"))
                                else v
                                for v in obj.values()
                            ]
                        )
                        yield out.getvalue()
            if fmt == "json":
                yield "]"

        def stream():
            # Amortize thread dispatch for long streaming exports.
            batch = []
            for value in rows_json():
                batch.append(value)
                if len(batch) >= 128:
                    yield "".join(batch)
                    batch.clear()
            if batch:
                yield "".join(batch)

        return StreamingResponse(
            stream(),
            media_type="application/json" if fmt == "json" else "text/csv",
            headers={"Content-Disposition": f'attachment; filename="sshwatch-{end}.{fmt}"'},
        )
