"""Bounded, identifier-free measurements of the journal reader and its input."""

from math import ceil

HOUR = 3600
DAY = 24 * HOUR
STALE = 40


def record_ingestion(db, timestamp, now):
    """Count a newly stored rejection once, even when a cursor gets replayed."""
    db.execute(
        "INSERT INTO reader_minutes(minute,ingested) VALUES(?,1) "
        "ON CONFLICT(minute) DO UPDATE SET ingested=ingested+1",
        (now // 60 * 60,),
    )
    db.execute(
        "INSERT INTO metadata VALUES('ingested_total',1) "
        "ON CONFLICT(name) DO UPDATE SET value=value+1"
    )
    db.executemany(
        "REPLACE INTO metadata VALUES(?,?)",
        [("ingested_at", now), ("delay", max(0, now - timestamp))],
    )


def pulse(db, now, cpu_ms, rss, settings, checkpoint):
    """Record loss of the heartbeat independently of journal activity."""
    db.execute("DELETE FROM metadata WHERE name='catching_up'")
    prior = db.execute("SELECT heartbeat FROM state WHERE id=1").fetchone()
    if prior and now - prior[0] >= STALE:
        db.execute("INSERT OR IGNORE INTO reader_gaps VALUES(?,?)", (prior[0], now))
    db.execute(
        "INSERT INTO reader_minutes(minute,polls) VALUES(?,1) "
        "ON CONFLICT(minute) DO UPDATE SET polls=polls+1",
        (now // 60 * 60,),
    )
    db.execute("INSERT OR IGNORE INTO metadata VALUES('monitoring_since',?)", (now,))
    db.executemany(
        "REPLACE INTO metadata VALUES(?,?)", [("reader_cpu_ms", cpu_ms), ("reader_rss", rss)]
    )
    db.execute("REPLACE INTO state VALUES(1,?,?,?,?,?)", (now, *settings, checkpoint))


def traffic(db, end, coverage, history=1):
    """Score completed UTC hours against up to seven days of preceding hours."""
    stop = (end + 1) // HOUR * HOUR
    first = stop - history * HOUR
    since = first - 7 * DAY
    counts = dict(
        db.execute(
            "SELECT hour,sum(n) FROM hours WHERE hour>=? AND hour<? GROUP BY hour",
            (since, stop),
        )
    )
    gaps = db.execute(
        "SELECT last_heartbeat,resumed FROM reader_gaps WHERE resumed>=? AND last_heartbeat<?",
        (since, stop),
    )
    # A stopped reader cannot record its own gap until it returns. Exclude
    # any complete hour already affected, even before there is a gap row.
    state = db.execute("SELECT heartbeat FROM state WHERE id=1").fetchone()
    cutoff = (state[0] + STALE) // HOUR * HOUR if state else since
    missing = set(range(max(since, cutoff), stop, HOUR))
    for last, resumed in gaps:
        missing.update(
            range(max(since, (last + STALE) // HOUR * HOUR), min(stop, resumed), HOUR)
        )
    result = []
    for hour in range(first, stop, HOUR):
        sample = sorted(
            counts.get(t, 0)
            for t in range(hour - 7 * DAY, hour, HOUR)
            if t >= coverage and t not in missing
        )
        n = len(sample)
        count = counts.get(hour, 0) if hour >= coverage and hour not in missing else None
        p95 = sample[ceil(0.95 * n) - 1] if n >= 72 else None
        threshold = max(10, 2 * p95) if p95 is not None else None
        result.append(
            dict(
                hour=hour,
                count=count,
                samples=n,
                p95=p95,
                threshold=threshold,
                unusual=(count >= threshold)
                if count is not None and threshold is not None
                else None,
            )
        )
    return result


def measurements(db, now):
    state = db.execute("SELECT heartbeat FROM state WHERE id=1").fetchone()
    meta = dict(db.execute("SELECT name,value FROM metadata"))
    last = state[0] if state else None
    age = now - last if last else None
    live = age is not None and 0 <= age < STALE and not meta.get("catching_up")
    page_count = db.execute("PRAGMA page_count").fetchone()[0]
    page_size = db.execute("PRAGMA page_size").fetchone()[0]
    cutoff = now // 60 * 60
    count, covered = db.execute(
        "SELECT sum(ingested),sum(polls>0) FROM reader_minutes WHERE minute>=? AND minute<?",
        (cutoff - 300, cutoff),
    ).fetchone()
    since = meta.get("monitoring_since")
    complete = since is not None and since <= cutoff - 300 and covered == 5
    return dict(
        now=now,
        live=bool(live),
        catching_up=bool(meta.get("catching_up")),
        heartbeat=last,
        stale_after=STALE,
        monitoring_since=since,
        jail_read=meta.get("bans_read"),
        ingested_at=meta.get("ingested_at"),
        delay=meta.get("delay"),
        ingested_5m=count if complete else None,
        database_bytes=page_count * page_size,
    )


def details(db, now):
    current = measurements(db, now)
    from_ts = now // 60 * 60 - 3600
    rows = {
        t: (polls, n)
        for t, polls, n in db.execute(
            "SELECT minute,polls,ingested FROM reader_minutes WHERE minute>=? AND minute<?",
            (from_ts, from_ts + 3600),
        )
    }
    current["minutes"] = [
        dict(minute=t, polls=rows[t][0], ingested=rows[t][1])
        if t in rows
        else dict(minute=t, polls=None, ingested=None)
        for t in range(from_ts, from_ts + 3600, 60)
    ]
    current["gaps"] = [
        dict(last=last, resumed=resumed)
        for last, resumed in db.execute(
            "SELECT last_heartbeat,resumed FROM reader_gaps ORDER BY last_heartbeat DESC LIMIT 5"
        )
    ]
    coverage = db.execute("SELECT value FROM metadata WHERE name='coverage'").fetchone()
    current["activity"] = traffic(db, now, coverage[0] if coverage else now, 24)
    return current
