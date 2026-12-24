"""Deterministic detection on public records only. No firewall actions."""

from collections import Counter, defaultdict, deque
from datetime import UTC, datetime


def peak(times, window):
    queue = deque()
    maximum = 0
    for t in times:
        while queue and queue[0] < t - window:
            queue.popleft()
        queue.append(t)
        maximum = max(maximum, len(queue))
    return maximum


def score(total, fast, targets, span, matched):
    return {
        "Volume": min(30, total * 2),
        "One-minute peak": min(30, fast * 3),
        "Usernames": min(15, targets * 3),
        "Duration": min(10, span // 600),
        "Shared pattern": 15 if matched else 0,
    }


def sessions(rows, window, high, critical):
    """Yield the same session membership for scoring and the evidence view."""
    series = []
    for row in rows:
        if not series or row[0] - series[-1][-1][0] > window:
            series.append([])
        series[-1].append(row)
    residual = []
    for seq in series:
        burst = peak((e[0] for e in seq), window)
        if burst < high:
            residual.extend(seq)
        else:
            yield "Critical" if burst >= critical else "High", seq
    # Keep low-frequency records separate from any intervening bursts.
    start = 0
    for i, event in enumerate(residual):
        while residual[start][0] < event[0] - 86400:
            start += 1
        if i - start >= 9 and event[0] - residual[start][0] >= 3600:
            yield "Slow", residual
            break


def detect(groups, window, high, critical, end):
    incidents = []
    patterns = defaultdict(list)
    for ip, rows in groups.items():
        for level, seq in sessions(rows, window, high, critical):
            item = describe(ip, seq, level, end, window)
            incidents.append(item)
            if level == "Slow":
                continue
            hist = Counter(e[1] for e in seq)
            if len(seq) >= 12 and len(hist) >= 3 and not any(x.startswith("[") for x in hist):
                patterns[tuple(sorted(hist.items()))].append(item)
    campaigns = []
    for signature, items in patterns.items():
        ips = sorted({i["ip"] for i in items})
        if len(ips) < 2:
            continue
        for item in items:
            item["peers"] = [ip for ip in ips if ip != item["ip"]]
        campaigns.append(
            {
                "ips": ips,
                "targets": dict(signature),
                "sessions": len(items),
                "count": sum(i["count"] for i in items),
            }
        )
    for item in incidents:
        item["parts"] = score(
            item["count"],
            item["peak"],
            item["users"],
            item["last"] - item["first"],
            item["peers"],
        )
        item["risk"] = sum(item["parts"].values())
    return sorted(
        incidents, key=lambda x: (x["active"], x["risk"], x["last"]), reverse=True
    ), campaigns


def describe(ip, seq, level, end, window):
    names = Counter(e[1] for e in seq)
    return {
        "ip": ip,
        "first": seq[0][0],
        "last": seq[-1][0],
        "count": len(seq),
        "users": len(names),
        "targets": dict(names.most_common(8)),
        "level": level,
        "peak": peak((e[0] for e in seq), 60),
        "active": end - seq[-1][0] <= window,
        "peers": [],
    }


def iso(ts):
    return datetime.fromtimestamp(ts, UTC).isoformat().replace("+00:00", "Z")
