"""Optional outbound worker. No journal access or private archive queries."""

import json
import os
import re
import sqlite3
import time
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(url, body=None, headers=None):
    req = Request(url, headers=headers or {})
    if body:
        req.data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    with build_opener(NoRedirect()).open(req, timeout=6) as response:
        return json.loads(response.read(262144) or b"{}")


def notify(channel, config, text):
    if channel == "discord":
        url = config["DISCORD_WEBHOOK"]
        if not re.fullmatch(r"https://discord\.com/api/webhooks/\d+/[A-Za-z0-9_.-]+", url):
            raise ValueError("Discord webhook format")
        request(url, {"content": text, "allowed_mentions": {"parse": []}})
    if channel == "telegram":
        token = config["TELEGRAM_TOKEN"]
        if not re.fullmatch(r"\d+:[\w-]+", token):
            raise ValueError("Telegram token format")
        response = request(
            "https://api.telegram.org/bot" + token + "/sendMessage",
            {
                "chat_id": config["TELEGRAM_CHAT_ID"],
                "text": text,
                "link_preview_options": {"is_disabled": True},
            },
        )
        if not response.get("ok"):
            raise ValueError("Telegram rejected message")


def check(db, config, now):
    db.executescript("""
       CREATE TABLE IF NOT EXISTS delivery(channel TEXT,source TEXT,ts INTEGER,PRIMARY KEY(channel,source));
       CREATE TABLE IF NOT EXISTS budget(day INTEGER PRIMARY KEY,n INTEGER);
    """)
    channels = []
    if config.get("DISCORD_WEBHOOK"):
        channels.append("discord")
    if config.get("TELEGRAM_TOKEN") and config.get("TELEGRAM_CHAT_ID"):
        channels.append("telegram")
    db.execute("DELETE FROM delivery WHERE ts<?", (now - 86400,))
    db.execute("DELETE FROM budget WHERE day<?", (now // 86400,))
    db.commit()
    recent = db.execute(
        """SELECT source,count(*),max(ts) FROM events WHERE ts BETWEEN ? AND ?
                   GROUP BY source HAVING max(CASE WHEN severity='critical' THEN ts ELSE 0 END)>=?
                   ORDER BY max(ts) DESC LIMIT 12""",
        (now - 600, now, now - 120),
    ).fetchall()
    for ip, n, _ts in recent:
        for channel in channels:
            if db.execute(
                "SELECT 1 FROM delivery WHERE channel=? AND source=? AND ts>?",
                (channel, ip, now - 3600),
            ).fetchone():
                continue
            text = f"SSHWatch · {ip} reached Critical. {n} rejections in the past 10 minutes."
            if url := config.get("SSHWATCH_URL"):
                text += " " + url.rstrip("/") + "/?" + urlencode({"ip": ip, "period": "1h"})
            try:
                notify(channel, config, text)
                with db:
                    db.execute("REPLACE INTO delivery VALUES(?,?,?)", (channel, ip, now))
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
                print(f"{channel} delivery failed", flush=True)
    if not config.get("ABUSEIPDB_KEY"):
        return
    candidates = db.execute(
        """SELECT e.source FROM events e LEFT JOIN reputation r ON r.source=e.source
             WHERE e.ts>=? AND e.severity='critical' AND (r.checked IS NULL OR r.checked<?)
             GROUP BY e.source ORDER BY max(e.ts) DESC LIMIT 2""",
        (now - 86400, now - 86400),
    ).fetchall()
    for (ip,) in candidates:
        day = now // 86400
        with db:
            db.execute("INSERT OR IGNORE INTO budget VALUES(?,0)", (day,))
            if (
                db.execute("UPDATE budget SET n=n+1 WHERE day=? AND n<100", (day,)).rowcount
                == 0
            ):
                return
        try:
            result = request(
                "https://api.abuseipdb.com/api/v2/check?"
                + urlencode({"ipAddress": ip, "maxAgeInDays": 90}),
                headers={"Key": config["ABUSEIPDB_KEY"], "Accept": "application/json"},
            )["data"]
            score, reports = (
                int(result["abuseConfidenceScore"]),
                int(result["totalReports"]),
            )
            if not 0 <= score <= 100 or reports < 0:
                raise ValueError("Invalid reputation")
            with db:
                if db.execute("SELECT 1 FROM events WHERE source=?", (ip,)).fetchone():
                    db.execute(
                        "REPLACE INTO reputation VALUES(?,?,?,?)",
                        (ip, score, reports, now),
                    )
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
            print("Reputation lookup failed", flush=True)
            return


if __name__ == "__main__":
    db = sqlite3.connect("file:data/watch3.db?mode=rw", uri=True)
    while True:
        check(db, os.environ, int(time.time()))
        time.sleep(60)
