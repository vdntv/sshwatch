"""Mirror only SSH jail transitions. Fail2Ban's control socket is never opened."""

import gzip
import hmac
import ipaddress
import re
from datetime import UTC, datetime
from pathlib import Path

LINE = re.compile(
    r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+ fail2ban\.actions\s+.*?NOTICE\s+\[sshd\] (Ban|Restore Ban|Unban) (\S+)"
)


def transition(db, key, line):
    match = LINE.match(line)
    if not match:
        return
    when, action, value = match.groups()
    try:
        ip = ipaddress.ip_address(value)
        ts = int(datetime.strptime(when, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC).timestamp())
    except ValueError:
        return
    db.execute(
        "INSERT INTO metadata VALUES('bans_since',?) ON CONFLICT(name) DO UPDATE SET value=min(value,excluded.value)",
        (ts,),
    )
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if not ip.is_global or ip.is_multicast or "%" in value:
        return
    source = str(ip)
    if db.execute(
        "SELECT 1 FROM protected WHERE digest=?",
        (hmac.digest(key, source.encode(), "sha256"),),
    ).fetchone():
        return
    if action == "Unban":
        db.execute(
            "UPDATE bans SET ended=? WHERE source=? AND started<=? AND (ended IS NULL OR ended>?)",
            (ts, source, ts, ts),
        )
    elif not db.execute(
        "SELECT 1 FROM bans WHERE source=? AND started<=? AND (ended IS NULL OR ended>=?)",
        (source, ts, ts),
    ).fetchone():
        db.execute(
            "INSERT OR IGNORE INTO bans VALUES(?,?,?,?)",
            (source, ts, None, int(action == "Restore Ban")),
        )


class BanReader:
    def __init__(self, path="/var/log/fail2ban.log"):
        self.path = Path(path)
        self.identity = None
        self.offset = 0

    def sync(self, db, key, now):
        try:
            info = self.path.stat()
            if info.st_ino != self.identity or info.st_size < self.offset:
                for n in range(4, 0, -1):
                    for ext in [".gz", ""]:
                        old = Path(f"{self.path}.{n}{ext}")
                        if old.is_file():
                            with (gzip.open if ext else open)(old, "rt", errors="replace") as f:
                                for line in f:
                                    transition(db, key, line)
                self.offset = 0
                self.identity = info.st_ino
            with self.path.open("rb") as f:
                f.seek(self.offset)
                for line in f:
                    if not line.endswith(b"\n"):
                        break
                    transition(db, key, line.decode(errors="replace"))
                    self.offset += len(line)
            db.execute("REPLACE INTO metadata VALUES('bans_read',?)", (now,))
        except (OSError, EOFError):
            db.execute("DELETE FROM metadata WHERE name='bans_read'")
