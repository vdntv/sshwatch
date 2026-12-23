"""Local SSHWatch evidence viewer. Requires access to private/evidence.db."""

import argparse
import ipaddress
import sqlite3

from sshwatch.detection import iso


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ip", type=ipaddress.ip_address)
    parser.add_argument(
        "--limit", type=int, default=25, choices=range(1, 1001), metavar="1..1000"
    )
    parser.add_argument(
        "--after-failures",
        action="store_true",
        help="Show logins preceded by at least three rejections from the same IP in ten minutes",
    )
    opts = parser.parse_args()
    db = sqlite3.connect("file:private/evidence.db?mode=ro", uri=True)
    sql = "SELECT ts,source,target,outcome FROM evidence e WHERE 1=1"
    args = []
    if opts.ip:
        sql += " AND source=?"
        args.append(str(opts.ip))
    if opts.after_failures:
        sql += """ AND outcome='accepted' AND (SELECT count(*) FROM evidence x WHERE
            x.source=e.source AND x.ts BETWEEN e.ts-600 AND e.ts AND x.outcome!='accepted')>=3"""
    for t, ip, user, result in db.execute(
        sql + " ORDER BY ts DESC LIMIT ?", (*args, opts.limit)
    ):
        print(iso(t), ip, user, result)


if __name__ == "__main__":
    main()
