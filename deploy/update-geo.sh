#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p geo
month=${1:-$(date -u +%Y-%m)}
[[ $month =~ ^[0-9]{4}-[0-9]{2}$ ]]
for type in country asn; do
    curl -fsSL --retry 2 "https://download.db-ip.com/free/dbip-$type-lite-$month.mmdb.gz" | gzip -dc >"geo/$type.tmp"
    .venv/bin/python -c 'import maxminddb,sys
with maxminddb.open_database(sys.argv[1]) as db:
    print(db.metadata().database_type)
    assert db.get("1.1.1.1")' "geo/$type.tmp"
done
for type in country asn; do
    mv "geo/$type.tmp" "geo/$type.mmdb"
done
