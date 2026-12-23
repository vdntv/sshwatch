# From a journal entry to an incident

I wanted the collector to keep working through a dashboard restart. That decision put SQLite between two processes and kept the web service out of the system journal.

![The collector reads the OpenSSH journal and Fail2Ban log. FastAPI serves reports through Nginx. An optional worker checks IP reputation and sends alerts.](architecture.svg)

The [collector](../deploy/sshwatch-collector.service) writes filtered rejections and jail history to `data/watch3.db`. It also keeps parsed SSH records, including successful logins, in `private/evidence.db` for the [local CLI](../sshwatch/investigate.py). Neither the [web service](../deploy/sshwatch.service) nor the [optional worker](operations.md#optional-worker) can open that archive.

## What survives a restart

[collector.py](../sshwatch/collector.py) follows the configured unit, checks the daemon name and UID, and extracts only the fields it uses. A rejection is one matching record. A connection can emit several. Disconnect messages do not count.

The checkpoint can lag the last committed event. On startup, the collector reads from a minute before that checkpoint. The journal cursor is unique in both databases, so replaying an entry leaves the count unchanged. The public and private databases commit independently. If collection falls behind journal rotation, missing records cannot be recovered.

The [schema](../sshwatch/schema.sql) indexes time and source history. Insert and delete triggers update hourly totals in the same transaction. Removing an excluded address also removes its counts from older charts. The API uses SQLite read transactions to keep a report consistent while the collector writes.

## Why both event labels and incidents?

By default the third rejection from a single IP within ten minutes is High and the sixth is Critical. The collector labels new events as they arrive. A later burst leaves the earlier labels intact.

[Detection](../sshwatch/detection.py) groups records in the selected interval. A gap longer than the configured window starts a new session. Its busiest window determines the incident type.

- **Slow activity** groups the remaining below-threshold sessions for an IP if ten or more rejections span at least one hour within a day.
- **Matching activity** compares the exact username counts for sessions with at least twelve events and three named targets. At least two IPs must match. Two independent scanners using the same defaults can match.
- **Risk** adds up to 30 points for volume, 30 for peak activity in one minute, 15 for distinct users, 10 for duration and 15 for matching patterns. Scores change when filters change the evidence. Filtering to one IP removes the cross-source bonus.

The [incident tests](../tests/test_incidents.py) cover session boundaries, replayed bans, slow attempts, scoring and what happens after an accepted login.

## What the graphs leave out

[Reporting](../sshwatch/reporting.py) uses hourly counts for complete hours on long, unfiltered charts and individual events at the edges. Incident grouping still reads the selected rows. A 90-day query costs more as the host gets busier. This design targets one host.

The earliest retained journal timestamp bounds coverage. The dashboard flags missing history at the start of a range. It cannot infer every gap inside it. The same limitation applies to [Fail2Ban](../sshwatch/enforcement.py). An open record means no release was seen.

## Assets

The browser uses plain JavaScript, [IBM Plex](../console/fonts/LICENSE.txt) under the SIL Open Font License and projected country outlines from [Natural Earth](https://www.naturalearthdata.com/downloads/110m-cultural-vectors/110m-admin-0-countries/). Optional [DB-IP data](operations.md#country-and-network-data) stays on the host. The application license covers the original code.
