# Running SSHWatch

## Local checks

Use the [quick start](../README.md#run-locally) in a fresh checkout. The launcher starts both processes on the same account for local use. Ctrl+C stops them. Pass `--port 8877` to change the loopback port. State lives in `data/` and `private/` under the checkout. First startup reads up to 90 days of available journal records.

Run these checks from another terminal in the same directory.

```sh
curl -fsS http://127.0.0.1:8743/api/health
curl -fsS 'http://127.0.0.1:8743/api/summary?period=1h'
.venv/bin/python -m scripts.verify_live
.venv/bin/python -m scripts.verify_reports
```

The journal check requires access to the local key, database and logs. It compares the selected time ranges with the API and prints counts only. A new record during the sampled second or missing rotated journals can explain a mismatch. Set `SSHWATCH_URL` to the local address when using a different port.

## Privacy

The UI, API and downloads expose public source addresses and attempted usernames. Empty values get an explicit label. The collector withholds unusual characters, long values and some recognizable token formats. A secret typed into the username field can still pass that filter.

A successful login removes prior public records for that IP and excludes it from future results. The collector scans available successes before backfill and stores keyed address digests. A failure can appear before the first success. Shared addresses can hide unrelated failures. Preload your own addresses in `PRIVATE_IPS` before starting. Removing the setting does not clear stored exclusions.

Keep the key and databases outside version control and do not serve the checkout directly. Use loopback or a private network unless disclosure is intentional. The application has no built-in authentication.

The collector also keeps parsed records in `private/evidence.db`, including accepted logins. Only the operator and collector need access. Inspect a possible sequence of failures followed by success locally with `sudo -u sshwatch .venv/bin/python -m sshwatch.investigate --after-failures`. The command looks for at least three failures from the same IP within ten minutes before success. Its output can contain private identifiers.

## Settings

Set environment variables before running the collector. The production unit also reads `/etc/default/sshwatch` when present.

| Variable | Default | Meaning |
| --- | --- | --- |
| SSH_UNIT | ssh.service | OpenSSH unit in the journal |
| WINDOW_SECONDS | 600 | Rolling window, from 1 to 86400 seconds |
| HIGH | 3 | First High record in the window |
| CRITICAL | 6 | First Critical record, greater than HIGH and at most 10000 |
| PRIVATE_IPS | empty | Space-separated addresses to exclude |

Restart the collector after changes. Existing event labels remain unchanged.

## Country and network data

Run `deploy/update-geo.sh` from the checkout after creating the virtual environment. The script downloads [DB-IP Lite](https://db-ip.com/db/lite.php) country and ASN files and checks both before replacing them. Supply a release month such as `2026-12` if a new month's files are unavailable. Restart the API after updating. No database is bundled.

The IP geolocation data is by [DB-IP](https://db-ip.com/) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Keep attribution in the UI. IP ownership can identify a hosting provider, VPN or proxy. Missing files produce unknown locations.

## Deploy on Ubuntu 24.04

The supplied units use `/opt/sshwatch` and port 8743. Start with a clean deployment directory. Keep the source and virtual environment owned by a deployment account. Use one version per host with these defaults. For a second instance, change the service names, paths, state directories, reverse proxy and port together.

```sh
sudo apt-get install git python3-venv
sudo install -d -m 0755 -o "$(id -un)" -g "$(id -gn)" /opt/sshwatch
git clone https://github.com/vdntv/sshwatch.git /opt/sshwatch
cd /opt/sshwatch
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin sshwatch
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin sshwatch-web
sudo install -d -m 2750 -o sshwatch -g sshwatch-web data
sudo install -d -m 0700 -o sshwatch -g sshwatch private
sudo install -m 0644 deploy/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sshwatch-collector.service sshwatch.service
curl -fsS --retry 6 --retry-connrefused http://127.0.0.1:8743/api/health
```

The setgid directory lets the API read SQLite and its WAL files. Its account cannot write the database or traverse `private/`. Confirm both service accounts can traverse the parent directories and read the source. The collector receives systemd journal access through its unit.

The collector uses the Ubuntu `adm` group to read the current Fail2Ban log and rotations. This is broad log access. Remove `adm` from the unit if you do not use this feature. The parser expects UTC timestamps and the `sshd` jail. Check the running jail with `sudo fail2ban-client status sshd` when a release is missing.

For HTTPS, adapt [the Nginx example](../deploy/nginx.conf) to your domain and existing certificate. Install it in the Nginx HTTP context, for example as a separate enabled site on Ubuntu. Back up any file you replace. Check with `sudo nginx -t && sudo systemctl reload nginx`. There is no need to expose port 8743.

## Monitoring

The [Pipeline page](https://sshwatch.vedantbarse.dev/?view=pipeline) and `GET /api/pipeline` work without a monitoring stack. Minute counters cover the last two days. The API returns the last hour and the five most recent recorded gaps. The five-minute total needs five complete minutes with check-ins. Insert delay is the age of a record when it was written. A quiet server can keep the same value for hours.

The supplied systemd unit binds metrics to `127.0.0.1:9743`. For a local launch, set `SSHWATCH_METRICS_PORT=9743`. Keep a single web worker. Set the port to an empty string to disable the listener. Neither the public API nor Nginx serves this address.

```sh
curl -fsS http://127.0.0.1:9743/metrics | grep '^sshwatch_collector_live'
curl -fsS http://127.0.0.1:8743/api/pipeline
```

To trace requests, set `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://127.0.0.1:4318/v1/traces` in `/etc/default/sshwatch-web` and restart `sshwatch`. The default `SSHWATCH_TRACE_RATIO=0.1` samples about one request in ten. Leave the endpoint unset to keep tracing off. The exporter batches up to 32 spans from a queue of 256. A slow receiver can lose traces.

[Instrumentation](../sshwatch/telemetry.py) records route names, response classes and database operations. It omits addresses, usernames, parameters, headers and SQL. SQLite timings cover execution up to cursor creation. HTTP timing includes streamed response bodies. The [Winterfox setup](https://github.com/vdntv/winterfox-observability) includes scrape configuration, Grafana dashboards, alert rules and two isolated outage drills.

## Optional worker

The [integration unit](../deploy/sshwatch-integrations.service) stays off until explicitly enabled. Use [integrations.example](../deploy/integrations.example) as a template for `/etc/sshwatch/integrations.env` owned by root with mode 0600.

- `ABUSEIPDB_KEY` sends recent Critical IPs to AbuseIPDB. Results are cached for 24 hours. The worker allows at most 100 requests per UTC day.
- `DISCORD_WEBHOOK` or both `TELEGRAM_TOKEN` and `TELEGRAM_CHAT_ID` send summaries for recent Critical activity. Each channel gets at most one successful delivery per address per hour. `SSHWATCH_URL` adds a dashboard link.
- Enable only the providers you intend to share addresses with. Run `sudo systemctl enable --now sshwatch-integrations` after configuring them. Restart that unit after changes, or run `sudo systemctl disable --now sshwatch-integrations` to turn it off.

## Diagnose and recover

| Symptom | First check |
| --- | --- |
| Health returns 503 | Inspect `sudo journalctl -u sshwatch-collector -n 40` and the SQLite file permissions. A heartbeat 40 seconds old is stale. Replay also fails the check. |
| Healthy but empty | Check `journalctl -u ssh.service --since today`, the actual unit name, journal access and exclusions. Health measures the reader heartbeat. Missing upstream logs can still go undetected. |
| Proxy returns 502 | Test loopback health and inspect `sudo journalctl -u sshwatch -n 40`. |
| Collector refuses a missing key | Restore `private/alias.key` from the same backup as the database. |

For a consistent offline backup, stop the optional worker if enabled, then `sshwatch` and `sshwatch-collector`. Copy `data/` including WAL and shared-memory files, `private/` and the relevant configuration into restricted storage. Record `git rev-parse HEAD`. Restart the collector before the API.

For recovery, stop the same units, move the failed state aside and restore the matching revision, dependencies, key and directories with their original owners and permissions. Verify `data/watch3.db` with SQLite's `PRAGMA quick_check`, start the collector and API and check health and recent counts. A rebuild can recover only the journal history still on disk. Apply your retention policy to backups too.

## Tests

```sh
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
.venv/bin/python -m ruff check sshwatch scripts tests
.venv/bin/python -m ruff format --check sshwatch scripts tests
node --test tests/*.test.cjs
```

Python tests use temporary databases. The time-zone tests use Node.js 22 or later. The web application needs no Node.js runtime or build step. The optional `python -m scripts.browser` check requires Playwright, Chromium and a populated server. It exercises the actual interface and writes ignored screenshots. Use a workstation for browser checks on a memory-constrained server.

### Live deployment check

Set the repository variable `SSHWATCH_URL` to your public HTTPS origin without a trailing slash. Run **Live checks** manually from the Actions tab. This uses a hosted runner so Chromium stays off the monitored server. The job reads recent reports and exports, then opens the site at desktop and mobile widths. It needs a populated dashboard with geographic data, at least one incident and more than one page of events in the last week. The workflow never uploads screenshots or exports.
