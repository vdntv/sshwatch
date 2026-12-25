# SSHWatch

[Live dashboard](https://sshwatch.vedantbarse.dev/) · [Incidents](https://sshwatch.vedantbarse.dev/?view=incidents&period=7d) · [Observability case study](https://sshwatch.vedantbarse.dev/observability) · [API](https://sshwatch.vedantbarse.dev/docs#api) · [Deployment](docs/operations.md)

I run SSHWatch on Winterfox, a 1 GB Linux VM. It reads the OpenSSH journal and the Fail2Ban log so I can follow a run of rejected logins from the first attempt to the ban and release.

One week, three IPs each made 330 attempts against the same six usernames. Even the count for each username matched. That was easy to miss in the [v2 dashboard](https://github.com/vdntv/sshwatch-v2). The incident list now groups those matches.

![A week of SSH rejections on Winterfox, with the busiest intervals, source countries and incident list](docs/overview.png)

## Reading an incident

Select a spike to see the underlying records. **Timeline** shows when an IP crossed each threshold and which jail actions followed. **Copy incident link** pins the dates and filters, so the next person opens the same interval. The clock changes the display zone. Exports use UTC.

When the chart goes quiet, [Pipeline](https://sshwatch.vedantbarse.dev/?view=pipeline) shows whether the reader is still checking in. Its heartbeat runs independently of SSH traffic.

## Is SSH quiet, or did the reader stop?

I stopped the reader in a second copy of SSHWatch. After 31.9 seconds the health check returned 503. Reports still loaded and Prometheus could still scrape the API.

On Winterfox I found a gap in the monitoring data. In the four complete minutes inside it, the reader had checked in 24 times and saved three rejections.

[Read the case study](https://sshwatch.vedantbarse.dev/observability) · [Two-page PDF](https://sshwatch.vedantbarse.dev/observability.pdf) · [Grafana dashboards and Jaeger traces](https://github.com/vdntv/winterfox-observability/blob/main/docs/case-study.md)

## How it runs

The collector and FastAPI run under separate systemd accounts. The API can read the reporting database. It cannot read the journal or the private login archive. Restarting the web process leaves collection running. Fail2Ban owns the firewall decisions.

![SSHWatch on a single Linux host. FastAPI reads filtered events from SQLite. A separate local command reads private evidence.](docs/architecture.svg)

[Design notes](docs/design.md) · [Detection rules](sshwatch/detection.py) · [SQLite schema](sshwatch/schema.sql) · [Prometheus, Grafana and OpenTelemetry](https://github.com/vdntv/winterfox-observability)

## Run locally

Use Python 3.12 on Linux with permission to read the systemd journal.

```sh
git clone https://github.com/vdntv/sshwatch.git
cd sshwatch
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m sshwatch
```

Open [127.0.0.1:8743](http://127.0.0.1:8743). Set `SSH_UNIT=sshd.service` if that’s your OpenSSH unit. The map needs [local DB-IP files](docs/operations.md#country-and-network-data).

**Before publishing**, review [what leaves the host](docs/operations.md#privacy). Rejected source IPs and attempted usernames are visible. The private archive includes successful logins.

[Tests](docs/operations.md#tests) · [Recovery](docs/operations.md#diagnose-and-recover) · [MIT license](LICENSE)
