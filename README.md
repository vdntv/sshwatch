# SSHWatch

[Live console](https://sshwatch.vedantbarse.dev/) · [Seven-day incident view](https://sshwatch.vedantbarse.dev/?view=incidents&period=7d) · [API](https://sshwatch.vedantbarse.dev/docs) · [Operations](docs/operations.md)

I run SSHWatch on Winterfox, a 1 GB Linux VM. It reads the OpenSSH journal and Fail2Ban log so I can follow a burst of failed logins from the first attempt to the ban.

In one seven-day window, three IPs each made 330 attempts against the same six usernames. Even the per-user counts matched. That was easy to miss in the [original dashboard](https://github.com/vdntv/sshwatch-v2). This version groups attempts into sessions and shows where the patterns match.

![Seven days of SSH rejections on Winterfox, grouped by severity and source country](docs/overview.png)

## Follow an incident

1. Select a spike to open the events for that interval.
2. In **Incidents**, select a score to see which signals raised it.
3. Select an IP and open **Fail2Ban** to check when the jail recorded a ban or release.

## Run locally

Use Python 3.12 on Linux with access to the systemd journal.

```sh
git clone https://github.com/vdntv/sshwatch.git
cd sshwatch
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m sshwatch
```

Open [127.0.0.1:8743](http://127.0.0.1:8743). If your unit is named `sshd.service`, set `SSH_UNIT=sshd.service`. The map needs [local DB-IP files](docs/operations.md#country-and-network-data). The rest works without them.

**Before sharing the dashboard**, review [what it publishes](docs/operations.md#privacy). Rejected source IPs and attempted usernames are visible. The private archive includes successful logins.

## Under the hood

A Python collector writes to SQLite. FastAPI reads it under a separate systemd account, so I can restart the dashboard without interrupting collection or giving the web server journal access. Fail2Ban handles enforcement.

[Detection rules](sshwatch/detection.py) · [SQLite schema](sshwatch/schema.sql) · [Design notes](docs/design.md) · [Tests](tests/) · [MIT license](LICENSE)
