# CyberGuardian monitoring and alert escalation

## What the health monitor checks

Run scripts/client_health.sh from the deployment host. It checks:

- decision service, API gateway, NAD processor and dashboard health endpoints on loopback;
- the outbox worker's heartbeat freshness and queue health;
- audit-ledger hash-chain integrity;
- SQLite integrity through the worker's read-only database health check;
- credentials and persistent-data directory permissions;
- remote alert-target configuration and delivery.

The Compose deployment publishes the decision-service and NAD health ports only on 127.0.0.1. They are not published on public interfaces. The API and dashboard are also loopback-bound and should be exposed externally only through the approved TLS reverse proxy.

## Configure the alert destination

Set an HTTPS JSON webhook URL and a unique bearer token in a protected host environment file. Do not put either value in Git, Compose YAML, command-line arguments or logs.

```bash
sudo install -o root -g root -m 0600 /dev/null /etc/cyberguardian/monitoring.env
sudoedit /etc/cyberguardian/monitoring.env
```

Example variable names (replace with the organization's real HTTPS receiver):

```text
CG_DATA_DIR=/var/lib/cyberguardian
CG_ALERT_WEBHOOK_URL=https://alerts.example.invalid/cyberguardian
CG_ALERT_WEBHOOK_TOKEN=replace-with-a-random-secret
CG_REQUIRE_ALERT_WEBHOOK=1
```

At commissioning and at least weekly thereafter, send a harmless delivery test with the configured URL and token: `CG_ALERT_WEBHOOK_URL=https://alerts.example.invalid/cyberguardian CG_ALERT_WEBHOOK_TOKEN=... python3 scripts/alert_webhook.py --test`. This sends a test event and does not modify alert state. The webhook receiver must accept JSON POST requests and return a 2xx status. The Authorization header is `Bearer <token>` when a token is configured. The payload contains event type, severity, host, timestamp, duration and failure labels; it does not include credentials, tenant records or audit payloads. Redirects are rejected. Production requires HTTPS; plain HTTP is permitted only by an explicit loopback-only test override.

## Escalation policy

- First observed failure: `warning` alert immediately.
- Continuous failure for 5 minutes: escalate to `high`.
- Continuous failure for 15 minutes: escalate to `critical`.
- Continued failure: repeat the current severity at most once per hour.
- Recovery: send a `resolved` event after all checks pass.

Alert state is written atomically with owner-only permissions under the persistent data directory. Failed webhook delivery does not advance the state, so the next scheduled run retries. Repeated checks at the same severity are deduplicated.

## Schedule on a Linux host

Run the monitor as the same unprivileged numeric identity that owns the persistent data directory (UID/GID 10001). Example systemd unit:

```ini
[Unit]
Description=CyberGuardian client health and alert check
After=network-online.target

[Service]
Type=oneshot
User=10001
Group=10001
WorkingDirectory=/opt/cyberguardian
EnvironmentFile=/etc/cyberguardian/monitoring.env
ExecStart=/opt/cyberguardian/scripts/client_health.sh
```

Example timer:

```ini
[Unit]
Description=Run CyberGuardian health check every minute

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
Persistent=true

[Install]
WantedBy=timers.target
```

The repository includes ready-to-install templates at `deploy/systemd/cyberguardian-health.service` and `deploy/systemd/cyberguardian-health.timer`. For the template defaults, place the checkout at `/opt/cyberguardian`, create `/var/lib/cyberguardian` owned by UID/GID 10001, and install the protected environment file. Then run:

```bash
sudo install -m 0644 deploy/systemd/cyberguardian-health.service /etc/systemd/system/
sudo install -m 0644 deploy/systemd/cyberguardian-health.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cyberguardian-health.timer
sudo systemctl start cyberguardian-health.service
sudo systemctl status cyberguardian-health.timer cyberguardian-health.service
```

Adjust repository and data paths in the unit before installation if your host differs. Verify the service account can read the app files and write only to the protected monitoring state file.

## Evidence and limitations

Automated tests use a local loopback HTTP receiver to verify webhook payloads, bearer-token handling, deduplication, escalation, recovery and failed-delivery retry behavior. They do not prove delivery to the organization's real alert receiver, recipient coverage, on-call acknowledgement or escalation beyond the configured webhook.

Before pilot acceptance, configure the real HTTPS destination and independently verify receipt by the responsible operator, acknowledgement, after-hours escalation and recovery notification. A health script running every minute is not staffed 24/7 coverage by itself.
