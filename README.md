<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-lockup-dark.svg">
    <img src="docs/assets/logo-lockup-light.svg" alt="Propolis" height="72">
  </picture>
</h1>

Propolis is a self-hosted honeypot for collecting and reviewing hostile network traffic.
It includes native sensors for SSH, Telnet, HTTP, FTP, SMTP, TFTP, MQTT, Redis, ADB, DNS,
VNC, MySQL, MSSQL, PostgreSQL, and MongoDB, plus a silent catch-all listener that records probes on
whatever other TCP and UDP ports you point it at.

Events are stored in PostgreSQL, scored by source IP, and shown in a local operator
console. Operator approval is required for vendor reports and for every blocklist
entry. A separate connection-volume rule offers high-volume TCP sources for the retention
feeds; they too are published only once approved, unless you opt in to publishing them
automatically. Captured payloads are stored for analysis but are never executed.

## How it works

```mermaid
flowchart LR
  A[Attackers] --> S["Sensors<br/>15 services + catch-all"]
  S --> L[("Event logs<br/>append-only")]
  L --> I[Intake]
  I --> DB[("Hash-chained ledger<br/>PostgreSQL")]
  DB --> SC["Scoring<br/>per source IP"]
  SC --> RQ{{"Review queue<br/>operator decides"}}
  RQ -->|approved| F["Blocklist feed<br/>11 formats"]
  RQ -.->|approved, off until configured| V["Vendor reports<br/>AbuseIPDB, DShield, OTX, Spamhaus"]
  S --> Q["Quarantine spool<br/>mounted noexec"]
  Q -.->|optional| VT[VirusTotal lookup]
  F -.->|cron job you install| R[Public blocklist repo]
```


Each sensor is its own hardened systemd service running as its own user. Sensors accept
connections, impersonate the real service closely enough to keep an attacker talking, and
write what they see to an append-only event log. The unified daemon tails those logs into
a hash-chained PostgreSQL ledger, scores each source IP from the evidence, and serves the
console on loopback.

An IP only earns a feed tier or a vendor report after a completed TCP handshake has
authenticated against a sensor. Spoofable UDP traffic and lone SYNs do not count toward
that gate, and UDP traffic adds nothing to the score at all: it is recorded and counted,
and that is all. Volume is a second path: a source with a thousand or more completed
connections on record and one in the last day is offered as a volume candidate, so a
flood can be blocked even when no login was attempted. It is added to the retention feeds
once you approve it in the console, and a volume approval never files a vendor report.
Nothing is published without a decision unless you set
`PROPOLIS_FEED_VOLUME_AUTO_PUBLISH=true`, which publishes volume candidates unreviewed
and is off by default.

Captured files (SCP, SFTP, ADB pushes, FTP and TFTP uploads, downloaded droppers) go to a spool
mounted `noexec`. The sensors themselves make no outbound connections. The daemon's
optional outbound integrations, all off until configured, are VirusTotal lookups, abuse
reports to AbuseIPDB, DShield, OTX and Spamhaus, fetching droppers from attacker-supplied URLs,
reverse DNS in the console, and push alerts. A split deployment adds the collector's
connection to your own gateway, and publishing the feed to a public repository is a
cron job you install. [Outbound controls](docs/security/outbound-controls.md) lists
each path and what it sends.

## The console

![The Propolis console dashboard, showing demo data from documentation address ranges](docs/assets/screenshots/console-dashboard.png)

The screenshots in these docs use generated demo data from the reserved documentation address
ranges (RFC 5737), not real traffic. The [console tour](docs/getting-started/console-tour.md)
walks through each screen.

## Building and trying it

The toolchain is pinned in `rust-toolchain.toml`.

```
cargo build --release
```

Building does not start anything. Running Propolis needs a PostgreSQL database, a
`DATABASE_URL`, a console password, and the sensor listeners, which by design accept
hostile traffic. Do a first run on an isolated host you control, not on a network you
care about, following
[getting-started/evaluation-deployment](docs/getting-started/evaluation-deployment.md).
Production installs use `deploy/install.sh` and are described in
[operations/installation](docs/operations/installation.md).

## Risks to know before exposing it

- The spool holds live malware. Treat the host and its backups accordingly.
- The console has no built-in TLS. Keep it on loopback or behind a reverse proxy.
- The shipped systemd `SystemCallFilter` is a placeholder to tighten for your kernel.
- One node is one blast radius. Keep an off-host copy of the database and spool.
- The latest tagged release is `v1.0.0`. Read
  the production-readiness checklist before internet exposure.

## Scope

Propolis is not an IDS, not multi-tenant, and not an offensive tool. It runs on
infrastructure you own and are authorized to monitor: home labs, research, teaching,
nonprofit and public-sector operations.

## Documentation

Everything else, including the architecture, threat model, operations runbooks, and the
reference for every variable, port, table and route, is under
[docs/](docs/README.md). Report a vulnerability privately via [SECURITY.md](SECURITY.md).

## License

[PolyForm Noncommercial 1.0.0](LICENSE.md). Free for personal, research, educational,
nonprofit, and government use; commercial use needs a separate license.
