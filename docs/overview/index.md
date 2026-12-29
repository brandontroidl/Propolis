<!--
title: Overview
audience: all
status: current
owner: maintainer
applies-to: 1.0.0 (tag v1.0.0)
last-verified: 2026-10-07
-->

# Overview

Propolis runs decoy services on addresses you own, records what attackers do to
them, scores each source address from that evidence, and turns the result into a
firewall blocklist and, if you choose, abuse reports to third-party vendors. By
default it is a single node: one PostgreSQL database, one daemon, and one hardened process
per sensor. The sensors can also run on separate
[collector hosts](../operations/split-deployment.md).

Use it on infrastructure you own or are authorized to monitor. [Ethical use](ethical-use.md)
sets out the boundaries this depends on.

## What comes out of it

- **Evidence.** Login attempts, shell commands, uploaded files and downloaded droppers,
  stored in an append-only ledger and viewable per source IP in the console.
- **A blocklist.** Two score-based tiers, `aggressive` and `standard`, plus retention
  feeds that list every approved address active within a window. You sync the files to your own
  firewall; nothing is pushed anywhere unless you set that up.
- **Vendor reports.** Optional submissions to AbuseIPDB, DShield, OTX and Spamhaus, off until
  configured.

## What needs your approval, and what does not

Score-based tier entries and every vendor report wait in the review queue for you to
approve, reject or snooze them. A source that has completed a thousand or more TCP
connections, the last of them in the last day, is offered separately, as a volume candidate,
so a flood can be blocked even when it never tried a login. It is added to the
retention feeds only when you approve it, and it is never reported to a vendor on
volume alone. By default nothing is published without your decision. The one opt-in is
`PROPOLIS_FEED_VOLUME_AUTO_PUBLISH=true`, which publishes volume candidates with no
review. The exact rule is in the
[scoring and feed reference](../reference/scoring-and-feed.md#volume-review).

## What it is not

- Not an IDS or IPS. It sees only traffic sent to its own listeners and blocks nothing
  inline.
- Not multi-tenant and not a hosted service.
- Not an offensive tool. Captured payloads are stored and may be looked up, never run.
- No TLS on the console. It is plain HTTP on loopback; put a proxy in front. Seven of the twelve
  sensors do terminate TLS themselves on their attacker-facing ports (see
  [networking and TLS](../operations/networking-tls.md#sensor-tls-attacker-facing-listeners)).

## Where next

[Capabilities](capabilities.md) lists the sensors and features. [Non-goals](non-goals.md),
[maturity](maturity-and-status.md) and [limitations](limitations.md) say what to expect
before exposing it. The [documentation index](../README.md) covers everything else.
