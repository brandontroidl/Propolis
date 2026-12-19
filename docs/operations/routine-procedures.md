<!--
title: Routine operating procedures
audience: operator
status: current
owner: maintainer
applies-to: 1.0.0 (tag v1.0.0)
last-verified: 2026-08-26
-->

# Routine operating procedures

Day-to-day operator tasks for a running Propolis node. Exact values (env vars,
routes, thresholds) are owned by the reference pages; this page links to them
rather than restating them.

## Reviewing the queue

IPs that clear the eligibility gate are surfaced into the review queue for a
human decision before any publication or vendor submission. The queue snapshots
the score and categories at surface time; the review-queue table is owned by
[reference/database.md](../reference/database.md), the eligibility and tier gates
by [reference/scoring-and-feed.md](../reference/scoring-and-feed.md).

Publication of any IP requires an authenticated console session and an explicit
human approval. A score-based entry additionally needs the IP seen more than once
and above the score floor. A volume candidate (a thousand or more established TCP
events) is approved separately, on the queue page's volume tab; see
[volume candidates](#volume-candidates) below. By default there is no auto-publish
path: nothing leaves the node to a public feed or a vendor without an operator
decision. The one exception is an opt-in you have to set yourself,
`PROPOLIS_FEED_VOLUME_AUTO_PUBLISH=true`, which publishes volume candidates in the
retention feeds with no decision; leave it unset unless you accept listing addresses
nobody looked at.

Work the queue from the console:

1. Sign in to the console (session-gated; loopback-bound by default). Routes and
   the auth model are owned by
   [reference/console-routes.md](../reference/console-routes.md) and
   [security/authn-authz.md](../security/authn-authz.md).
2. Open the review queue and inspect each pending IP: its score, category
   breakdown, distinct WAN vantages and sensors, and the evidence drawer.
3. Decide.

### Approving and rejecting

Each queued IP resolves to one of the review states `pending`, `approved`,
`rejected`, or `snoozed` (the `review_state_enum`, owned by
[reference/database.md](../reference/database.md)):

- **Approve** - the IP is eligible for the feed and/or vendor submission per its
  tier. Approval is the human gate the publication path requires.
- **Reject** - the IP is withheld from publication and vendor submission.
- **Snooze** - defer the decision; the IP stays out of publication until revisited.

A decision records `decided_at` and optional notes on the queue row. Approval
makes an IP *eligible* to be published on the next feed build; it does not itself
push anything off the node.

### Revisiting a snoozed decision

Nothing re-surfaces a snoozed entry on its own - a population scan never reopens
a decision an operator already took - so a snooze is revisited from the **Snoozed
tab**, which carries the same Approve and Reject controls as the pending queue
plus **Return to pending** for an entry you want back in the working queue.

From the CLI: `review snoozed` lists what is waiting, and
`review approve|reject|unsnooze <ip>` acts on it. `unsnooze` also undoes an
approval or rejection made in error; it clears `decided_at` and keeps the notes.

### Volume candidates

An address that reaches a thousand established TCP events, and made a completed TCP
connection in the last day, is offered on the queue page's **Volume** tab as a pending
volume candidate. It
is not published while it waits. The nav badge counts these together with pending
review entries, and the page heading says how the total splits.

1. Open the Volume tab. Each row shows the established TCP events now and when the
   address was offered, its total events, its last connection time, and the sensors and
   signal types behind the count.
2. Check that the count is believable. It is taken from what the sensors' logs
   declared, and a single summary line can stand for a thousand events: an address
   listed by one sensor, in one burst, with a last connection time ahead of the clock,
   deserves a look at its evidence drawer before a decision.
3. **Approve for retention feeds** publishes this address in the retention feeds
   (`all-24h` to `all-90d`) from the next build; it is not reported to abuse vendors.
   **Reject** keeps it out, and the scan does not offer it again.

An approval is not for one build. It stands until you return the candidate to pending,
delist the address, or the address has made no completed TCP connection for the longest
retention window (never less than ninety days), at which point the row is removed and a later
flood from the address is offered again. While it stands, any later completed TCP connection
from the address keeps it in the retention feeds; a UDP packet naming it does not. A rejection
does not lapse.

Decided candidates are listed under the pending ones. **Return to pending** undoes
either decision; an approved address then leaves the retention feeds at the next
build. An address you already approved in the review queue is not offered here: that
approval covers its volume listing as well. A pending candidate is also withdrawn at the
next scan once the operator allowlist or `PROPOLIS_FEED_DELIST` covers its address, since
approving it could never publish anything; a decided one is left as it is.

From the CLI: `review volume list` and `review volume decided` show the two lists,
and `review volume approve|reject|reopen <ip>` acts on one. Rules and thresholds are
owned by [reference/scoring-and-feed.md](../reference/scoring-and-feed.md#volume-review).

If you set `PROPOLIS_FEED_VOLUME_AUTO_PUBLISH=true`, the tab still lists candidates but
it is no longer a list of what is published. An address that never authenticated is
published whatever you decide there, a rejected one included, and delisting is the only
way to take it out; that includes an address that went quiet more than a day before the
scan saw it, which is published without ever appearing on the tab. A candidate that has
authenticated is still published on volume only once you approve it. The Feed page and
the `all-*` files show what is actually out.

After an upgrade to the first version with this queue, no volume listing is published
until you approve it: addresses that were listed automatically drop out of the
retention feeds at the next build and those still flooding appear on the Volume tab.

### Delisting and relisting

**Delist** keeps an address out of the feed and the queue regardless of score.
**Relist** (the address's detail page, on a delisted address) removes that hold.
Relisting does not force the address back into the feed: it clears the latch and
re-derives the ordinary gates from the current projection. Delisting deleted the
queue entry, so the address must be offered and approved again; it is then listed
only while the last time it earned a tier is inside the tier's TTL or a retention
window. Delisting does not clear the earned times, so a listing that still has time
to run resumes.

## Publishing the feed

Feed publication has two distinct stages. Keep them straight - only the first is
automated by the platform.

### Stage 1 - in-process build (automated)

The daemon's feed subsystem builds a snapshot from `ip_score` and writes it
**atomically** to the feed output directory (default
`/var/lib/propolis/feed/current`) on each build interval (default 900 s;
env vars owned by
[reference/environment-variables.md](../reference/environment-variables.md)). A
failed build leaves the previous feed in place; a successful build touches the
ops-monitor "last-published" marker. This runs inside the daemon with no operator
action. Tiers, windows, and output formats are owned by
[reference/scoring-and-feed.md](../reference/scoring-and-feed.md).

### Stage 2 - publish to a public repository (operator cron)

Shipping the built feed to a public blocklist repository is done by
`deploy/blocklist-sync.sh`, run **from cron on an interval you configure**. This
cron entry is an **operator setup step**: it is referenced by comment only and is
**not wired into any shipped systemd timer or cron file** in `deploy/`. The
platform does not schedule it for you - you install the crontab.

> **This step produces egress.** `blocklist-sync.sh` runs `git push` to a public
> repository, exposing the published IPs. Run it only after the in-process
> publisher's atomic swap, and only when you intend the feed to be public. Confirm
> the push credential is available to cron (a headless deploy key, not an
> interactive agent) or the push silently strands commits. The general egress
> posture is owned by
> [security/outbound-controls.md](../security/outbound-controls.md).

**Run it as `propolis-blocklist`, not root.** The feed directory belongs to the
daemon, the process that parses attacker input, and this script reads it. Run as
root, any gap in its checks would let a compromised daemon have root copy a file
only root can read into the public repository. `deploy/provision.sh` creates the
`propolis-blocklist` account (home `/var/lib/propolis-blocklist`, no login shell)
and its status directory; it can read the world-readable feed and its own files,
nothing of root's. Set it up once (`<remote>` is your repository's SSH URL):

```
sudo install -d -o propolis-blocklist -g propolis-blocklist -m 0755 /var/lib/propolis/blocklist-repo
sudo -u propolis-blocklist ssh-keygen -t ed25519 -N '' -f /var/lib/propolis-blocklist/deploy_key
# add deploy_key.pub to the repository as a deploy key with write access, then:
sudo -u propolis-blocklist env GIT_SSH_COMMAND='ssh -i /var/lib/propolis-blocklist/deploy_key' \
    git clone <remote> /var/lib/propolis/blocklist-repo   # accept the host key once
sudo crontab -u propolis-blocklist -e
```

The account must be able to read the script and its sibling `blocklist-README.md`, and
it must not be able to change them: a checkout under `/root` or a `0700` home fails
with "Permission denied", and a script the account could edit would run as the account
on the next tick. Install a root-owned copy where every account can read it. `deploy/install.sh` installs
both files and `deploy/upgrade.sh` refreshes them on every upgrade, so the commands below
are needed only on a box that was installed before the copy was introduced and has not been
upgraded since:

```
sudo install -d -o root -g root -m 0755 /usr/local/lib/propolis
sudo install -o root -g root -m 0755 deploy/blocklist-sync.sh /usr/local/lib/propolis/blocklist-sync.sh
sudo install -o root -g root -m 0644 deploy/blocklist-README.md /usr/local/lib/propolis/blocklist-README.md
```

with a crontab entry such as:

```
PROPOLIS_BLOCKLIST_SSH_KEY=/var/lib/propolis-blocklist/deploy_key
*/10 * * * * /usr/local/lib/propolis/blocklist-sync.sh >> /var/lib/propolis-blocklist/sync.log 2>&1
```

Run it more often than once an hour. A build can land at any minute, and with one push per hour
the public repo trails the feed by up to an hour, which is longer than `feed-push-stale`'s
threshold (`PROPOLIS_OPS_FEED_STALE_MULTIPLE` build cycles) and pages with nothing failing. The
script is idempotent: a run with no new build commits nothing and `git push` is a no-op, so a
short interval costs only a few seconds of cron time. Each run refreshes the last-pushed marker.

Moving an existing root crontab: `chown -R propolis-blocklist:propolis-blocklist`
the checkout, move the deploy key into `/var/lib/propolis-blocklist` owned by the
account (mode `0600`), copy root's `known_hosts` entry for the remote into
`/var/lib/propolis-blocklist/.ssh/known_hosts`, and move the crontab entry. A run started as
root (an old crontab, or a wrapper such as a health-check ping run as root around the cron job)
hands itself to `propolis-blocklist` before it reads the feed or touches the checkout, using
`setpriv` (util-linux), and logs `started as root; continuing as propolis-blocklist`. So it can no
longer leave root-owned objects in the checkout's `.git`, which is what made later pushes fail
with "insufficient permission". The account's own home, key and `known_hosts` are what the push
then uses, so the setup above must already be done. On a box without the account or without
`setpriv` the script runs as root with a warning, as before. `PROPOLIS_BLOCKLIST_USER` names the
account; set it empty to keep a root run as root. A root run that does not hand off still records
the push by dropping to the status directory's owner for that one write, so the marker stays
owned by the account and `feed-push-stale` keeps working. The script also needs `perl`
(`perl-base` is part of every Debian install; on Fedora install `perl`, which `git-core` does not
pull in): it opens each feed file without following links or blocking and copies from that one
handle. Without it every run refuses with "perl is not installed" and nothing is pushed.

The script is fail-closed: it aborts if the source has no `manifest.json` or the
target is not a git checkout, and refuses the whole build, touching nothing in the
checkout, if anything in the feed directory is not exactly what the publisher
writes:

- the feed directory itself is a symbolic link;
- an entry is not `manifest.json` or `aggressive`, `standard` or `all-<n>h|d`
  with one of the publisher's eleven formats, a feed is missing one of those
  formats, or there are more than 16 retention windows;
- a file is not a regular file with exactly one link (a symlink, a hard link, a
  FIFO, a device), is over 32 MiB, or the build is over 256 MiB in all;
- a file is replaced between its check and its copy: each one is opened without
  following a link and without blocking, and checked again after it is read;
- a file holds anything but what the publisher writes for its format. Every copy is
  read back and held, line for line, to that format: its fixed header, addresses,
  and hour-boundary timestamps, with the set and table names the feed's own name
  gives (`deploy/blocklist-sync.sh#check_content`). Consumers apply the `.nft` and
  `.ipset` files to their firewalls as root, so one extra line there would be a
  command run on every consumer, and any file could carry data out of the node.
  Text that only means the same is refused too
  (`deploy/blocklist-sync.sh#CHECK_CONTENT_PL`): a number with a leading zero
  (`"count":01` is not JSON), a timestamp without a real month, day and hour, an
  RPZ serial other than the build hour the file's `Generated` line states, an IPv6
  address or RPZ trigger name not spelt exactly as the publisher spells it
  (`deploy/blocklist-sync.sh#v6text`, `deploy/blocklist-sync.sh#rpz6_owner`), and
  an IPv4-mapped address in any list or firewall file
  (`deploy/blocklist-sync.sh#listed`). None of these is a firewall command, but
  each would break every consumer's parser, resolver or set for as long as it
  stood;
- `manifest.json` is not the publisher's, or the retention windows it lists are not
  exactly the `all-*` feeds present.

`deploy/blocklist-sync.sh --check [FEED_DIR]` runs all of these checks and stops:
nothing is committed or pushed and no checkout is needed. Use it to see whether the
current build would be published.

What it pushes is the build and nothing else. `tiers/` and `retention/` in the
checkout are replaced whole on every run, so a retention window you removed, or a
format a newer version no longer writes, leaves the public repository at the next
push; other files in the checkout (a licence, the README) are left alone. The commit
is made as the identity set in that checkout (`git config user.name` and
`user.email` there) or, if none is set, as a fixed neutral one, and is dated to the
build hour in UTC. Nothing is taken from the account, the host name or the node's
time zone, so the public history says no more about the node than the feed does.

It always attempts a push (to ship any commit stranded by a prior failed run) and
exits non-zero with a diagnostic if the push fails. After a successful push it
rewrites the marker `/var/lib/propolis/blocklist-status/last-pushed`, in a
directory only `propolis-blocklist` writes (a root run writes it as that account),
never the daemon's feed directory; it skips the marker, with a warning, if that directory is writable by
anyone else. The ops monitor's `feed-push-stale` condition pages when the local
feed has moved on from that marker by more than `FEED_STALE_MULTIPLE` build cycles
(see [health and observability](health-and-observability.md)). Schedule it to run
after a build interval so it never races the atomic swap; a run that does race it
refuses that build and the next run publishes.

## Rotating secrets

Secrets live in per-service `/etc/propolis/*.env` files (mode `0600`, `root:root`),
created empty by provisioning and edited **by hand** - `install.sh` writes no value into them. The
full inventory and handling rules are owned by
[secret management](secret-management.md); edit those files per that page, then
restart the affected service.

General rotation shape (see [service lifecycle](service-lifecycle.md) for the
restart commands):

- **Console password** (`PROPOLIS_CONSOLE_PASSWORD`, required) - update the env
  file, restart `propolis.service`. Existing sessions are unaffected until they
  expire or the process restarts.
- **Console session secret** (`PROPOLIS_CONSOLE_SESSION_SECRET`, optional) -
  rotating it (or leaving it unset, which regenerates a random key each start)
  invalidates existing sessions on restart. Must be exactly 64 hex characters if
  set.
- **Database password** - rotate in PostgreSQL, update the inline password in
  `DATABASE_URL`, restart. A wrong `DATABASE_URL` fails the daemon fast at
  startup.
- **Vendor / VirusTotal / ntfy keys** - update the relevant env var and restart.
  A vendor marked enabled with an empty key is forced disabled (fail-closed),
  which is a safe but silent way to disable an integration.

> **Never place these values in a repository, a commit, argv, or a subagent
> prompt.** No secret is read from argv; all are read from the environment at
> startup. After editing, confirm the file is still `0600` and `root:root`.

## Checking health

Liveness, readiness, and metrics are exposed by the console (loopback-bound by
default); the endpoints and their semantics are owned by
[health and observability](health-and-observability.md). In brief:

- `GET /health` - liveness only; always 200, does not touch the database.
- `GET /ready` - 200 if PostgreSQL answers `SELECT 1`, **503** (fail-closed) on
  any database error. Use this, not `/health`, to gate "is the platform actually
  serving".
- `GET /metrics` - Prometheus text format, derived from live queries on each
  scrape (scored/eligible/recommended counts, review-queue depth, vendor
  submissions, feed entries and last-build timestamp, ingest/reject counters).

Routine checks:

- `systemctl status propolis sensor-ssh ...` and
  `journalctl -u propolis` for service state (see
  [service lifecycle](service-lifecycle.md)).
- Watch the review-queue depth metric so surfaced IPs do not accumulate
  undecided.
- Watch the feed last-build timestamp to confirm Stage 1 is still building.
- If enabled, the optional operational self-alerting subsystem pages via ntfy on
  degradation (stall, capacity, backlog, feed staleness, vendor failure rate,
  chain-verify). It is **off by default**. Enabled with the ntfy URL and topic
  both empty, it starts and writes alerts to the journal at error priority only
  (`journalctl -p err`); with one set and not the other the daemon refuses to
  start (a half-set target looks configured but would page nothing).
  See [health and observability](health-and-observability.md).
