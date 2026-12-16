<!--
title: Database reference
audience: developer
status: current
owner: maintainer
applies-to: 1.0.0 (tag v1.0.0)
last-verified: 2026-10-09
-->

# Database reference

Canonical owner of the PostgreSQL schema: tables, columns, enum types, migrations,
and the append-only ledger's hash chain. Signal semantics and the signal weight
table live in [events-and-signals.md](events-and-signals.md); scoring thresholds,
tiers, and eligibility live in [scoring-and-feed.md](scoring-and-feed.md).

Three crates own schema through three independent migration sets:

- **core-scoring** (`crates/core-scoring/migrations/*.sql`) owns `event`, `ip_score`,
  `ip_vantage`, `ip_sensor`, `sample_analysis`, the campaign and indicator tables, and all five
  enum types.
- **review** (`crates/review/migrations/*.sql`) owns `review_queue`,
  `vendor_submission`, `fetch_attempt`, `fetch_daily_usage`, `fetch_event_cursor`.
- **fleet** (`crates/fleet/migrations/*.sql`) owns `listener_probe` and `sensor_stats`.

The change maps at the end of this page list every migration in each set.

review depends on `review_state_enum`, which is created by core-scoring migration
`0001` (a deliberate cross-crate schema dependency; the enum is defined in `0001` so
the shared schema is complete, `crates/core-scoring/migrations/0001_enums.sql#review_state_enum`).

## Enum types

Created by `0001_enums.sql` with `CREATE TYPE ... AS ENUM`. Each is mirrored by a
Rust `sqlx::Type` enum in `crates/core-scoring/src/domain/enums.rs`.

| Postgres type | Variants (wire/DB values) | Rust enum |
|---|---|---|
| `protocol_enum` | `tcp`, `udp`, `icmp` | `Protocol` (`crates/core-scoring/src/domain/enums.rs#Protocol`) |
| `category_enum` | `honeypot`, `ids`, `network`, `waf`, `auth` | `Category` (`crates/core-scoring/src/domain/enums.rs#Category`; derives `PartialOrd, Ord`) |
| `feed_tier_enum` | `aggressive`, `standard` | `FeedTier` (`crates/core-scoring/src/domain/enums.rs#FeedTier`) |
| `signal_type_enum` | 17 variants (see below) | `SignalType` (`crates/core-scoring/src/domain/enums.rs#SignalType`) |
| `review_state_enum` | `pending`, `approved`, `rejected`, `snoozed` | `ReviewState` (`crates/core-scoring/src/domain/enums.rs#ReviewState`) |

`signal_type_enum` variants (`crates/core-scoring/migrations/0001_enums.sql#signal_type_enum`, `crates/core-scoring/migrations/0012_session_end_signal.sql#honeypot_session_end`):
`honeypot_connection`, `honeypot_login_attempt`, `honeypot_command_exec`,
`honeypot_malware_upload`, `honeypot_file_download`, `suricata_sev1`,
`suricata_sev2`, `suricata_sev3`, `port_scan`, `syn_flood`, `blocked_connection`,
`waf_sqli_xss`, `waf_generic_block`, `ssh_brute_force`, `catchall_probe`,
`remote_auth_failure`, `honeypot_session_end` (telemetry only, never scored - see
`SignalType::TELEMETRY`). The Rust side pins the count with
`SignalType::ALL: [SignalType; 17]` (`crates/core-scoring/src/domain/enums.rs#ALL`), guarded by test
`crates/core-scoring/src/domain/enums.rs#signal_type_all_has_17_distinct_variants`. Per-signal meaning and
weight: [events-and-signals.md](events-and-signals.md).

### Serde casing asymmetry (hash-chain critical)

`SignalType` and `Protocol` carry `#[serde(rename_all(deserialize =
...))]` - a **Deserialize-only** rename (`crates/core-scoring/src/domain/enums.rs#Protocol`, `crates/core-scoring/src/domain/enums.rs#SignalType`); `Category` carries
no such override. Serialize
deliberately stays at the bare Rust identifier (`"CatchallProbe"`, `"Tcp"`), NOT the
snake_case/lowercase wire form. The reason is the frozen hash chain: `canonical_bytes`
hashes `serde_json::to_vec(&enum)` verbatim, so flipping Serialize casing would change
every chain hash. Deserialize accepts the snake_case/lowercase wire strings so intake
can parse sensor-wire records. Locked by tests
`crates/core-scoring/src/domain/enums.rs#signal_type_serialize_is_unchanged_bare_rust_identifier` and
`crates/core-scoring/src/domain/enums.rs#protocol_serialize_is_unchanged_bare_rust_identifier`.

## Table: `event` (append-only ledger)

Base `0002_event.sql`; hardened by `0004`; `session_id` added by `0007`.

| column | type | constraint / default | source |
|---|---|---|---|
| `id` | BIGSERIAL | PRIMARY KEY | `crates/core-scoring/migrations/0002_event.sql#id` |
| `source_ip` | INET | NOT NULL | `crates/core-scoring/migrations/0002_event.sql#source_ip` |
| `wan_ip` | INET | nullable (NULL = corroborating sensor with no bindable WAN IP) | `crates/core-scoring/migrations/0002_event.sql#wan_ip` |
| `sensor` | TEXT | NOT NULL; CHECK `sensor <> ''` | `crates/core-scoring/migrations/0002_event.sql#sensor`, `crates/core-scoring/migrations/0004_harden_event_table.sql#event_sensor_nonempty` |
| `signal_type` | signal_type_enum | NOT NULL | `crates/core-scoring/migrations/0002_event.sql#signal_type` |
| `protocol` | protocol_enum | NOT NULL | `crates/core-scoring/migrations/0002_event.sql#protocol` |
| `authenticated` | BOOLEAN | NOT NULL | `crates/core-scoring/migrations/0002_event.sql#authenticated` |
| `category` | category_enum | NOT NULL | `crates/core-scoring/migrations/0002_event.sql#category` |
| `weight` | INTEGER | NOT NULL; CHECK `>= 0` | `crates/core-scoring/migrations/0002_event.sql#weight`, `crates/core-scoring/migrations/0004_harden_event_table.sql#event_weight_nonnegative` |
| `confidence` | NUMERIC(4,3) | NOT NULL; CHECK `BETWEEN 0 AND 1` | `crates/core-scoring/migrations/0002_event.sql#confidence`, `crates/core-scoring/migrations/0004_harden_event_table.sql#event_confidence_range` |
| `observed_at` | TIMESTAMPTZ | NOT NULL | `crates/core-scoring/migrations/0002_event.sql#observed_at` |
| `ingested_at` | TIMESTAMPTZ | NOT NULL DEFAULT `now()` | `crates/core-scoring/migrations/0002_event.sql#ingested_at` |
| `metadata` | JSONB | NOT NULL DEFAULT `'{}'` (sanitized at capture) | `crates/core-scoring/migrations/0002_event.sql#metadata` |
| `prev_hash` | BYTEA | nullable (NULL only for the first event) | `crates/core-scoring/migrations/0002_event.sql#prev_hash` |
| `hash` | BYTEA | NOT NULL; CHECK `octet_length(hash) = 32` (SHA-256) | `crates/core-scoring/migrations/0002_event.sql#hash`, `crates/core-scoring/migrations/0004_harden_event_table.sql#event_hash_length` |
| `session_id` | UUID | nullable; correlates one sensor session | `crates/core-scoring/migrations/0007_session_id.sql#session_id` |

Indexes: `event_source_ip_idx (source_ip)` (`crates/core-scoring/migrations/0002_event.sql#event_source_ip_idx`), `event_observed_at_idx
(observed_at)` (`crates/core-scoring/migrations/0002_event.sql#event_observed_at_idx`), `event_session_idx (source_ip, session_id)` (`crates/core-scoring/migrations/0007_session_id.sql#event_session_idx`), `event_dedup_idx (source_ip, signal_type, observed_at)` (`crates/core-scoring/migrations/0013_event_dedup_index.sql#event_dedup_idx`), `event_source_category_observed_idx (source_ip, category, observed_at DESC)` (`crates/core-scoring/migrations/0020_event_source_category_index.sql#event_source_category_observed_idx`), `event_listener_idx (sensor, protocol, (COALESCE(metadata->>'local_port', '')), observed_at)` (`crates/core-scoring/migrations/0022_event_listener_index.sql#event_listener_idx`), and two partial indexes: `event_upload_observed_idx (observed_at) WHERE signal_type = 'honeypot_malware_upload'` (`crates/core-scoring/migrations/0023_event_upload_and_sample_indexes.sql#event_upload_observed_idx`) and `event_sample_sha_idx ((metadata->>'sample_sha256'), source_ip) WHERE metadata ? 'sample_sha256'` (`crates/core-scoring/migrations/0023_event_upload_and_sample_indexes.sql#event_sample_sha_idx`). `event_output_sha256_idx` (`crates/core-scoring/migrations/0019_shell_output_retention.sql#event_output_sha256_idx`) is the same kind for stored replies.

The two partial indexes hold only the events they name (uploads; events that name a captured
sample), so they stay small however large the ledger grows. `event_upload_observed_idx` serves the
fleet pane's capture-completeness panel (`crates/console/src/routes/fleet.rs#capture_rows_sql`,
`crates/console/src/routes/fleet.rs#top_end_reasons_sql`); `event_sample_sha_idx` serves the
Samples page's source addresses and truncated captures for the digests it shows
(`crates/console/src/routes/samples.rs#SAMPLE_SOURCE_IPS_SQL`,
`crates/console/src/routes/samples.rs#TRUNCATED_SAMPLES_SQL`) and an address page's malware panel
(`crates/console/src/routes/detail.rs#MALWARE_SQL`). A statement can only use a partial index when it
repeats the index's predicate, so those statements state `metadata ? 'sample_sha256'` and
`signal_type = 'honeypot_malware_upload'`; the sample predicate is a key test rather than `->> IS NOT
NULL` because the planner estimates the latter at every row on a partial index of its own
expression and keeps to the table.

`event_listener_idx` serves the search form's sensor menu without reading the ledger. It walks the
index from one distinct key to the next (a loose index scan, a recursive statement) instead of
grouping the events, so its cost is the number of sensors
(`crates/console/src/routes/search.rs#FILTER_SENSORS_SQL`). The fleet pane's newest event per
listener used to walk it too, and now reads the hourly roll-up, which has the collector in its key
and the index does not (`crates/console/src/routes/fleet.rs#listener_newest_sql`). A missing port is `''` in the index, not
NULL, because the step from one key to the next is a row comparison and a comparison with NULL
never holds. It costs one index entry per appended event (about 6 us) and 59 MB per 1,500,000
events.

`event_signal_observed_idx (signal_type, observed_at)`
(`crates/core-scoring/migrations/0026_event_signal_type_index.sql#event_signal_observed_idx`)
serves the search page's signal-type menu, which steps from one type to the next
(`crates/console/src/routes/search.rs#FILTER_SIGNAL_TYPES_SQL`), and its signal-type filter,
which compares the enum column itself (`crates/console/src/routes/search.rs#event_search_sql`;
`signal_type::text = $n` cannot use an index). It costs one index entry per appended event
(about 6 us) and 49 MB per 1,600,000 events; the migration header records the measured cost of
the append path with `0021`, `0022`, `0023` and this index together.

`event_dedup_idx` serves the dedup read every scored append makes inside the append lock
(`crates/core-scoring/src/repository/events.rs#DEDUP_PRIOR_SQL`). That statement hides the
source address from the planner, so a bot loop that holds a large share of the ledger is costed
as an average source and read through this index, rather than by walking
`event_observed_at_idx` down from the newest row. The walk costs one row per event newer than
the source's last sighting, which grows while intake is behind. The plan is held by
`crates/core-scoring/src/repository/events.rs#dedup_read_plan_uses_the_dedup_index_on_an_incident_shaped_ledger`
and `crates/core-scoring/src/repository/events.rs#dedup_read_plan_generic_form_uses_the_dedup_index`.

Since `0027` that read asks for the newest ESTABLISHED (`protocol = 'tcp'`) event of the signal
type, so a datagram cannot make a real connection a duplicate. The partial index
`event_dedup_tcp_idx (source_ip, signal_type, observed_at) WHERE protocol = 'tcp'`
(`crates/core-scoring/migrations/0027_established_sightings.sql#event_dedup_tcp_idx`) holds only the rows that read can return, so a
source that sent datagrams for days and then connects costs one backward step, not a walk past
every datagram while the append lock is held. The batch path's
`crates/core-scoring/src/repository/batch.rs#DEDUP_PRIORS_SQL` and replay apply the same rule.
The feed's signal list (`crates/feed/src/builder.rs#CATEGORIES_SQL`) asks the same index for an
established event of each signal type.

The submission runner's label lookup (`crates/review/src/submit.rs#PROTOCOL_LABELS_SQL`) reads
the newest established event of each category, from the partial index
`event_source_category_tcp_idx (source_ip, category, observed_at DESC) WHERE protocol = 'tcp'`
(`crates/core-scoring/migrations/0028_event_source_category_tcp_index.sql#event_source_category_tcp_idx`).
Read from `event_source_category_observed_idx`, the index of every event, the same probe steps
over every datagram at or after the address before it reaches a TCP row: 138 ms against 0.08 ms
for an address with 200,000 datagrams behind it, a cost anyone could raise by sending
datagrams.

The `metadata` column is documented "sanitized at capture" (`crates/core-scoring/migrations/0002_event.sql#metadata`); the
sanitizer path itself lives outside the schema. The DB does **not** enforce the
`signal_type` -> `category` coupling; a mismatched `category` on a direct SQL INSERT
passes all CHECK constraints. That coupling is enforced application-side only, in
`EventInput::validate` (`crates/core-scoring/src/domain/types.rs#validate`).

### Immutability hardening (`0004_harden_event_table.sql`)

Cleanup first DELETEs rogue rows (hash not 32 bytes, empty sensor, confidence outside
[0,1], negative weight), then adds the four CHECK constraints above
(`crates/core-scoring/migrations/0004_harden_event_table.sql#DELETE FROM event WHERE`,
`crates/core-scoring/migrations/0004_harden_event_table.sql#ALTER TABLE event`).
In the production database only - `current_database() = 'propolis'` AND the `propolis`
role exists - it runs `REVOKE UPDATE, DELETE, TRUNCATE ON event FROM propolis`
(`crates/core-scoring/migrations/0004_harden_event_table.sql#REVOKE UPDATE, DELETE, TRUNCATE ON event FROM propolis`). The `propolis` role keeps INSERT (intake needs it) but cannot mutate,
delete, or truncate the ledger. Test databases (name `test`, or missing role) skip the
REVOKE so the cleanup DELETEs above can still run.

### `session_id` (`0007_session_id.sql`)

Nullable UUID correlating one sensor session's events (e.g. one SSH connection's
logins, execs, and transfers). It is **not** part of the hash chain - `session_id` is
absent from `canonical_bytes`, so adding it did not alter any existing hash.
Pre-existing rows keep NULL and degrade gracefully (no grouping).

## Hash chain (`crates/core-scoring/src/hashing.rs`)

The canonical byte encoding is **FROZEN** (`crates/core-scoring/src/hashing.rs`). Every previously
computed hash was computed against this exact layout; any change to field order,
framing, or a field's encoding would silently change all future hashes and break
verification of every persisted event. A shape change that must affect hashing is to
be introduced as a new, explicitly versioned encoding function, not an edit to this
one.

`canonical_bytes(&EventInput)` (`crates/core-scoring/src/hashing.rs#canonical_bytes`) writes fields in fixed order.
Every variable-length field is length-prefixed with a **`u64` little-endian** length
(`crates/core-scoring/src/hashing.rs#push_len_prefixed`) so no field can blur into the next and a
field at or beyond 4 GiB cannot wrap and collide.

| # | field | encoding |
|---|---|---|
| 1 | `source_ip` | `to_string()` bytes, len-prefixed (`crates/core-scoring/src/hashing.rs#canonical_bytes`) |
| 2 | `wan_ip` | presence byte (`0`=None, `1`=Some), then if Some `to_string()` len-prefixed (`crates/core-scoring/src/hashing.rs#canonical_bytes`) |
| 3 | `sensor` | UTF-8 bytes, len-prefixed (`crates/core-scoring/src/hashing.rs#canonical_bytes`) |
| 4 | `signal_type` | `serde_json::to_vec` (quoted bare identifier, e.g. `"HoneypotCommandExec"`), len-prefixed (`crates/core-scoring/src/hashing.rs#canonical_bytes`) |
| 5 | `protocol` | `serde_json::to_vec`, len-prefixed (`crates/core-scoring/src/hashing.rs#canonical_bytes`) |
| 6 | `authenticated` | single byte `0`/`1`, no prefix (`crates/core-scoring/src/hashing.rs#canonical_bytes`) |
| 7 | `category` | `serde_json::to_vec`, len-prefixed (`crates/core-scoring/src/hashing.rs#canonical_bytes`) |
| 8 | `weight` | `u32` little-endian, 4 bytes, no prefix (`crates/core-scoring/src/hashing.rs#canonical_bytes`) |
| 9 | `confidence` | `Decimal::to_string()` bytes, len-prefixed (`crates/core-scoring/src/hashing.rs#canonical_bytes`) |
| 10 | `observed_at` | RFC 3339 string bytes, len-prefixed (`crates/core-scoring/src/hashing.rs#canonical_bytes`) |
| 11 | `metadata` | `serde_json::to_vec(&metadata)` bytes, len-prefixed (`crates/core-scoring/src/hashing.rs#canonical_bytes`) |

`serde_json` is built without the `preserve_order` feature, so JSON object keys
serialize sorted (deterministic) rather than insertion-ordered (`crates/core-scoring/src/hashing.rs`).

**Not hashed** (absent from `canonical_bytes`): `id`, `ingested_at`, `session_id`,
`prev_hash`, and `hash` itself.

`chain_hash(prev, event)` = `SHA256( prev.unwrap_or(&[]) || canonical_bytes(event) )`
(`crates/core-scoring/src/hashing.rs#chain_hash`). The first event uses `prev = None` (empty prefix). Each hash
binds the event's own content and the prior event's hash. A golden vector,
`golden_chain_hash_is_stable` (`crates/core-scoring/src/hashing.rs#golden_chain_hash_is_stable`), pins the encoding to a fixed 32-byte
result for a known event.

**What it guarantees:** tamper-evidence of the append-only ledger. Any change to a
hashed field, or any reorder/insertion, breaks the linkage from that event forward,
because each hash is re-derivable only from the exact original bytes plus the prior
hash. It does **not** provide confidentiality, and it does **not** by itself prevent
deletion by a database superuser - append-only enforcement comes separately from the
`0004` REVOKE and the `0005` trigger below.

### Chain-linkage trigger (`0005_chain_enforcement_trigger.sql`)

`enforce_chain_linkage()` runs BEFORE INSERT FOR EACH ROW on `event`
(`crates/core-scoring/migrations/0005_chain_enforcement_trigger.sql#trg_enforce_chain_linkage`).
It reads the current chain head (the `hash` of the row with max `id`,
`crates/core-scoring/migrations/0005_chain_enforcement_trigger.sql#SELECT hash INTO head_hash`) and
enforces (`crates/core-scoring/migrations/0005_chain_enforcement_trigger.sql#enforce_chain_linkage`):

- empty table: `NEW.prev_hash` must be NULL, else `RAISE EXCEPTION 'first event must
  have NULL prev_hash'`;
- otherwise: `NEW.prev_hash` must equal the head hash, else `RAISE EXCEPTION
  'prev_hash does not match chain head'`.

The hash itself is still computed application-side in Rust; the trigger enforces only
**linkage**, not hash correctness (`crates/core-scoring/migrations/0005_chain_enforcement_trigger.sql`). It is fail-closed: a fabricated or
missing `prev_hash` is rejected before the row lands.

## Table: `ip_score` (per-IP aggregate)

Base `0003_ip_score.sql`; extended by `0008`, `0010`, `0011`, `0027`. PK `source_ip`. Rust
read model `IpScore` (`crates/core-scoring/src/domain/types.rs#IpScore`). The formulas that produce these values are
owned by [scoring-and-feed.md](scoring-and-feed.md); this table is the persisted
result.

| column | type | default | source |
|---|---|---|---|
| `source_ip` | INET | PRIMARY KEY | `crates/core-scoring/migrations/0003_ip_score.sql#source_ip` |
| `raw_score` | NUMERIC | NOT NULL | `crates/core-scoring/migrations/0003_ip_score.sql#raw_score` |
| `decay_anchor` | TIMESTAMPTZ | NOT NULL | `crates/core-scoring/migrations/0003_ip_score.sql#decay_anchor` |
| `max_confidence` | NUMERIC | NOT NULL | `crates/core-scoring/migrations/0003_ip_score.sql#max_confidence` |
| `event_count` | INTEGER | NOT NULL | `crates/core-scoring/migrations/0003_ip_score.sql#event_count` |
| `distinct_categories` | INTEGER | NOT NULL | `crates/core-scoring/migrations/0003_ip_score.sql#distinct_categories` |
| `category_breakdown` | JSONB | NOT NULL DEFAULT `'{}'` | `crates/core-scoring/migrations/0003_ip_score.sql#category_breakdown` |
| `has_confirmed_real` | BOOLEAN | NOT NULL DEFAULT false | `crates/core-scoring/migrations/0003_ip_score.sql#has_confirmed_real` |
| `distinct_wan_count` | INTEGER | NOT NULL DEFAULT 0 | `crates/core-scoring/migrations/0003_ip_score.sql#distinct_wan_count` |
| `distinct_sensor_count` | INTEGER | NOT NULL DEFAULT 0 | `crates/core-scoring/migrations/0003_ip_score.sql#distinct_sensor_count` |
| `first_seen` | TIMESTAMPTZ | NOT NULL | `crates/core-scoring/migrations/0003_ip_score.sql#first_seen` |
| `last_seen` | TIMESTAMPTZ | NOT NULL | `crates/core-scoring/migrations/0003_ip_score.sql#last_seen` |
| `eligible` | BOOLEAN | NOT NULL DEFAULT false | `crates/core-scoring/migrations/0003_ip_score.sql#eligible` |
| `recommended_for_vendor` | BOOLEAN | NOT NULL DEFAULT false | `crates/core-scoring/migrations/0003_ip_score.sql#recommended_for_vendor` |
| `recommended_for_blocklist` | BOOLEAN | NOT NULL DEFAULT false | `crates/core-scoring/migrations/0003_ip_score.sql#recommended_for_blocklist` |
| `tier` | feed_tier_enum | nullable | `crates/core-scoring/migrations/0003_ip_score.sql#tier` |
| `delisted` | BOOLEAN | NOT NULL DEFAULT false | `crates/core-scoring/migrations/0008_delisted.sql#delisted` |
| `active_days` | INTEGER | NOT NULL DEFAULT 1 | `crates/core-scoring/migrations/0010_active_days.sql#active_days` |
| `last_active_day` | DATE | nullable | `crates/core-scoring/migrations/0010_active_days.sql#last_active_day` |
| `established_event_count` | INTEGER | NOT NULL DEFAULT 0 | `crates/core-scoring/migrations/0011_established_event_count.sql#established_event_count` |
| `established_last_seen` | TIMESTAMPTZ | nullable | `crates/core-scoring/migrations/0027_established_sightings.sql#established_last_seen` |
| `aggressive_earned_at` | TIMESTAMPTZ | nullable | `crates/core-scoring/migrations/0027_established_sightings.sql#aggressive_earned_at` |
| `standard_earned_at` | TIMESTAMPTZ | nullable | `crates/core-scoring/migrations/0027_established_sightings.sql#standard_earned_at` |

One index beyond the `source_ip` PRIMARY KEY: `ip_score_order_idx`, on
`(ip_score_order_key(raw_score, distinct_wan_count, decay_anchor) DESC, source_ip DESC)`
(`crates/core-scoring/migrations/0021_ip_score_order_key.sql#ip_score_order_idx`). The function
is the time-invariant key that ranks rows exactly as their live (decayed-to-now) scores rank at any
instant, so the console's top attacker and the Attackers table's default sort read the top of the
index instead of scoring every address
(`crates/console/src/routes/mod.rs#SCORE_ORDER_KEY_SQL`). Raw score and anchor are indexed
columns, so a scored append's update of this row is no longer heap-only: 9 us against 24 us per
row measured over 100,000 updates.

`has_confirmed_real` latches true only for an authenticated TCP honeypot event:
`is_confirmed_real(p, authenticated, c) = p==Tcp && authenticated && c==Honeypot`
(`crates/core-scoring/src/domain/enums.rs#is_confirmed_real`).

`active_days` (`0010`): an unbounded, non-decaying count of distinct UTC calendar days
on which the IP made an established (completed-TCP) event; a forgeable sighting adds no day. It feeds a persistence bonus at the tier gate so a slow attacker that
the 6-hour decay would otherwise erase still earns a tier. `last_active_day` records
the last UTC day counted, telling the next event whether it opens a new day. The
migration backfills `active_days` from the distinct-UTC-date count in the `event`
ledger (`crates/core-scoring/migrations/0010_active_days.sql#UPDATE ip_score s SET`); rows whose events were already pruned keep DEFAULT 1.

`established_event_count` (`0011`): counts only non-spoofable completed-TCP-connection
events. The by-volume recommendation gates on this instead of raw `event_count`, so a
spoofed UDP/ICMP flood cannot publish an innocent third party. Backfill = `count(*)
WHERE protocol='tcp'` per `source_ip` (`crates/core-scoring/migrations/0011_established_event_count.sql#WHERE protocol = 'tcp'`); no-TCP rows keep 0.
Eligibility asks for two of these, not two events of any kind.

`established_last_seen`, `aggressive_earned_at`, `standard_earned_at` (`0027`): the clocks a
forgeable sighting cannot move. A UDP or ICMP event changes only `event_count`, `last_seen` (and
`first_seen` when it opens the row) and `distinct_sensor_count` on this row
([scoring](scoring-and-feed.md#established-and-forgeable-events)).

- `established_last_seen` is the latest `observed_at` of an established event, NULL for an
  address only datagrams have named. Volume recency, the volume approval's lapse and the attack
  time sent to vendors run on it.
- `aggressive_earned_at` and `standard_earned_at` are the last time an established event that
  added its weight (not a deduped repeat, not an overflow summary) left the address eligible and
  holding that tier; the value is the decay anchor after the event. An event that leaves the
  address below the tier neither clears nor advances them, and delisting does not clear them, so
  every reader checks `delisted` itself. The feed's tier files and retention windows, the review
  queue's offer and the vendor gate's freshness check run on them
  ([earned tiers](scoring-and-feed.md#earned-tiers-and-listing-clocks)).

The stored `eligible`, `tier` and `recommended_*` columns are whatever the last established
event left. They are still written and shown, but nothing that publishes or reports reads them.

The `0027` backfill takes `established_last_seen` exactly from the ledger's TCP rows (telemetry
excluded); clears `eligible` and both `recommended_*` flags on rows with fewer than two
established events; and seeds each earned time from `established_last_seen` for rows whose
stored tier is that tier and that are eligible, recommended for the blocklist and not delisted
(`crates/core-scoring/migrations/0027_established_sightings.sql#UPDATE ip_score`). It does not re-derive tiers, which live once, in
Rust.

`0006_relax_eligibility.sql` is a **data-only** backfill (no schema change). It relaxed
the eligibility gate from `(has_confirmed_real AND event_count>=2 AND
distinct_categories>=2)` to `(has_confirmed_real AND event_count>=2)`, then recomputed
`eligible`, `recommended_for_vendor = (tier IS NOT NULL)`, and
`recommended_for_blocklist` for newly qualifying rows
(`crates/core-scoring/migrations/0006_relax_eligibility.sql#UPDATE ip_score SET`). It is the one
migration that embeds a scoring formula in SQL; `0010` explicitly refuses to duplicate
tier logic in SQL (`crates/core-scoring/migrations/0010_active_days.sql#it does not re-derive the tier/recommendation flags in SQL`). The authoritative formulas are in
[scoring-and-feed.md](scoring-and-feed.md).

<a id="breadth-sets"></a>
## Tables: `ip_vantage` and `ip_sensor` (breadth sets, `0014_breadth_sets.sql`)

The two per-source sets `distinct_wan_count` and `distinct_sensor_count` are counted from.
Like `ip_score` they are projections of the ledger: no foreign key ties them to `ip_score`, and
the console's `delete_ip`, which removes a score row but keeps the ledger, leaves them in place,
so a later event from that address still counts its whole history.

| table | column | type | constraint | source |
|---|---|---|---|---|
| `ip_vantage` | `source_ip` | INET | NOT NULL; PK with `wan_ip` | `crates/core-scoring/migrations/0014_breadth_sets.sql#ip_vantage` |
| `ip_vantage` | `wan_ip` | INET | NOT NULL | `crates/core-scoring/migrations/0014_breadth_sets.sql#wan_ip` |
| `ip_vantage` | `saw_authenticated_tcp` | BOOLEAN | NOT NULL | `crates/core-scoring/migrations/0014_breadth_sets.sql#saw_authenticated_tcp` |
| `ip_sensor` | `source_ip` | INET | NOT NULL; PK with `sensor` | `crates/core-scoring/migrations/0014_breadth_sets.sql#ip_sensor` |
| `ip_sensor` | `sensor` | TEXT | NOT NULL | `crates/core-scoring/migrations/0014_breadth_sets.sql#sensor` |

`ip_vantage` has one row per source and non-null WAN address the source was seen on, and
`saw_authenticated_tcp` is true once any scored event on that WAN was authenticated TCP.
`ip_sensor` has one row per source and sensor. Each scored append folds its event into both
inside the append lock and reads them back by primary key
(`crates/core-scoring/src/repository/events.rs#fold_breadth_sets`); `distinct_wan_count`
applies the breadth rule (authenticated vantages only, one per /24 or /64) to the vantage rows,
and `distinct_sensor_count` is the sensor row count. Telemetry never writes either table:
`append_telemetry_event` does not touch them.

The migration creates both tables and fills them from the ledger with a `GROUP BY` over every
scored row (telemetry excluded), holding `SHARE` on `event` so no append slips between the read
and the commit ([schema-and-migrations](../development/schema-and-migrations.md#index-builds)).

The tables summarize the ledger as the append path wrote it. A row that reaches `event` any
other way, or a pruning job that deletes events (see [retention](../operations/retention.md#event-and-score-retention)),
leaves them out of step with it. To rebuild them from the ledger, empty both and run the
migration's two `INSERT ... SELECT` statements again with the daemon stopped.
`rebuild_projection` does not read them: it counts from the ledger rows, so a replay is an
independent check (`crates/core-scoring/src/repository/breadth_sets_tests.rs#breadth_sets_match_the_whole_history_aggregates_after_every_append`).

<a id="event-rollups"></a>
## Event roll-up (`0025_event_rollups.sql`)

Hourly counts of the ledger by listener, for the console's windowed panels (the dashboard's charts
and sensor split; the fleet pane's per-listener counts), which used to group every event in the
window on each load. Derived from the ledger like the breadth sets, never part of it; the append
path does not write it.

| table | grain | holds | kept |
|---|---|---|---|
| `event_hour_listener` | UTC hour, sensor, protocol, port (`''` when the sensor stamped none), collector (`''` when the event has no `metadata.collector`) | events, newest `observed_at` | 45 days |
| `event_rollup_cursor` | one row | the highest event id folded into the table | - |

`event_hour(ts)` is the UTC hour of a timestamp, independent of the session time zone
(`crates/core-scoring/migrations/0025_event_rollups.sql#event_hour`).

The console folds the events past the cursor into the table, and advances the cursor, in one
transaction (`crates/console/src/rollup.rs#refresh`), before the pages that read it. Appends hold
the global advisory lock until they commit, so ids commit in order and everything at or below the
cursor is final. A window is assembled from the roll-up rows for whole hours, the ledger's own
events for the partial hour at the window's start, and the ledger's own events past the cursor
(`crates/console/src/rollup.rs#listener_window_sql`), so a count is exact whether or not the
roll-up has caught up. If nothing refreshes it, the unfolded part grows and the page costs more,
bounded by the width of the window read by time, about four times what the old single-column
count cost (279 ms against 73 ms for the sensor split with the cursor 7 days behind, on 1.5M
events; 8.7 ms with it current): the statement carries the
cursor the page just read as a literal beside the cursor subquery, which tells the planner how much
of the ledger lies past it, so it reads the window by time when the cursor is far behind and the
id range when it is near. The subquery stays the authority, so the hint cannot change a count.
A refresh that fails is counted (`crates/console/src/rollup.rs#Health`); three in a row are named
in the dashboard's and the fleet pane's degraded banner and exported as
`propolis_console_rollup_refresh_failures`.

The migration fills the table from the ledger under a `SHARE` lock on `event`, as `0014` does (one
read of the heap: 1.7 s for 1,500,000 events). To rebuild it, empty the table and set the cursor
to 0: the next refresh folds the whole ledger back in batches, and until it has caught up the pages
read the unfolded part from the ledger. A refresh that finds the cursor ahead of the ledger's
newest id (ids were reset) discards the table and starts over. A job that deletes events leaves the
roll-up counting them until the affected hours age out of the table.

The dashboard's most-active panel groups by source address, which this table cannot answer. A
roll-up by hour and source address was built for it and removed: a day's (hour, source) rows are
about half as many as its events, and summing them took 275 ms where the ledger took 535 ms. The
panel is served from the last answer computed, at most 15 minutes old (counted from when its
computation started): a background task started with the console recomputes it at every
quarter-hour boundary and ten minutes after the previous attempt (two aggregates per quarter
hour, about 0.33% of one backend at the live 1.5 s), and a load that finds it more than 30
seconds old starts one more recomputation behind the request. The ten-minute trigger is what keeps
an idle console covered, since the age cap equals the quarter hour. A held answer older than 15
minutes, or more than one quarter hour behind, is not served: that load waits for the aggregate,
as does the first load after a start, so the first view is fast except on a cold start or after
the process was stopped or refreshes failed for longer than the cap
(`crates/console/src/read_state.rs#SwrCell`).

<a id="campaign-tables"></a>
## Campaign and indicator tables (`0015_campaigns.sql`, `0016_campaign_fingerprint.sql`)

Derived from the ledger by the campaign indexer, a bounded background job, never by the append
path; [campaigns](../operations/campaigns.md) explains the grouping rules. Like `ip_score` they
can be rebuilt: empty them, set `campaign_cursor.last_event_id` to 0, and the indexer works
through the ledger again. Migration 0016 adds `campaign_cursor.fingerprint_version` (existing
rows are version 1) and `rebuild_until`, with which the indexer rebuilds only the
command-sequence state when the fingerprint changes
(`crates/core-scoring/migrations/0016_campaign_fingerprint.sql#fingerprint_version`),
`campaign.min_shapes` and `max_shapes`, the fewest and most commands a command-sequence
campaign's runs held (`crates/core-scoring/migrations/0016_campaign_fingerprint.sql#min_shapes`),
and `campaign_session.payload`, the shapes folded into a run's key
(`crates/core-scoring/migrations/0016_campaign_fingerprint.sql#payload`).

| table | holds | key | source |
|---|---|---|---|
| `campaign_cursor` | the last event id indexed | single row | `crates/core-scoring/migrations/0015_campaigns.sql#campaign_cursor` |
| `campaign` | one row per campaign: `kind` (`sample`, `command_sequence`, `scanner`), `key`, `label`, `representative` (JSONB), `rep_event_id`, `first_seen`, `last_seen`, `member_count`, `sightings`, `self_propagating` | `id`; UNIQUE `(kind, key)` | `crates/core-scoring/migrations/0015_campaigns.sql#CREATE TABLE campaign (` |
| `campaign_member` | one row per campaign and source address: first and last seen, sightings, `uploaded` | `(campaign_id, source_ip)`; index on `source_ip` | `crates/core-scoring/migrations/0015_campaigns.sql#campaign_member` |
| `campaign_member_day` | the UTC days each member was seen | `(campaign_id, day, source_ip)` | `crates/core-scoring/migrations/0015_campaigns.sql#campaign_member_day` |
| `campaign_sensor` | sightings per sensor | `(campaign_id, sensor)` | `crates/core-scoring/migrations/0015_campaigns.sql#campaign_sensor` |
| `campaign_sample` | samples linked to a campaign | `(campaign_id, sha256)`; index on `sha256` | `crates/core-scoring/migrations/0015_campaigns.sql#campaign_sample` |
| `campaign_session` | indexer state: one shell session's current run (running digest, shape count, campaign once grouped) | `session_id` | `crates/core-scoring/migrations/0015_campaigns.sql#campaign_session` |
| `campaign_watermark` | indexer state: newest `observed_at` read per sensor | `sensor` | `crates/core-scoring/migrations/0015_campaigns.sql#campaign_watermark` |
| `campaign_scan_window` | indexer state: distinct sensors per source per window | `(source_ip, window_start)` | `crates/core-scoring/migrations/0015_campaigns.sql#campaign_scan_window` |
| `campaign_pending_fetch` | downloads waiting for a fetch outcome | `(url_hash, source_ip)` | `crates/core-scoring/migrations/0015_campaigns.sql#campaign_pending_fetch` |
| `ioc` | indicators: `kind`, `value`, `detail`, and either `artifact_sha256` or `event_id` with `source_ip` | `id`; partial UNIQUE `(artifact_sha256, kind, value)` and `(source_ip, kind, value)` | `crates/core-scoring/migrations/0015_campaigns.sql#ioc_artifact_uq` |
| `ioc_artifact_scan` | captured artifacts queued for indicator extraction, and the outcome | `sha256` | `crates/core-scoring/migrations/0015_campaigns.sql#ioc_artifact_scan` |

`ioc.kind` is one of `url`, `endpoint`, `ssh_key`, `rsa_key`, `password_hash`, `irc_server`,
`irc_channel`, `hosts_entry`, `persistence`, `proxy` and `credentials`. `ioc.value` is at most
256 characters and `ioc.detail` 128, both sanitized and stripped of URL user information and
`Authorization` values before they are written. A password hash is stored only as a marker
(`sha512-crypt sha256:<16 hex>`), never the crypt string (`crates/review/src/ioc.rs#password_hashes`),
and a `credentials` row names only how a credential was carried, never its value. The working-state tables are pruned two
days behind their sensor's clock (`crates/review/src/campaign/mod.rs#prune`).

<a id="attack-tag-tables"></a>
## ATT&CK tag tables (`0017_attack_tags.sql`)

Derived by the same indexer, in the same transaction as each batch; the rules are in
[attack-tagging](attack-tagging.md). They are emptied with the campaign tables in a full rebuild
(`campaign_attack_tag` goes with its campaign).

| table | holds | key | source |
|---|---|---|---|
| `attack_tag` | one row per source, session and rule: `technique_id`, the lowest `event_id` that satisfied the rule, the `matched` token (at most 256 characters), first and last seen, sightings; `session_id` is NULL for an event with none | `id`; partial UNIQUE `(source_ip, session_id, rule_id)` and `(source_ip, rule_id)` | `crates/core-scoring/migrations/0017_attack_tags.sql#attack_tag_session_uq` |
| `campaign_attack_tag` | a campaign's tags: one row per rule, with the lowest `event_id` or the `artifact_sha256` that was the evidence | `(campaign_id, technique_id, rule_id)` | `crates/core-scoring/migrations/0017_attack_tags.sql#campaign_attack_tag` |

`campaign_session.attack_pending` holds a shell run's tags (a JSON array of rule, event id and
matched token) until the run joins a campaign
(`crates/core-scoring/migrations/0017_attack_tags.sql#attack_pending`).

`attack_tag_source_idx (source_ip)` (`crates/core-scoring/migrations/0024_attack_tag_source_index.sql#attack_tag_source_idx`)
serves the address page's technique read (`crates/review/src/attack/mod.rs#SOURCE_TAGS_SQL`): the two
partial unique indexes both start with the address, but that read names no session condition, so
neither can answer it and it read the whole table.

<a id="shell-output-table"></a>
## Shell output table (`0018_shell_output.sql`, `0019_shell_output_retention.sql`)

What a fake shell answered to a command, kept once per distinct reply. A `honeypot_command_exec`
event refers to its reply by `metadata.output_sha256`, which intake writes into the event before
the hash chain covers it (with `output_len`, and `output_truncated` when the sensor cut the text);
the ledger never holds the text. Intake stores the text before it appends the events that name it
(`crates/core-scoring/src/repository/shell_output.rs#store_outputs`).

| table | holds | key | source |
|---|---|---|---|
| `shell_output` | `text` (at most 4096 bytes, attacker-influenced, shown escaped) under its `sha256` (lowercase hex of the text), `first_seen`, and `last_stored` (0019) | `sha256`; a reply stored again keeps its text and `first_seen`, and has `last_stored` refreshed at most once an hour | `crates/core-scoring/migrations/0018_shell_output.sql#shell_output`, `crates/core-scoring/migrations/0019_shell_output_retention.sql#last_stored` |

Migration 0019 also adds the partial index `event_output_sha256_idx` on
`metadata ->> 'output_sha256'`, which is how the orphan pass asks whether any event names a reply
without scanning the ledger
(`crates/core-scoring/migrations/0019_shell_output_retention.sql#event_output_sha256_idx`).

There is no backfill: commands recorded before the migration, and those whose line was left waiting
for input, name no reply. The table grows with the number of distinct replies, not with sessions;
the daemon deletes replies no event names after 24 hours ([retention](../operations/retention.md#stored-shell-replies)).

## Table: `sample_analysis` (`0009_sample_analysis.sql`)

VirusTotal-style verdict per captured sample, keyed by SHA-256; links to a
[SampleRef](events-and-signals.md#sampleref). PK `sha256`.

| column | type | default |
|---|---|---|
| `sha256` | TEXT | PRIMARY KEY |
| `detected` | INTEGER | NOT NULL |
| `total` | INTEGER | NOT NULL |
| `vt_link` | TEXT | NOT NULL DEFAULT `''` |
| `source_sensor` | TEXT | NOT NULL DEFAULT `''` |
| `analyzed_at` | TIMESTAMPTZ | NOT NULL DEFAULT `now()` |

`detected` / `total` are the engine-hit counts.

## review crate tables

### `review_queue` (`review/migrations/0001_review_queue.sql`)

PK `source_ip INET`. Snapshots the score and categories at surface time.

| column | type | default |
|---|---|---|
| `source_ip` | INET | PRIMARY KEY |
| `state` | review_state_enum | NOT NULL DEFAULT `'pending'` |
| `score_at_surface` | NUMERIC(10,3) | NOT NULL |
| `categories_at_surface` | JSONB | NOT NULL |
| `surfaced_at` | TIMESTAMPTZ | NOT NULL DEFAULT `now()` |
| `decided_at` | TIMESTAMPTZ | nullable |
| `notes` | TEXT | nullable |

### `vendor_submission` (`0002_vendor_submission.sql`)

PK `id BIGSERIAL`. The `UNIQUE idempotency_key` dedupes retries.

| column | type | default |
|---|---|---|
| `id` | BIGSERIAL | PRIMARY KEY |
| `source_ip` | INET | NOT NULL |
| `vendor` | TEXT | NOT NULL |
| `idempotency_key` | TEXT | NOT NULL UNIQUE |
| `categories` | TEXT[] | NOT NULL |
| `comment` | TEXT | NOT NULL |
| `submitted_at` | TIMESTAMPTZ | NOT NULL DEFAULT `now()` |
| `response_status` | INTEGER | nullable |
| `response_body` | TEXT | nullable |
| `success` | BOOLEAN | NOT NULL DEFAULT FALSE |
| `earned_at` | TIMESTAMPTZ | nullable (`0010`) |

Index: `idx_vendor_submission_ip_vendor (source_ip, vendor, submitted_at DESC)`.

`earned_at` (`0010_vendor_submission_earned_at.sql`) is the address's earned time
(`IpScore::tier_earned_at`, the later of its two tier clocks) as stored when an accepted report
was sent: what that report covered. The vendor gate holds the next report to that vendor until
the stored earned time is later than it (`crates/review/src/gatekeeper.rs#check_with`). Both are
event timestamps, the sensor's clock; `submitted_at` is the node's clock, and comparing across the
two let a sensor running a little fast get one burst reported after every cooldown. NULL on a row
that was not accepted and on every row written before `0010`; for those the gate compares with
`submitted_at`.

### `fetch_attempt` (`0003_fetch_attempt.sql`)

PK `url_hash BYTEA` = `sha256(normalized url)`. Records attempts to fetch attacker-cited
payload URLs.

| column | type | notes |
|---|---|---|
| `url_hash` | BYTEA | PRIMARY KEY = sha256(normalized url) |
| `url` | TEXT | NOT NULL |
| `host` | TEXT | NOT NULL |
| `scheme` | TEXT | NOT NULL |
| `pinned_ip` | TEXT | IP actually dialed (IOC) |
| `port` | INTEGER | |
| `source_ip` | INET | attacker src from the event |
| `parent_hash` | BYTEA | NULL, or the script this URL was extracted from (recursion) |
| `depth` | INTEGER | NOT NULL DEFAULT 0 |
| `status` | TEXT | NOT NULL; free TEXT, not an enum (see below) |
| `reject_reason` | TEXT | guard reason when `status='rejected'` |
| `sha256` | BYTEA | NULL unless the body was captured |
| `bytes` | INTEGER | |
| `content_type` | TEXT | server-declared; recorded, never trusted |
| `attempts` | INTEGER | NOT NULL DEFAULT 0 |
| `next_attempt` | TIMESTAMPTZ | backoff schedule |
| `first_seen` | TIMESTAMPTZ | NOT NULL DEFAULT `now()` |
| `last_attempt` | TIMESTAMPTZ | NOT NULL |
| `claim_expires` | TIMESTAMPTZ | NULL = unclaimed; set when a fetch cycle claims the row, cleared when its outcome is recorded (`0006`) |
| `transport_auth` | TEXT | NOT NULL DEFAULT `'unknown'`; CHECK in `verified`, `unverified`, `plaintext`, `unknown`: how the captured body's transport was authenticated over every hop, `unknown` when no body was captured or the row predates `0007` ([meanings](../security/malware-custody.md#transport-authentication-of-fetched-samples)) |
| `tls_verify_error` | TEXT | the first certificate-validation error; CHECK: non-NULL exactly when `transport_auth = 'unverified'` (`0007`) |

Indexes: `(host, last_attempt)`, `(status, next_attempt)`, `(first_seen DESC)` (`0005`),
and a partial `(host, claim_expires) WHERE claim_expires IS NOT NULL` (`0006`).

### `fetch_daily_usage` (`0006_fetch_coordination.sql`)

One row per UTC day: `day DATE` PRIMARY KEY, `used INTEGER NOT NULL DEFAULT 0 CHECK
(used >= 0)`. The fetcher's daily cap is charged here when rows are claimed, shared by
every node on the database. See
[rate limits and budgets](rate-limits-and-budgets.md#per-cycle-and-per-host).

### `fetch_event_cursor` (`0008_fetch_event_cursor.sql`)

A single row (`singleton BOOLEAN PRIMARY KEY CHECK (singleton)`) holding `last_event_id
BIGINT NOT NULL DEFAULT 0 CHECK (last_event_id >= 0)`: the highest `event.id` the fetcher's
event sync has decided. The sync reads `honeypot_file_download` events with `id` above it, in
chunks of 5,000 under a row lock on this row (so nodes sharing the database do not repeat each
other's work), inserts a pending `fetch_attempt` row for each fetchable URL, and moves the
watermark past the chunk. An event whose URL the fetcher cannot dispatch gets no row and is
not read again.

`status` is a free TEXT column, **not** an enum or CHECK. The documented value set -
`pending`, `success`, `dead`, `rejected`, `too_big`, `timeout`, `empty` - lives only
in a SQL comment (`crates/review/migrations/0003_fetch_attempt.sql#pending|success|dead|rejected|too_big|timeout|empty`); the actual values written are set by review-crate code.
`transport_auth` is the exception on this table: its value set, and its pairing with
`tls_verify_error`, are enforced by CHECK constraints (`0007`).

### `volume_review` (`0009_volume_review.sql`)

PK `source_ip INET`. One row per volume candidate: an address the connection-volume rule would
list in the retention feeds, and the operator's decision on it. Separate from `review_queue`
because the vendor submission runner reports every approved `review_queue` row, and an approval
here publishes the address without reporting it
([rules](scoring-and-feed.md#volume-review), `crates/review/src/volume.rs#VolumeQueue`).

| column | type | default |
|---|---|---|
| `source_ip` | INET | PRIMARY KEY |
| `state` | review_state_enum | NOT NULL DEFAULT `'pending'` |
| `established_events_at_surface` | INTEGER | NOT NULL |
| `surfaced_at` | TIMESTAMPTZ | NOT NULL DEFAULT `now()` |
| `decided_at` | TIMESTAMPTZ | nullable |
| `notes` | TEXT | nullable |

Only `pending`, `approved` and `rejected` are written; nothing sets `snoozed` here.
`established_events_at_surface` is `ip_score.established_event_count` when the row was
inserted. The feed builder publishes a volume listing only for an `approved` row (or an
`approved` `review_queue` row) unless `PROPOLIS_FEED_VOLUME_AUTO_PUBLISH=true`.

## fleet crate tables

### `sensor_stats` (`fleet/migrations/0002_sensor_stats.sql`)

PK `sensor TEXT`, `CHECK (sensor <> '' AND length(sensor) <= 64)`. One row per reporting
sensor: the latest `sensor_stats` line it wrote (capture hand-off counters, capture-memory
budget, uptime, `final`), replaced by each newer line and never by an older one
(`crates/fleet/src/stats.rs#upsert`). Intake is the only writer, `/metrics` the only reader
([health and observability](../operations/health-and-observability.md#sensor-stats)).

The key is the bare sensor name (`ssh`) for a line read from a log bound to that sensor, which is
every row on a single host under the shipped labels. For a line read from a log bound to no
sensor (on a control plane, a collector's spool) it is the log's label and the sensor,
`<label>/<sensor>` (`collector-01/ssh`), so the same sensor on two collectors, and on the control
plane itself, is three rows, as long as no spool's `PROPOLIS_SENSOR_LOGS` entry is named after a
sensor or a `cred-*` label: such an entry binds the spool to that sensor, whose rows are then
stored under the bare name, the control plane's own (`config-check` fails it as
`spool-label-sensor`). A label longer than 31 bytes, which would not fit 64 characters beside `/`
and the longest sensor name the key takes (32 bytes), is cut to at most its first 14 bytes, on
a character boundary, and followed
by `~` and a 16-digit hash of the whole label (`crates/fleet/src/stats.rs#collector_key`). The
decision and the cut depend on the label alone, so every sensor of one collector has the same
label part. A sensor name never contains `/`, so the reader splits a key at its last `/`
(`crates/fleet/src/stats.rs#split_key`). Nothing deletes a row; removing a gone collector's rows
is a hand step ([sensor stats](../operations/health-and-observability.md#sensor-stats)).

## Server settings that make a stall attributable

When the daemon stalls (unrelated trivial statements all finishing within a fraction of a
millisecond of each other, seconds late), the first question is whether the database or the
daemon's own runtime held things up. The statement-duration, lock-wait and autovacuum logs are off by
default (checkpoint logging is on by default from PostgreSQL 15). Set these five in `postgresql.conf` (on Debian `/etc/postgresql/<version>/main/postgresql.conf`):

```
log_min_duration_statement = 500ms
log_lock_waits = on
log_checkpoints = on
log_autovacuum_min_duration = 1s
log_parameter_max_length = 0
```

| Setting | What it makes visible |
|---|---|
| `log_min_duration_statement = 500ms` | Every statement the server itself ran for 500 ms or longer, with its text. A stall where this logs nothing is not the database. Server-side time excludes pool wait and a blocked client runtime, which is the point. |
| `log_lock_waits = on` | A session that waited on a lock longer than `deadlock_timeout` (1 s by default), and who held it. |
| `log_checkpoints = on` | Each checkpoint's start, the buffers written, and the write, sync and total times. |
| `log_autovacuum_min_duration = 1s` | Each autovacuum or autoanalyze run that took 1 s or longer, with the table and what it did. |
| `log_parameter_max_length = 0` | Nothing extra: it keeps the bind parameters of a logged statement out of the log (see below). Needs PostgreSQL 13 or later. |

`log_min_duration_statement` logs a slow statement's bind parameters too (`log_parameter_max_length`
defaults to unlimited), and in this database those can be captured attacker credentials or console
data, which then reach any log you stream, `propolis-watch --journal` included. Add
`log_parameter_max_length = 0` (the fifth line above) to log the statement text without its parameters; leave it out only
if you need the values to diagnose a statement and accept that trade-off.

All five apply on a reload (`sudo systemctl reload postgresql@<version>-main`, or `SELECT
pg_reload_conf();`), no restart (`pg_settings.context` is `sighup` or `superuser` for each, read on PostgreSQL 18.6); confirm with `SHOW log_min_duration_statement;`. They log only
slow or rare events, so the volume is small.

Where the lines land depends on the packaging. Debian's default writes the server log to
`/var/log/postgresql/postgresql-<version>-main.log`, not the journal, so
`propolis-watch --journal` (which follows the `postgresql*` units alongside `propolis` and
`sensor-*`; see [live watch](../operations/live-watch.md#journal-access-opt-in)) shows them only
when the server logs to the journal: `log_destination = 'syslog'` sends them through journald's
syslog socket, attributed to the server's unit by the sender's cgroup [unverified on a Debian
host; check with `journalctl -u 'postgresql*' -n 20`]. Without that, read the log file next to
the watch stream and compare timestamps.

## Migration change map

**core-scoring** (`crates/core-scoring/migrations/`):

| migration | adds |
|---|---|
| `0001` | all 5 enum types (protocol / category / feed_tier / signal_type / review_state) |
| `0002` | `event` table + `source_ip` and `observed_at` indexes |
| `0003` | `ip_score` table |
| `0004` | hardens `event`: DELETE rogue rows, add 4 CHECK constraints, REVOKE UPDATE/DELETE/TRUNCATE from `propolis` role (prod only) |
| `0005` | `enforce_chain_linkage()` BEFORE INSERT trigger on `event` |
| `0006` | data backfill after relaxing the eligibility gate (drops `distinct_categories>=2`); recomputes flags |
| `0007` | `event.session_id UUID` + index `(source_ip, session_id)` |
| `0008` | `ip_score.delisted BOOLEAN DEFAULT false` |
| `0009` | `sample_analysis` table |
| `0010` | `ip_score.active_days INTEGER DEFAULT 1` + `last_active_day DATE`; backfills day counts |
| `0011` | `ip_score.established_event_count INTEGER DEFAULT 0`; backfills TCP-only counts |
| `0012` | `signal_type_enum` value `honeypot_session_end` (unscored interaction telemetry) |
| `0013` | index `event_dedup_idx (source_ip, signal_type, observed_at)` for the append path's dedup read; built inside the migration transaction, so writes to `event` wait for the build ([schema-and-migrations](../development/schema-and-migrations.md#index-builds)) |
| `0014` | tables `ip_vantage (source_ip, wan_ip, saw_authenticated_tcp)` and `ip_sensor (source_ip, sensor)`, the [breadth sets](#breadth-sets) the append path counts from; backfilled from the ledger under a `SHARE` lock on `event` |
| `0015` | the [campaign and indicator tables](#campaign-tables) and the indexer's cursor (starting at 0, no backfill: the indexer reads the ledger in batches after startup) |
| `0016` | `campaign_cursor.fingerprint_version` and `rebuild_until`, `campaign.min_shapes` and `max_shapes`, `campaign_session.payload` (see [campaign tables](#campaign-tables)); no data is rewritten, the indexer rebuilds the command-sequence campaigns itself on its next batch |
| `0017` | the [ATT&CK tag tables](#attack-tag-tables) `attack_tag` and `campaign_attack_tag`, and `campaign_session.attack_pending`; no backfill |
| `0018` | the [shell output table](#shell-output-table) `shell_output`; no backfill |
| `0019` | `shell_output.last_stored` and the partial index `event_output_sha256_idx` on `event` (built inside the migration transaction like `0013`, so writes to `event` wait for the build; no event carries a reply yet when it runs) |
| `0020` | index `event_source_category_observed_idx (source_ip, category, observed_at DESC)`, which serves the submission runner's newest-event-per-category lookup; built inside the migration transaction like `0013`, so writes to `event` wait for the build |
| `0021` | function `ip_score_order_key` and index `ip_score_order_idx` on `ip_score`, which serve the console's score ordering (top attacker, Attackers table) without scoring every address |
| `0022` | index `event_listener_idx (sensor, protocol, port, observed_at)`, which serves the search form's sensor menu without reading the ledger (the fleet pane's newest event per listener used to use it too, until `0029`); built inside the migration transaction like `0013`, so writes to `event` wait for the build |
| `0023` | partial indexes `event_upload_observed_idx` (uploads, by time) and `event_sample_sha_idx` (events that name a captured sample, by digest and address), which serve the fleet capture panel, the Samples page and an address page's malware panel without reading the ledger; built inside the migration transaction like `0013` |
| `0024` | index `attack_tag_source_idx (source_ip)`, which serves the address page's technique read |
| `0025` | the [event roll-up](#event-rollups): function `event_hour`, tables `event_hour_listener` and `event_rollup_cursor`, backfilled from the ledger under a `SHARE` lock on `event` |
| `0026` | index `event_signal_observed_idx (signal_type, observed_at)`, which serves the search page's signal-type menu and filter without reading the ledger; built inside the migration transaction like `0013` |
| `0027` | `ip_score.established_last_seen`, `aggressive_earned_at` and `standard_earned_at` (nullable `TIMESTAMPTZ`); backfills `established_last_seen` from the ledger's TCP rows, clears `eligible` and `recommended_*` on rows with fewer than two established events, seeds the earned times for rows the feed lists today; partial index `event_dedup_tcp_idx (source_ip, signal_type, observed_at) WHERE protocol = 'tcp'` for the dedup read and the feed's signal list, built inside the migration transaction like `0013` |
| `0028` | partial index `event_source_category_tcp_idx (source_ip, category, observed_at DESC) WHERE protocol = 'tcp'` for the vendor report's label lookup, built inside the migration transaction like `0013` |
| `0029` | rebuilds `event_hour_listener` with the collector (`metadata.collector`, `''` for none) in its key, backfilled from the ledger under a `SHARE` lock on `event`; the fleet pane's per-collector "Last event" and "24h" read it (`crates/core-scoring/migrations/0029_event_rollup_collector.sql#collector`) |

**review** (`crates/review/migrations/`):

| migration | adds |
|---|---|
| `0001` | `review_queue` (uses core-scoring's `review_state_enum`) |
| `0002` | `vendor_submission` + index |
| `0003` | `fetch_attempt` + 2 indexes |
| `0004` | data backfill of `fetch_attempt.source_ip` (NULL before the `host()` read fix) |
| `0005` | `fetch_attempt (first_seen DESC)` index for newest-first selection |
| `0006` | `fetch_attempt.claim_expires` + partial index; `fetch_daily_usage` table |
| `0007` | `fetch_attempt.transport_auth` (existing rows `'unknown'`) + `tls_verify_error`, with their CHECK constraints |
| `0008` | `fetch_event_cursor` (one row, starts at 0: the first sync walks the existing ledger once) |
| `0009` | `volume_review` (uses core-scoring's `review_state_enum`; starts empty, so no volume listing is published after this migration until an operator approves it) |
| `0010` | `vendor_submission.earned_at` (nullable `TIMESTAMPTZ`, one `ADD COLUMN`, no backfill): the earned time an accepted report covered, which the vendor gate compares with |

**fleet** (`crates/fleet/migrations/`, tracked in `_sqlx_migrations_fleet`):

| migration | adds |
|---|---|
| `0001` | `listener_probe` + `(sensor, attempted_at DESC)` index |
| `0002` | `sensor_stats`: the latest `sensor_stats` line per sensor, or per collector and sensor on a control plane (capture counters and budget), outside the ledger |

Migration workflow and conventions: [../development/schema-and-migrations.md](../development/schema-and-migrations.md).
