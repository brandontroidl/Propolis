<!--
title: SQLite datastore migration design
audience: maintainer
status: planned
owner: maintainer
applies-to: 0.4.0 (untagged; latest tag v0.1.0)
last-verified: 2026-11-12
-->

# SQLite datastore migration design

**Status: [planned]. Nothing on this page is implemented.** Propolis stores everything in
PostgreSQL today ([storage](./storage.md), [decision 1](./decisions.md)). This page is the
proposal to replace it with an embedded SQLite file, written for approval before any code
changes. It records what maps cleanly, what guarantees change, what is lost, and the order
of work.

## Summary

- **Feasible, and a good fit for the primary deployment.** On a single node only one
  process, the unified `propolis` daemon, talks to the database. Sensors never do; they
  write NDJSON logs. An embedded file suits that shape and removes a server, a network
  credential and a package dependency from every install.
- **Three things need a decision** before work starts (see [Decisions needed](#decisions-needed)):
  the multi-node cluster model cannot survive, the ledger's database-role protection has no
  SQLite equivalent, and the choice of driver.
- **It is a rewrite of the data layer, not a port.** 105 Rust files name the Postgres pool
  type, about 600 query call sites exist, 36 migrations and 495 database tests. Roughly a
  third of the SQL uses features SQLite does not have (arrays, `INET`, enum types,
  `LATERAL`, `DISTINCT ON`, intervals, advisory locks).
- **Existing ledgers can be carried over with their hash chain intact**, and the migration
  tool can prove it by re-verifying the chain from the SQLite rows.

## Feasibility checks already run

Two risks were tested before writing this page, so the design does not rest on them:

| Question | Result |
|---|---|
| Does the vendored tree build with the SQLite driver offline? | Yes. `vendor/sqlx-sqlite` 0.9.0 and `vendor/libsqlite3-sys` (bundled SQLite 3.51.3 source) are already vendored; adding the `sqlite` feature to one crate and running `cargo check --offline` succeeded with no lockfile or vendor change. No new dependency is needed. |
| Can SQLite enforce the hash chain at the database layer, including inside a multi-row insert? | Yes. A `BEFORE INSERT` trigger comparing `NEW.prev_hash` to the current head accepted a correctly chained three-row `INSERT`, and rejected a fork, a wrong link in the middle of a batch, and a `NULL` `prev_hash` on a non-empty ledger. `BEFORE UPDATE` and `BEFORE DELETE` triggers that `RAISE(ABORT)` rejected both. |

Not yet measured: append throughput (see [Performance](#performance)).

## What changes, by area

### Processes and deployment models

| Model | Today | With SQLite |
|---|---|---|
| Single node (primary) | daemon -> PostgreSQL over TCP or a Unix socket | daemon opens `/var/lib/propolis/db/propolis.sqlite`. Works. |
| Split deployment (collector + control plane) | collector holds no database credential | unchanged; the collector never touched the database |
| Standalone `intake` / `review` / `feed` / `console` binaries (development only) | each connects on its own | work on one host: WAL mode allows several processes on one file, one writer at a time |
| **Multi-node cluster sharing one database** | supported ([deployment models](../operations/deployment-models.md)) | **removed.** SQLite has no network protocol and must not be opened over NFS. |

Dropping the cluster model also removes the code that exists only for it: the fetcher's
cross-node claim leases, the shared daily budget row lock, and the two-pool tests that
prove them can be simplified to single-process forms.

### Ledger integrity

The hash chain itself does not change. `crates/core-scoring/src/hashing.rs#canonical_bytes`
is database-independent, and the golden vector stays valid.

| Control | Today | With SQLite | Net |
|---|---|---|---|
| Hash chain (tamper-evidence) | computed in Rust | same | unchanged |
| Chain linkage at the DB layer | PL/pgSQL `enforce_chain_linkage` trigger | SQLite `BEFORE INSERT` trigger (tested above) | unchanged |
| `CHECK` constraints on `event` | present | same, in the table definition | unchanged |
| No `UPDATE`/`DELETE` on `event` | `REVOKE UPDATE, DELETE, TRUNCATE` from the `propolis` role in `crates/core-scoring/migrations/0004_harden_event_table.sql` | `BEFORE UPDATE` / `BEFORE DELETE` triggers that abort | **different, see below** |
| Database credential | password in `/etc/propolis/propolis.env` | none; file mode `0600` owned by `propolis` | smaller secret surface |

The honest comparison for the append-only control:

- **Today** the daemon's role cannot issue `UPDATE` or `DELETE` on `event`. That stops a
  bug, an SQL injection, or casual direct SQL. It does not stop an attacker with full
  control of the daemon: the daemon's role runs the migrations at startup, so it owns the
  table, and a table owner can grant the privilege back [inferred from
  `deploy/propolis.env.example#DATABASE_URL` naming the one role that both migrates and
  serves].
- **With SQLite** the triggers stop the same bug and injection class. An attacker with full
  control of the daemon can drop the trigger, or rewrite the file, which is the same
  outcome by a shorter path.
- **What is actually lost** is the separation between the daemon and the database
  superuser. Today a compromised daemon cannot destroy the PostgreSQL data directory;
  with SQLite the daemon's user owns the file.

In both designs the real defence against a rewritten ledger is the hash chain plus a copy
of the chain head held somewhere the daemon cannot reach. This migration should therefore
ship with off-host chain-head anchoring in the backup (the backup already runs as a
separate root unit) so a rewritten ledger is detectable from the backup history.

A stronger option, not recommended for the first cut: a separate ledger file owned by a
second OS user, written only by a small appender process, with the daemon holding
read-only access. That restores a privilege boundary stronger than today's, but `ip_score`
is updated in the same transaction as the append, and a transaction across two SQLite
files is not atomic on crash in WAL mode. It needs its own design.

### Concurrency

| Mechanism | Today | With SQLite |
|---|---|---|
| Serialized append | `pg_advisory_xact_lock` inside a `READ COMMITTED` transaction (`crates/core-scoring/src/repository/events.rs#append_event`, `crates/core-scoring/src/repository/batch.rs#append_events`) | `BEGIN IMMEDIATE`. SQLite allows one writer per file, so the write lock is the critical section. |
| Fair queue of writers | in-process gate (`crates/core-scoring/src/repository/append_gate.rs`) | kept. SQLite's busy handler is not fair, so the gate still orders writers. |
| Console delist/relist/delete | same advisory lock (`crates/core-scoring/src/repository/events.rs#begin_exclusive`) | same write lock, no special case |
| "Skip if another node is already doing it" | `pg_try_advisory_xact_lock` in `crates/review/src/campaign/mod.rs` and `crates/console/src/rollup.rs` | an in-process `try_lock` |
| Fetcher claims | `FOR UPDATE SKIP LOCKED` plus leases in `crates/review/src/fetcher/store.rs` | a plain claim inside one write transaction; no other writer can interleave |

One behaviour changes for the worse and must be designed around: **every write in the
system now waits on the one write lock**, not only ledger appends. Today a retention
delete, a rollup refresh or a review update runs beside intake. With SQLite each of them
pauses intake for its duration. The rule becomes: no write transaction may be long. Bulk
deletes and rollup rebuilds must run in bounded batches, and each needs a test that bounds
its lock hold time.

Readers are unaffected: in WAL mode the console and feed read while intake writes. A
long-running read does hold back WAL checkpointing, so the WAL file size needs an
operational alert alongside the existing capacity condition.

Connection layout: one write connection and a small read-only pool, replacing the single
ten-connection pool (`db_max_connections`).

### SQL and type mapping

Counts are occurrences in `crates/` including tests.

| PostgreSQL feature | Use | SQLite replacement | Difficulty |
|---|---|---|---|
| `INET` columns, `host()`, `::inet` casts | 19 columns; about 300 casts | `TEXT` holding the canonical form Rust's `IpAddr` prints. No query uses subnet containment, so nothing else is needed. | mechanical |
| Enum types (5) | `signal_type_enum`, `protocol_enum`, `category_enum`, `feed_tier_enum`, `review_state_enum` | `TEXT` with a `CHECK (... IN (...))` list; Rust enums encode as text | mechanical |
| `JSONB`, `->`, `->>` | 11 columns | `TEXT` JSON with the built-in JSON functions; `->` and `->>` exist. One `@>` containment query is rewritten. | mechanical |
| `BYTEA`, `encode`/`decode` | hashes | `BLOB`, `hex()`/`unhex()` | mechanical |
| `BIGSERIAL` | `event.id` and others | `INTEGER PRIMARY KEY AUTOINCREMENT` (never reuses an id, which the chain order and `fetch_event_cursor` rely on) | mechanical |
| `ON CONFLICT`, `RETURNING`, `WITH RECURSIVE`, `FILTER (...)`, partial indexes | throughout | supported as written | none |
| `string_agg`, `bool_or`, `GREATEST`/`LEAST`, `ILIKE` | about 50 | `group_concat`, `max`, scalar `max`/`min`, `LIKE` | mechanical |
| `NUMERIC` / `rust_decimal` | `confidence`, scores | **no exact decimal type and no driver support.** Store as `TEXT` (exact) or scaled integers. See the risk below. | careful |
| `TIMESTAMPTZ`, `now()`, `interval '...'`, `make_interval`, `date_trunc`, `AT TIME ZONE` | 44 columns; about 250 expressions | store UTC text at microsecond precision; compute every cutoff in Rust and bind it; `strftime` for hour/day buckets | broad |
| Arrays: `= ANY($1)`, `UNNEST` bulk inserts, `text[]`/`inet[]` binds | about 70 | bind one JSON array and read it with `json_each`, or build multi-row `VALUES` | broad; the batch append is built on `UNNEST` |
| `DISTINCT ON`, `LATERAL` | 9 and 6 | window functions or correlated subqueries. The feed builder's `LATERAL` probe (`crates/feed/src/builder.rs`) was written for the Postgres planner and needs re-tuning. | per query |
| `generate_series` | 31 | recursive CTE | mechanical |
| `pg_class.reltuples`, `pg_total_relation_size`, `pg_database_size` | console row counts and metrics (`crates/console/src/routes/rowcount.rs`, `crates/console/src/routes/metrics.rs`), capacity alert (`crates/propolis/src/ops_alert/conditions/capacity.rs#pg_database_size`) | file and WAL size from the filesystem; `max(id)` for append-only tables, a maintained counter where rows are deleted | per site |
| PL/pgSQL functions, `DO $$` blocks | 12 files | SQLite triggers; one-off backfills move into the migration tool | per site |

**Hash-compatibility risk.** `canonical_bytes` hashes `confidence.to_string()` and
`observed_at.to_rfc3339()`. `NUMERIC(4,3)` returns a decimal with three places, and
`TIMESTAMPTZ` returns microseconds. If the SQLite column returns `0.9` where Postgres
returned `0.900`, or drops sub-second digits, every recomputed hash differs and chain
verification fails. The storage format for these two columns is chosen by one test:
read a row back and get byte-identical `canonical_bytes`. The data migration re-verifies
the whole chain for the same reason.

### Schema and migrations

The 36 PostgreSQL migrations are not translated one by one. They describe a history
SQLite never had and use `ALTER TABLE ... ADD CONSTRAINT`, which SQLite lacks. Instead:

- one **baseline** migration per owning crate (`core-scoring`, `review`, `fleet`) creating
  the current shape, with the triggers and `CHECK` constraints in the table definitions;
- the applied-once, never-edited rule continues from that baseline;
- fleet keeps a separate bookkeeping table as it does today.

### Operations

| Area | Today | With SQLite |
|---|---|---|
| Install | operator provisions PostgreSQL 15+, a role and a database | nothing; `provision.sh` creates `/var/lib/propolis/db` (`0700`, `propolis`) |
| Config | `DATABASE_URL` (a secret) | `PROPOLIS_DB_PATH` with a default; not a secret |
| Unit | `After=postgresql.service`, `AF_UNIX` allowed for the socket | both removed; one more `ReadWritePaths=` entry |
| Backup | `pg_dump --format=custom` through `propolis pg-exec` (`deploy/backup.sh`) | `VACUUM INTO` a snapshot file through a new `propolis db backup` subcommand; consistent while the daemon runs |
| Restore, rollback | `pg_restore` | stop the daemon, replace the file |
| Upgrade safety | dump before migrate | copy the file before migrate; rollback is a file swap |
| Ad hoc queries | `psql` | `sqlite3` CLI, opened read-only |
| Tests and CI | a pinned `postgres:18` service container | none; `sqlx::test` creates a file per test |

`crates/propolis/src/pg_exec.rs`, the PostgreSQL client-tool paths in the backup unit's
`ExecPaths=`, and the `pg_wrapper` allowance go away.

### Moving an existing ledger

A one-shot `propolis migrate-to-sqlite` subcommand:

1. refuses to run unless the daemon is stopped and the target file does not exist;
2. copies every table in primary-key order, preserving `event.id`, `prev_hash` and `hash`
   exactly (the chain trigger checks each row as it lands);
3. recomputes the full chain from the SQLite rows and compares the head with PostgreSQL's;
4. compares row counts per table and rebuilds `ip_score` from the ledger for a sample of
   sources, comparing with the copied rows;
5. leaves PostgreSQL untouched, so going back is a config change until the operator drops it.

This tool is the only reason the Postgres driver stays in the tree for one release.

## Performance

Measured today on PostgreSQL: 11,000 to 15,000 events a second in batches of 500 to 2000
([storage](./storage.md)). SQLite's single-writer batch insert in WAL mode with
`synchronous = NORMAL` has no network round trips, so it is expected to be in the same
range or better, but this is **not measured**. Step 2 of the plan ports
`crates/intake/examples/append_bench.rs` first and stops the project if a batch of 1000
cannot match the current figure on the 1M-row ledger. Ledger size is not a concern: the
7.5M-row, 3.9 GB test ledger is well inside SQLite's range.

`synchronous = NORMAL` in WAL mode can lose the last committed transactions on power loss
(never corrupts). Intake re-reads from its persisted cursor, so the cursor and the batch it
covers must commit in the same transaction for that to be safe. That is to be confirmed in
step 2; otherwise `synchronous = FULL` is used and measured.

## Decisions needed

| # | Decision | Recommendation |
|---|---|---|
| 1 | Drop the multi-node cluster model? | **Yes**, if no deployment uses it. It is the one capability with no SQLite path. If one does, this migration should not go ahead. |
| 2 | Accept triggers plus off-host chain anchoring as the ledger protection? | **Yes** for the first cut; treat the two-user ledger file as a follow-up. |
| 3 | Driver: `sqlx` SQLite feature, or `rusqlite` as `propolis-guardian` uses? | **`sqlx`.** Already vendored, keeps the async pool, the migrator and all 495 `sqlx::test` tests' structure. `rusqlite` would mean wrapping every call in a blocking task. |
| 4 | Keep PostgreSQL as a selectable backend? | **No.** The SQL diverges too far for one query set to serve both; it would double the data layer permanently. |

## Order of work

Each step ends with the workspace gate (`cargo fmt --check`, `cargo clippy -- -D warnings`,
`cargo test`) green for the crates it has reached.

1. **Seam** (on PostgreSQL, no behaviour change): one `Db` handle and transaction alias in
   `core-scoring`, used everywhere `PgPool` is named today. Mergeable on its own.
2. **Core ledger**: SQLite baseline for `core-scoring`, the append path, the hash
   round-trip test, `batch_equivalence`, and the throughput benchmark. **Go/no-go point.**
3. **Everything downstream**, in dependency order: `fleet`, `feed`, `review`, `intake`, `console`,
   then the `propolis` daemon and its alert conditions. The workspace compiles as a whole
   only at the end of this step, so it lives on one branch.
4. **Migration tool** and its test against a seeded PostgreSQL ledger.
5. **Deploy**: units, `provision.sh`, backup/restore/rollback/upgrade scripts,
   `config-check.sh`, the restore rehearsal test.
6. **Documentation**: storage, decisions 1 and 2, the security and operations pages, the
   database reference, `INSTALL.md`, the claim-to-source ledger.
7. **Remove PostgreSQL** one release after step 4 ships.

Steps 2 and 3 are the bulk: about 600 query sites and 495 tests.

## Related

- [Storage and database model](./storage.md) - the current design this replaces.
- [Architecture decisions](./decisions.md) - decisions 1 and 2 would be rewritten.
- [Filesystem and database protections](../security/filesystem-and-db-protections.md) - the current privilege model.
- [Deployment models](../operations/deployment-models.md) - the multi-node model that would be removed.
