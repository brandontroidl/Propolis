//! The submission runner: one poll pass over `review_queue`'s Approved
//! entries, submitting each to every configured, gate-passing vendor. See
//! `internal/design/04-review-gatekeeper-reporting.md` ("The gatekeeper",
//! "Vendor adapters", "Idempotency").
//!
//! [`SubmissionRunner::run_once`] is the whole algorithm, one call = one
//! pass:
//!
//! 1. [`ReviewQueue::list_approved`] - every operator-approved entry (the
//!    human-approval gate; this module never reads Pending, Rejected, or
//!    Snoozed rows).
//!    An address on the operator allowlist is refused here, before anything else, and counted
//!    as held for every configured vendor (see [`SubmissionRunner::with_allowlist`]).
//! 2. For each approved IP, `core_scoring::read_score` - the projection
//!    decayed to now, not the stale `score_at_surface` snapshot, so both the
//!    gate's score-floor/category-filter checks and the report's category
//!    codes reflect the IP's CURRENT state.
//! 3. For each configured vendor (an adapter + its gatekeeper-scoped
//!    config, matched by name): [`crate::gatekeeper::check_with`], with the
//!    pass's cooldowns read up front in one query ([`CooldownBook`]) rather
//!    than one per pair. A held
//!    (ip, vendor) pair is skipped before anything is written - only an
//!    attempted submission ever produces a `vendor_submission` row. The
//!    per-category protocol labels (below) are read only once a pair has
//!    passed its gate, so an address every vendor holds costs no label query.
//! 4. Build the [`VendorReport`] and a date-scoped idempotency key, INSERT a
//!    `success = false` row, call `adapter.submit`, then UPDATE that row
//!    with the outcome. See "Idempotency" below.
//!
//! # Where `protocol_label` comes from
//!
//! The category mapping (`vendor::build_categories` et al.) is keyed by
//! `(protocol_label, Category)`, but `ip_score.category_breakdown` (what
//! `read_score` returns) retains only the per-category accumulated weight -
//! `protocol_label` lives solely in each individual `event` row's `metadata`
//! JSONB (design spec "Category mapping"; `internal/design/
//! 02-sensor-framework.md`'s `metadata.protocol_label` contract). This
//! module queries `event` directly ([`category_protocol_labels`]) for the
//! most recently observed `protocol_label` per category this source IP has
//! ever recorded, so a real SSH/Telnet/FTP submission actually reaches the
//! vendor-specific code (`22`/`ssh`/`ssh-bruteforce`) instead of always
//! falling through to the generic per-`Category` row - without this, the
//! `PROTOCOL_TABLE` half of `vendor::resolve` would be dead code in
//! production, reachable only from `vendor_test.rs`'s direct unit calls.
//!
//! # Vendor-name dispatch
//!
//! `VendorReport.categories` needs vendor-SPECIFIC codes - AbuseIPDB wants
//! numeric strings, DShield and OTX want their own tag vocabularies - so
//! this module picks the builder function by the adapter's own `name()`
//! (the same string `vendor_submission.vendor` and
//! `gatekeeper::VendorConfig.name` use; see `vendor_test.rs`'s
//! `adapter_names_match_vendor_submission_table_convention`). An
//! unrecognized vendor name (no built-in adapter is named anything else
//! today) falls back to the AbuseIPDB-style numeric mapping rather than
//! failing the submission closed - the gatekeeper's own `category_filter`
//! has already had its say on whether this category is acceptable to this
//! vendor; this only picks which code STRING gets sent on the wire.
//!
//! # Constructing vendors (this module vs. the daemon)
//!
//! `SubmissionRunner` takes already-built `Box<dyn VendorAdapter>` trait
//! objects plus their matching gatekeeper-scoped `VendorConfig`s - not the
//! full per-vendor `FullVendorConfig` (which also carries `api_key`/
//! `api_url`) directly. That keeps this module mockable in tests
//! (`submit_test.rs`'s `MockVendor`) with no live HTTP dependency. The
//! submission daemon (a later task) is expected to build each real adapter
//! once at startup - `AbuseIpDb::new(client.clone(), config.api_key.clone(),
//! config.api_url.clone())` (and the `DShield`/`OtxAdapter` equivalents) -
//! box it, and pass `config.gate_config()` alongside it, matching Task 3's
//! carry-forward note (`task-3-report.md`, "Concerns for later tasks").
//!
//! # Idempotency
//!
//! The idempotency key is `"{source_ip}:{vendor}:{date}"` (`NaiveDate`, the
//! UTC calendar day of the poll) - the design spec's exact form. The INSERT
//! is `ON CONFLICT (idempotency_key) DO NOTHING`, so a repeat attempt within
//! the same day never creates a second row; the UPDATE that follows always
//! applies to whichever row the key identifies (just-inserted or
//! already-existing from an earlier attempt today), regardless of whether
//! the INSERT itself did anything. In normal operation (a nonzero
//! `cooldown_hours`), the gatekeeper's own cooldown check already holds a
//! repeat attempt on an IP that was successfully submitted within the
//! window, long before this code would ever re-INSERT the same key - the
//! idempotency guarantee here is what keeps the table's UNIQUE constraint
//! satisfied on the rarer paths where a still-failed attempt is
//! legitimately retried, or an operator has deliberately zeroed out
//! cooldown.
//!
//! The row makes the DATABASE idempotent; the vendor call is the side
//! effect it exists to protect, so the call only follows a claim the INSERT
//! actually won, or a retry of an attempt whose failure was recorded. A
//! conflicting row with `response_status IS NULL` means an earlier attempt
//! today inserted and then died before `record_result` - the vendor may
//! have accepted that report - and a row already marked successful means it
//! did. Neither is resubmitted (`SubmitResult::unresolved`): a repeat would
//! report the IP twice while this table showed one row, and the cooldown
//! check, which filters on `success = TRUE`, cannot see the first case.
//!
//! # Error handling
//!
//! `list_approved` failing aborts the whole pass (there is nothing to do
//! without knowing which IPs are approved). Every PER-ITEM database call
//! after that (`read_score`, the protocol-label lookup, the INSERT/UPDATE
//! pair) is logged and skips only that one IP or (IP, vendor) pair, per the
//! design spec's "Error handling": "a database error ... is logged and
//! retried on the next poll cycle. The daemon does not crash on transient
//! DB errors." A skipped IP's `review_queue` row stays Approved, so a later
//! `run_once` call reconsiders it exactly as if this pass had never run.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::{PgPool, Row};

use core_scoring::{Category, IpScore, OperatorAllowlist, read_score};

use crate::gatekeeper::{self, CooldownBook, GateReason, GateResult, VendorConfig};
use crate::queue::{ReviewError, ReviewQueue};
use crate::vendor::{
    Sighting, VendorAdapter, VendorError, VendorReport, build_categories, build_dshield_categories,
    build_otx_categories, build_spamhaus_categories,
};

/// Errors from the submission runner. See the module doc comment's "Error
/// handling" for which failures abort the whole pass versus which are
/// contained to a single item.
#[derive(Debug, thiserror::Error)]
pub enum SubmitError {
    /// A database/driver error.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    /// Reading the approved queue itself failed.
    #[error("review queue error: {0}")]
    Review(#[from] ReviewError),
    /// A stored value could not be parsed into the expected shape (e.g. a
    /// `category_breakdown` whose keys are not valid `Category` variant
    /// names). Should not occur - `core_scoring`'s own read path already
    /// validates this JSON before returning it - but this module fails
    /// closed rather than panicking if it ever does.
    #[error("corrupt stored state: {0}")]
    Corrupt(String),
}

/// One [`SubmissionRunner::run_once`] pass's outcome, summed across every
/// (approved IP, configured vendor) pair considered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubmitResult {
    /// The vendor accepted the report (`VendorResponse::accepted`, which
    /// includes AbuseIPDB's "already reported" 429 carve-out).
    pub submitted: usize,
    /// The gatekeeper held this (ip, vendor) pair; no HTTP call was made and
    /// no `vendor_submission` row was written.
    pub held: usize,
    /// The gate passed but the vendor call did not succeed (a transient or
    /// permanent `VendorError`); a `vendor_submission` row records the
    /// failure.
    pub failed: usize,
    /// The gate passed but today's `vendor_submission` row shows an earlier
    /// attempt that already reached the vendor - its outcome never recorded
    /// (a crash between the call and `record_result`), or successful - so no
    /// HTTP call was made: a repeat could report the same IP twice while the
    /// table shows one row. See "Idempotency" in the module doc comment.
    pub unresolved: usize,
    /// `held`, split by why. Always sums to `held`.
    pub held_by: HeldBreakdown,
}

/// How many (ip, vendor) pairs a pass held, by reason. `held=17202` alone cannot say whether
/// every vendor is switched off or every address is in cooldown; the per-pair reason is logged at
/// debug only, so this carries it into the one line per pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HeldBreakdown {
    /// The address is on the operator allowlist.
    pub allowlisted: usize,
    /// The address is delisted: on the operator's delist (`PROPOLIS_FEED_DELIST`) or carrying
    /// the console's delist latch.
    pub delisted: usize,
    /// The vendor adapter has no gatekeeper configuration.
    pub no_vendor_config: usize,
    pub reserved: usize,
    pub disabled: usize,
    pub stale: usize,
    pub cooldown: usize,
    pub rate_limit: usize,
    pub score_floor: usize,
    pub category_filter: usize,
    pub db_error: usize,
}

impl HeldBreakdown {
    fn record(&mut self, reason: &GateReason) {
        let slot = match reason {
            GateReason::Reserved => &mut self.reserved,
            GateReason::Delisted => &mut self.delisted,
            GateReason::Disabled => &mut self.disabled,
            GateReason::Stale => &mut self.stale,
            GateReason::Cooldown => &mut self.cooldown,
            GateReason::RateLimit => &mut self.rate_limit,
            GateReason::ScoreFloor => &mut self.score_floor,
            GateReason::CategoryFilter => &mut self.category_filter,
            GateReason::DbError(_) => &mut self.db_error,
        };
        *slot += 1;
    }

    pub fn total(&self) -> usize {
        let Self {
            allowlisted,
            delisted,
            no_vendor_config,
            reserved,
            disabled,
            stale,
            cooldown,
            rate_limit,
            score_floor,
            category_filter,
            db_error,
        } = *self;
        allowlisted
            + delisted
            + no_vendor_config
            + reserved
            + disabled
            + stale
            + cooldown
            + rate_limit
            + score_floor
            + category_filter
            + db_error
    }
}

impl std::fmt::Display for HeldBreakdown {
    /// `name=count` for each nonzero reason, space separated; `none` when nothing was held.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let parts = [
            ("allowlisted", self.allowlisted),
            ("delisted", self.delisted),
            ("no_vendor_config", self.no_vendor_config),
            ("reserved", self.reserved),
            ("disabled", self.disabled),
            ("stale", self.stale),
            ("cooldown", self.cooldown),
            ("rate_limit", self.rate_limit),
            ("score_floor", self.score_floor),
            ("category_filter", self.category_filter),
            ("db_error", self.db_error),
        ];
        let mut any = false;
        for (name, count) in parts.into_iter().filter(|(_, c)| *c > 0) {
            if any {
                f.write_str(" ")?;
            }
            write!(f, "{name}={count}")?;
            any = true;
        }
        if !any {
            f.write_str("none")?;
        }
        Ok(())
    }
}

/// Polls `review_queue`'s Approved entries and submits each to every
/// configured vendor whose gate check passes. See the module doc comment
/// for the full algorithm and the design decisions behind it.
pub struct SubmissionRunner {
    pool: PgPool,
    vendors: Vec<Box<dyn VendorAdapter>>,
    gatekeeper_config: Vec<VendorConfig>,
    allowlist: Arc<OperatorAllowlist>,
    /// The operator's delist (`PROPOLIS_FEED_DELIST`). See [`Self::with_delist`].
    delist: Arc<HashSet<IpAddr>>,
}

impl SubmissionRunner {
    pub fn new(
        pool: PgPool,
        vendors: Vec<Box<dyn VendorAdapter>>,
        gatekeeper_config: Vec<VendorConfig>,
    ) -> Self {
        Self {
            pool,
            vendors,
            gatekeeper_config,
            allowlist: Arc::default(),
            delist: Arc::default(),
        }
    }

    /// Refuse to submit any address on the operator allowlist, whatever its queue state. This is
    /// the second line of defence behind [`ReviewQueue`]'s own filtering: the allowlist is read at
    /// startup and can change after an entry was queued or approved, so the check is repeated
    /// here, immediately before anything leaves the system. The default runner has an empty
    /// allowlist.
    pub fn with_allowlist(mut self, allowlist: Arc<OperatorAllowlist>) -> Self {
        self.allowlist = allowlist;
        self
    }

    /// Refuse to submit any address on the operator's delist (`PROPOLIS_FEED_DELIST`), whatever
    /// its queue state. The feed stops publishing such an address at once; without this an
    /// approval given before the address was listed there kept reporting it to every vendor.
    /// The default runner has an empty delist.
    pub fn with_delist(mut self, delist: Arc<HashSet<IpAddr>>) -> Self {
        self.delist = delist;
        self
    }

    /// Whether `ip` is held before any vendor is considered: the operator has excluded it.
    fn excluded(&self, ip: IpAddr) -> bool {
        self.allowlist.contains(ip) || self.delist.contains(&ip)
    }

    /// The cooldown lookups of the whole pass in one query: every approved address that is not on
    /// the allowlist, for every configured vendor. A pass used to look each pair up on its own
    /// (17,000 `SELECT ... LIMIT 1` for 5,600 addresses and three vendors). A failed load is
    /// logged and returns `None`, and the gates then query pair by pair exactly as before, so a
    /// database error here changes the cost of the pass, not what it decides.
    async fn load_cooldowns(&self, approved: &[crate::queue::QueueEntry]) -> Option<CooldownBook> {
        let ips: Vec<IpAddr> = approved
            .iter()
            .map(|e| e.source_ip)
            .filter(|ip| !self.excluded(*ip))
            .collect();
        let vendors: Vec<&str> = self.vendors.iter().map(|v| v.name()).collect();
        match CooldownBook::load(&self.pool, &ips, &vendors).await {
            Ok(book) => Some(book),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "cooldown lookups for the pass failed; checking pair by pair"
                );
                None
            }
        }
    }

    /// Run one pass. See the module doc comment's numbered algorithm.
    pub async fn run_once(&self) -> Result<SubmitResult, SubmitError> {
        let approved = ReviewQueue::new().list_approved(&self.pool).await?;
        let today = Utc::now().date_naive();
        let cooldowns = self.load_cooldowns(&approved).await;

        let mut result = SubmitResult::default();
        for entry in approved {
            let ip = entry.source_ip;

            if self.allowlist.contains(ip) {
                // Steady state for as long as the entry stays Approved, so debug, not warn.
                tracing::debug!(
                    %ip,
                    "approved entry is on the operator allowlist; not submitting to any vendor"
                );
                result.held += self.vendors.len();
                result.held_by.allowlisted += self.vendors.len();
                continue;
            }

            if self.delist.contains(&ip) {
                // Steady state for as long as the entry stays Approved, as above.
                tracing::debug!(
                    %ip,
                    "approved entry is on the operator delist; not submitting to any vendor"
                );
                result.held += self.vendors.len();
                result.held_by.delisted += self.vendors.len();
                continue;
            }

            let current_score = match read_score(&self.pool, ip).await {
                Ok(Some(score)) => score,
                Ok(None) => {
                    // An Approved entry with no projection at all cannot
                    // happen via the normal populate path (it only ever
                    // surfaces IPs that HAVE one), but there is nothing to
                    // submit without one either way. Fail closed: skip.
                    tracing::warn!(
                        %ip,
                        "approved queue entry has no ip_score projection; skipping this poll"
                    );
                    continue;
                }
                Err(e) => {
                    tracing::error!(%ip, error = %e, "read_score failed; skipping this poll");
                    continue;
                }
            };

            // Read when the first vendor's gate passes, not before the gates: the labels only
            // shape a report, and a pass over thousands of approved addresses that are nearly all
            // held by cooldown would otherwise run this query for every one of them.
            let mut protocol_labels: Option<HashMap<Category, Option<String>>> = None;
            let mut first_established_seen: Option<Option<DateTime<Utc>>> = None;

            for adapter in &self.vendors {
                let name = adapter.name();
                let Some(config) = self.gatekeeper_config.iter().find(|c| c.name == name) else {
                    tracing::warn!(
                        vendor = %name,
                        "no gatekeeper config for this vendor adapter; holding"
                    );
                    result.held += 1;
                    result.held_by.no_vendor_config += 1;
                    continue;
                };

                match gatekeeper::check_with(
                    &self.pool,
                    ip,
                    config,
                    &current_score,
                    cooldowns.as_ref(),
                )
                .await
                {
                    GateResult::Held(reason) => {
                        match &reason {
                            // Expected steady state: an already-sent (cooldown), rate-limited,
                            // below-floor, category-filtered, or disabled-vendor submission is held
                            // on every poll. One INFO line per (ip, vendor) every pass drowns the
                            // log; the per-pass `held=N` summary keeps the count visible.
                            GateReason::Cooldown
                            | GateReason::RateLimit
                            | GateReason::ScoreFloor
                            | GateReason::CategoryFilter
                            | GateReason::Disabled
                            | GateReason::Delisted
                            | GateReason::Stale => {
                                tracing::debug!(%ip, vendor = %name, ?reason, "submission held");
                            }
                            // Rare and worth surfacing: a reserved-range IP that reached an approved
                            // vendor submission should never have been approved, and a DbError means
                            // the gate could not be evaluated (fail-closed).
                            GateReason::Reserved | GateReason::DbError(_) => {
                                tracing::warn!(%ip, vendor = %name, ?reason, "submission held");
                            }
                        }
                        result.held += 1;
                        result.held_by.record(&reason);
                        continue;
                    }
                    GateResult::Pass => {}
                }

                let labels = match &protocol_labels {
                    Some(labels) => labels,
                    None => match category_protocol_labels(&self.pool, ip).await {
                        Ok(map) => protocol_labels.insert(map),
                        Err(e) => {
                            tracing::error!(
                                %ip, error = %e,
                                "protocol-label lookup failed; skipping this poll"
                            );
                            break;
                        }
                    },
                };
                // Only DShield's `firewall` log reads it, so the other vendors do not pay for the
                // lookup. A failure costs that one log, never the report.
                let sighting = if name == "dshield" {
                    match latest_sighting(&self.pool, ip).await {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::warn!(
                                %ip, error = %e,
                                "sighting lookup failed; the dshield firewall log is skipped"
                            );
                            None
                        }
                    }
                } else {
                    None
                };
                let first_seen = match first_established_seen {
                    Some(seen) => seen,
                    None => match first_established(&self.pool, ip).await {
                        Ok(seen) => *first_established_seen.insert(seen),
                        Err(e) => {
                            tracing::error!(
                                %ip, error = %e,
                                "first-connection lookup failed; skipping this poll"
                            );
                            break;
                        }
                    },
                };
                let report =
                    match build_report(ip, &current_score, labels, name, sighting, first_seen) {
                        Ok(r) => r,
                        Err(e) => {
                            tracing::error!(
                                %ip, vendor = %name, error = %e,
                                "failed to build vendor report; skipping"
                            );
                            continue;
                        }
                    };

                let key = idempotency_key(ip, name, today);
                match insert_pending(&self.pool, ip, name, &key, &report).await {
                    Ok(PendingClaim::Claimed | PendingClaim::RetryOfRecordedFailure) => {}
                    Ok(claim @ (PendingClaim::OutcomeUnknown | PendingClaim::AlreadySucceeded)) => {
                        tracing::warn!(
                            %ip, vendor = %name, ?claim,
                            "not resubmitting: today's attempt already reached the vendor \
                             (outcome unrecorded or successful); a repeat could double-report"
                        );
                        result.unresolved += 1;
                        continue;
                    }
                    Err(e) => {
                        tracing::error!(
                            %ip, vendor = %name, error = %e,
                            "failed to record pending submission; skipping HTTP call"
                        );
                        continue;
                    }
                }

                let (status, body, success) = match adapter.submit(&report).await {
                    Ok(response) => (
                        Some(response.status as i32),
                        response.body,
                        response.accepted,
                    ),
                    Err(err) => {
                        let (status, body) = vendor_error_parts(&err);
                        (status, body, false)
                    }
                };

                // What an accepted report covered: the gate holds the next one until the
                // address has earned its tier again after this.
                let covered = success.then(|| current_score.tier_earned_at()).flatten();
                if let Err(e) =
                    record_result(&self.pool, &key, status, &body, success, covered).await
                {
                    tracing::error!(
                        %ip, vendor = %name, error = %e,
                        "failed to record submission result"
                    );
                }

                if success {
                    result.submitted += 1;
                } else {
                    tracing::warn!(
                        %ip, vendor = %name, ?status, body = %body.chars().take(200).collect::<String>(),
                        "vendor submission failed"
                    );
                    result.failed += 1;
                }
            }
        }
        Ok(result)
    }
}

/// `"{source_ip}:{vendor}:{date}"` - the design spec's exact idempotency key
/// shape ("Idempotency"). Date-scoped so a new UTC day allows re-reporting
/// even after a successful report the day before.
fn idempotency_key(ip: IpAddr, vendor: &str, date: NaiveDate) -> String {
    format!("{ip}:{vendor}:{date}")
}

/// One index probe per category (`event_source_category_tcp_idx`, core-scoring migration 0028)
/// instead of `SELECT DISTINCT ON (category) ... ORDER BY category, observed_at DESC`, which
/// reads and sorts every event the address ever produced: 1.55 s for one heavy address on the live
/// node. The categories come from the enum itself, so a new `Category` variant needs no change
/// here; a category with no established event for this address yields no row.
///
/// The probe is a row comparison `(source_ip, category) >= (addr, c.category)` ordered by the
/// index's own columns, with the equality re-checked on the one row it returns. Only an index on
/// those columns can supply that order, so the planner has no alternative: written as `source_ip
/// = $1 AND category = c.category ORDER BY observed_at DESC`, a custom plan for a heavy address
/// (one the statistics list as common) chose a backward walk of `event_observed_at_idx` filtering
/// as it went, which reads the whole index for every category the address has no event in
/// (454-532 ms on a 400,000-event test ledger, no faster than the old form). A category the
/// address lacks makes the probe land on the next address's row, which the outer `WHERE`
/// discards.
///
/// The index holds established rows only, as the probe asks for. Read from the index of every
/// event (`event_source_category_observed_idx`, migration 0020) the same probe steps over each
/// datagram at or after the address until it meets a TCP row: 138 ms against 0.08 ms for an
/// address with 200,000 datagrams behind it, and anyone can send an address's datagrams.
const PROTOCOL_LABELS_SQL: &str = "\
    SELECT c.category, l.protocol_label \
    FROM unnest(enum_range(NULL::category_enum)) AS c(category) \
    CROSS JOIN LATERAL ( \
        SELECT e.source_ip, e.category AS cat, e.metadata->>'protocol_label' AS protocol_label \
        FROM event e \
        WHERE (e.source_ip, e.category) >= ($1::inet, c.category) AND e.protocol = 'tcp' \
        ORDER BY e.source_ip, e.category, e.observed_at DESC LIMIT 1 \
    ) l \
    WHERE l.source_ip = $1::inet AND l.cat = c.category";

/// For each `Category` this source IP's ledger has ever recorded an ESTABLISHED event
/// under, the `protocol_label` (if any) of the MOST RECENTLY observed such
/// event. See the module doc comment's "Where `protocol_label` comes from".
///
/// Established events only (`protocol = 'tcp'`): the label decides which category codes a
/// vendor is sent, and a datagram under a forged source (a DNS query, label `dns`) must not be
/// able to turn a report of an SSH session into a generic one.
async fn category_protocol_labels(
    pool: &PgPool,
    ip: IpAddr,
) -> Result<HashMap<Category, Option<String>>, SubmitError> {
    let rows = sqlx::query(PROTOCOL_LABELS_SQL)
        .bind(ip.to_string())
        .fetch_all(pool)
        .await?;

    let mut map = HashMap::with_capacity(rows.len());
    for row in rows {
        let category: Category = row.try_get("category")?;
        let protocol_label: Option<String> = row.try_get("protocol_label")?;
        map.insert(category, protocol_label);
    }
    Ok(map)
}

/// The newest established event per category, with the destination it carries: the same one-probe-
/// per-category shape as [`PROTOCOL_LABELS_SQL`] (and for the same reason: it reads one row per
/// category, never the address's whole history), selecting the node-side address and port instead
/// of the protocol label. Filtering on those columns inside the probe would let it run past this
/// address's rows into the next address's, so the rows are filtered in Rust.
const SIGHTING_SQL: &str = "\
    SELECT l.wan_ip, l.local_port, l.remote_port, l.observed_at \
    FROM unnest(enum_range(NULL::category_enum)) AS c(category) \
    CROSS JOIN LATERAL ( \
        SELECT e.source_ip, e.category AS cat, host(e.wan_ip) AS wan_ip, \
               e.metadata->>'local_port' AS local_port, \
               e.metadata->>'remote_port' AS remote_port, e.observed_at \
        FROM event e \
        WHERE (e.source_ip, e.category) >= ($1::inet, c.category) AND e.protocol = 'tcp' \
        ORDER BY e.source_ip, e.category, e.observed_at DESC LIMIT 1 \
    ) l \
    WHERE l.source_ip = $1::inet AND l.cat = c.category";

/// This address's most recent established connection whose destination the ledger holds, or
/// `None` when no category's newest event carries a `wan_ip`, a `local_port` and a `remote_port`.
/// Events from before the source port was recorded have no `remote_port`, so they yield no
/// sighting rather than one with an invented port.
async fn latest_sighting(pool: &PgPool, ip: IpAddr) -> Result<Option<Sighting>, SubmitError> {
    let rows = sqlx::query(SIGHTING_SQL)
        .bind(ip.to_string())
        .fetch_all(pool)
        .await?;
    let mut best: Option<Sighting> = None;
    for row in rows {
        let wan_ip: Option<String> = row.try_get("wan_ip")?;
        let local_port: Option<String> = row.try_get("local_port")?;
        let remote_port: Option<String> = row.try_get("remote_port")?;
        let observed_at: DateTime<Utc> = row.try_get("observed_at")?;
        let (Some(dest_ip), Some(dest_port), Some(source_port)) = (
            wan_ip.and_then(|v| v.parse::<IpAddr>().ok()),
            local_port
                .and_then(|v| v.parse::<u16>().ok())
                .filter(|p| *p != 0),
            remote_port
                .and_then(|v| v.parse::<u16>().ok())
                .filter(|p| *p != 0),
        ) else {
            continue;
        };
        if best.is_none_or(|b| observed_at > b.observed_at) {
            best = Some(Sighting {
                observed_at,
                dest_ip,
                dest_port,
                source_port,
            });
        }
    }
    Ok(best)
}

/// The oldest established event per category: [`PROTOCOL_LABELS_SQL`]'s probe run backwards over
/// the same index, so it too reads one row per category however long the address's history is.
const FIRST_ESTABLISHED_SQL: &str = "\
    SELECT min(l.observed_at) \
    FROM unnest(enum_range(NULL::category_enum)) AS c(category) \
    CROSS JOIN LATERAL ( \
        SELECT e.source_ip, e.category AS cat, e.observed_at \
        FROM event e \
        WHERE (e.source_ip, e.category) <= ($1::inet, c.category) AND e.protocol = 'tcp' \
        ORDER BY e.source_ip DESC, e.category DESC, e.observed_at LIMIT 1 \
    ) l \
    WHERE l.source_ip = $1::inet AND l.cat = c.category";

/// When this address first completed a TCP connection, or `None` if it never has. A report quotes
/// this and not `ip_score.first_seen`, which is the first sighting of any kind: a datagram under a
/// forged source can open the row, and would then date an accusation it is no evidence for.
async fn first_established(
    pool: &PgPool,
    ip: IpAddr,
) -> Result<Option<DateTime<Utc>>, SubmitError> {
    Ok(sqlx::query_scalar(FIRST_ESTABLISHED_SQL)
        .bind(ip.to_string())
        .fetch_one(pool)
        .await?)
}

/// Resolve the vendor-specific category codes for `(protocol_label,
/// category)` by the adapter's own name. See the module doc comment's
/// "Vendor-name dispatch".
fn categories_for_vendor(
    vendor_name: &str,
    protocol_label: Option<&str>,
    category: Category,
) -> Vec<String> {
    match vendor_name {
        "dshield" => build_dshield_categories(protocol_label, category),
        "otx" => build_otx_categories(protocol_label, category),
        "spamhaus" => build_spamhaus_categories(protocol_label, category),
        _ => build_categories(protocol_label, category),
    }
}

/// Build the `VendorReport` for `(ip, vendor_name)` from the live projection
/// and this IP's per-category protocol labels: one vendor-specific code per
/// live category, flattened and de-duplicated.
fn build_report(
    ip: IpAddr,
    current_score: &IpScore,
    protocol_labels: &HashMap<Category, Option<String>>,
    vendor_name: &str,
    sighting: Option<Sighting>,
    first_established: Option<DateTime<Utc>>,
) -> Result<VendorReport, SubmitError> {
    // Deserializing into `Category`-keyed values (rather than the private
    // `core_scoring::scoring::engine::CategoryStat`) validates every key as
    // a real `Category` variant in one pass - the same
    // `serde_json::from_value::<BTreeMap<Category, _>>` shape
    // `core_scoring`'s own engine uses internally - without needing that
    // private type; the JSON `Value` payload per key is never inspected.
    let breakdown: BTreeMap<Category, serde_json::Value> =
        serde_json::from_value(current_score.category_breakdown.clone()).map_err(|e| {
            SubmitError::Corrupt(format!(
                "category_breakdown for {ip} is not a Category map: {e}"
            ))
        })?;

    let mut categories: Vec<String> = Vec::new();
    for category in breakdown.keys() {
        let protocol_label = protocol_labels.get(category).and_then(|l| l.as_deref());
        for code in categories_for_vendor(vendor_name, protocol_label, *category) {
            if !categories.contains(&code) {
                categories.push(code);
            }
        }
    }

    // The end of the window is what a vendor is told the attack time was. It is the address's
    // last established sighting, never `last_seen`, which a datagram under a forged source moves.
    // An address the gate passed always has one; `last_seen` stands in only for a row that
    // somehow has none.
    let last_established = current_score
        .established_last_seen
        .unwrap_or(current_score.last_seen);
    // The start is held to the same rule. With no established event to read it from, the window
    // is the single instant above rather than a start a datagram may have set.
    let first_established = first_established.unwrap_or(last_established);

    let comment = format!(
        "propolis: {ip} - {} event(s) across {} categor{} since {}, current score {}",
        // Completed connections only. `event_count` also counts every datagram that named the
        // address, and anyone can send those.
        current_score.established_event_count,
        breakdown.len(),
        if breakdown.len() == 1 { "y" } else { "ies" },
        first_established.to_rfc3339(),
        // Round for the human-facing comment: the raw Decimal carries ~26 digits, which reads as a
        // bug on a public OTX pulse. One decimal place is ample for a 0-100 score.
        current_score.raw_score.round_dp(1),
    );

    Ok(VendorReport {
        source_ip: ip,
        categories,
        comment,
        evidence_window: (first_established, last_established),
        sighting,
    })
}

/// What `insert_pending` found under today's idempotency key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingClaim {
    /// No row existed; this attempt owns the key and the vendor call goes ahead.
    Claimed,
    /// An earlier attempt today reached the vendor and recorded a failure; retrying is what the
    /// design spec asks for.
    RetryOfRecordedFailure,
    /// An earlier attempt today inserted its row and then never recorded an outcome - the process
    /// died between `adapter.submit` and `record_result`. The vendor may well have accepted that
    /// report, so calling again risks a duplicate the table would never show. Not resubmitted.
    OutcomeUnknown,
    /// The row already records success. Normally the cooldown holds this long before here; with
    /// cooldown zeroed by an operator it is reachable, and still must not double-report.
    AlreadySucceeded,
}

/// Insert the pending attempt row before the HTTP call (`success = false`), and say whether this
/// attempt actually claimed the key. `ON CONFLICT (idempotency_key) DO NOTHING` - see the module
/// doc comment's "Idempotency". The vendor call is the side effect the row exists to make
/// idempotent, so it must only follow a claim, or a retry of an attempt whose outcome is known.
async fn insert_pending(
    pool: &PgPool,
    ip: IpAddr,
    vendor: &str,
    key: &str,
    report: &VendorReport,
) -> Result<PendingClaim, SubmitError> {
    let inserted: Option<i64> = sqlx::query_scalar(
        "INSERT INTO vendor_submission \
         (source_ip, vendor, idempotency_key, categories, comment, success) \
         VALUES ($1::inet, $2, $3, $4, $5, FALSE) \
         ON CONFLICT (idempotency_key) DO NOTHING \
         RETURNING id",
    )
    .bind(ip.to_string())
    .bind(vendor)
    .bind(key)
    .bind(&report.categories)
    .bind(&report.comment)
    .fetch_optional(pool)
    .await?;
    if inserted.is_some() {
        return Ok(PendingClaim::Claimed);
    }
    let prior: Option<(bool, Option<i32>)> = sqlx::query_as(
        "SELECT success, response_status FROM vendor_submission WHERE idempotency_key = $1",
    )
    .bind(key)
    .fetch_optional(pool)
    .await?;
    Ok(match prior {
        // Conflicted but gone by the time we looked (an operator reset between the two
        // statements): nothing recorded either way, so treat it as the unknown it is.
        None => PendingClaim::OutcomeUnknown,
        Some((true, _)) => PendingClaim::AlreadySucceeded,
        Some((false, None)) => PendingClaim::OutcomeUnknown,
        Some((false, Some(_))) => PendingClaim::RetryOfRecordedFailure,
    })
}

/// Record the HTTP call's outcome against the row `key` identifies. `covered` is the earned time
/// an accepted report was sent for (`None` for a report that was not accepted): what
/// `gatekeeper::check_with` asks "anything since?" of.
///
/// A row that already records an accepted report is left as it is. Two nodes on one database
/// can both retry a failure recorded earlier the same day; if one is accepted and the other
/// fails and writes last, an unconditional update turned the accepted report back into a
/// failure, and the gate, which reads accepted rows only, sent it again.
async fn record_result(
    pool: &PgPool,
    key: &str,
    response_status: Option<i32>,
    response_body: &str,
    success: bool,
    covered: Option<DateTime<Utc>>,
) -> Result<(), SubmitError> {
    sqlx::query(
        "UPDATE vendor_submission \
         SET response_status = $1, response_body = $2, success = $3, earned_at = $5 \
         WHERE idempotency_key = $4 AND NOT success",
    )
    .bind(response_status)
    .bind(response_body)
    .bind(success)
    .bind(key)
    .bind(covered)
    .execute(pool)
    .await?;
    Ok(())
}

/// `(response_status, response_body)` from a failed `submit` call - both
/// `VendorError` variants share the same field shape, so one arm covers
/// both.
fn vendor_error_parts(err: &VendorError) -> (Option<i32>, String) {
    match err {
        VendorError::Transient { status, body } | VendorError::Permanent { status, body } => {
            (Some(*status as i32), body.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idempotency_key_matches_spec_shape() {
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let date: NaiveDate = "2026-07-29".parse().unwrap();
        assert_eq!(
            idempotency_key(ip, "abuseipdb", date),
            "203.0.113.9:abuseipdb:2026-07-29"
        );
    }

    // The text an operator reads in the pass summary: only nonzero reasons, in a fixed order, so
    // two passes are comparable by eye; `none` rather than an empty field when nothing was held.
    #[test]
    fn the_held_breakdown_prints_nonzero_reasons_in_a_fixed_order() {
        assert_eq!(HeldBreakdown::default().to_string(), "none");

        let mut held = HeldBreakdown::default();
        for reason in [
            GateReason::Disabled,
            GateReason::Cooldown,
            GateReason::Disabled,
            GateReason::Reserved,
            GateReason::Delisted,
            GateReason::Stale,
            GateReason::RateLimit,
            GateReason::ScoreFloor,
            GateReason::CategoryFilter,
            GateReason::DbError("connection reset".into()),
        ] {
            held.record(&reason);
        }
        held.allowlisted += 4;
        // The runner counts an address on the operator's delist here too, once per vendor.
        held.delisted += 2;
        held.no_vendor_config += 1;
        assert_eq!(
            held.to_string(),
            "allowlisted=4 delisted=3 no_vendor_config=1 reserved=1 disabled=2 stale=1 \
             cooldown=1 rate_limit=1 score_floor=1 category_filter=1 db_error=1"
        );
        assert_eq!(held.total(), 17);
    }

    #[test]
    fn categories_for_vendor_dispatches_by_name() {
        assert_eq!(
            categories_for_vendor("dshield", Some("ssh"), Category::Auth),
            vec!["ssh".to_string()]
        );
        assert_eq!(
            categories_for_vendor("otx", Some("ssh"), Category::Auth),
            vec!["ssh-bruteforce".to_string()]
        );
        assert_eq!(
            categories_for_vendor("spamhaus", Some("ssh"), Category::Auth),
            vec!["attack".to_string()]
        );
        assert_eq!(
            categories_for_vendor("abuseipdb", Some("ssh"), Category::Auth),
            vec!["22".to_string()]
        );
        // Unrecognized vendor name falls back to the numeric mapping.
        assert_eq!(
            categories_for_vendor("future-vendor", Some("ssh"), Category::Auth),
            vec!["22".to_string()]
        );
    }

    use core_scoring::{EventInput, Protocol, SignalType, append_event};

    async fn migrate(pool: &PgPool) {
        sqlx::migrate!("../core-scoring/migrations")
            .run(pool)
            .await
            .unwrap();
        crate::migrator().run(pool).await.unwrap();
    }

    /// Two nodes on one database both retry a failure recorded earlier the same day. One is
    /// accepted; the other fails and records its outcome last. The accepted report stays
    /// accepted, with the earned time it covered: the gate reads accepted rows only, so a
    /// downgrade here was a second report the next day.
    #[sqlx::test(migrations = false)]
    async fn a_failure_recorded_after_an_accepted_report_does_not_undo_it(pool: PgPool) {
        migrate(&pool).await;
        let pending = |key: &'static str| {
            sqlx::query(
                "INSERT INTO vendor_submission \
                 (source_ip, vendor, idempotency_key, categories, comment, success, \
                  response_status) \
                 VALUES ('203.0.113.90'::inet, 'vend', $1, '{}', 'c', FALSE, 500)",
            )
            .bind(key)
        };
        let outcome = "SELECT success, response_status, earned_at FROM vendor_submission \
                       WHERE idempotency_key = $1";
        type Outcome = (bool, Option<i32>, Option<DateTime<Utc>>);
        let covered: DateTime<Utc> = "2026-10-01T00:00:00Z".parse().unwrap();

        pending("raced").execute(&pool).await.unwrap();
        record_result(&pool, "raced", Some(200), "accepted", true, Some(covered))
            .await
            .unwrap();
        record_result(&pool, "raced", Some(503), "busy", false, None)
            .await
            .unwrap();
        let raced: Outcome = sqlx::query_as(outcome)
            .bind("raced")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(raced, (true, Some(200), Some(covered)));

        // A failure over a failure is still recorded: the newest outcome of a retry.
        pending("failing").execute(&pool).await.unwrap();
        record_result(&pool, "failing", Some(503), "busy", false, None)
            .await
            .unwrap();
        let failing: Outcome = sqlx::query_as(outcome)
            .bind("failing")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(failing, (false, Some(503), None));
    }

    async fn event(
        pool: &PgPool,
        ip: &str,
        signal: SignalType,
        ts: &str,
        metadata: serde_json::Value,
    ) {
        append_event(
            pool,
            EventInput::from_signal(
                ip.parse().unwrap(),
                None,
                "sensor-labels".into(),
                signal,
                Protocol::Tcp,
                true,
                ts.parse().unwrap(),
                metadata,
                None,
            ),
        )
        .await
        .unwrap();
    }

    #[sqlx::test(migrations = false)]
    async fn the_newest_label_per_category_is_returned_for_this_address_only(pool: PgPool) {
        migrate(&pool).await;
        let ip = "198.51.100.40";
        // Honeypot: the newer event (telnet) wins over the older one (ssh).
        event(
            &pool,
            ip,
            SignalType::HoneypotLoginAttempt,
            "2026-10-01T00:00:00Z",
            serde_json::json!({"protocol_label": "ssh"}),
        )
        .await;
        event(
            &pool,
            ip,
            SignalType::HoneypotConnection,
            "2026-10-01T00:05:00Z",
            serde_json::json!({"protocol_label": "telnet"}),
        )
        .await;
        // Network: newest event carries no label, so the category maps to None, not to an older
        // label from some other category.
        event(
            &pool,
            ip,
            SignalType::CatchallProbe,
            "2026-10-01T00:06:00Z",
            serde_json::json!({}),
        )
        .await;
        // Another address, newer, with a different label: must not leak in.
        event(
            &pool,
            "198.51.100.41",
            SignalType::HoneypotConnection,
            "2026-10-01T01:00:00Z",
            serde_json::json!({"protocol_label": "ftp"}),
        )
        .await;

        let labels = category_protocol_labels(&pool, ip.parse().unwrap())
            .await
            .unwrap();
        assert_eq!(
            labels.len(),
            2,
            "only categories this address has events in"
        );
        assert_eq!(labels[&Category::Honeypot].as_deref(), Some("telnet"));
        assert_eq!(labels[&Category::Network], None);
    }

    // The live defect: DISTINCT ON read and sorted every event the address ever produced (1.55 s
    // for one address). The ledger here is skewed the way the live one is: one address owns most
    // rows and has events in only some categories, and ANALYZE has recorded that. With a custom
    // plan (what Postgres builds for a prepared statement's first executions, forced here) the
    // equality form of the probe walked event_observed_at_idx backward and filtered, which reads
    // the whole index for each category the address lacks. The plan must use only the composite
    // index and neither sort nor touch the observed_at index. Fails on the DISTINCT ON form (a
    // Sort), on the equality form (the observed_at walk) and without the index.
    #[sqlx::test(migrations = false)]
    async fn the_label_lookup_uses_only_the_composite_index_for_a_heavy_address(pool: PgPool) {
        migrate(&pool).await;
        // The chain trigger would reject bulk rows that carry no linkage; the plan, not the
        // chain, is under test.
        sqlx::raw_sql(
            "ALTER TABLE event DISABLE TRIGGER trg_enforce_chain_linkage; \
             INSERT INTO event (source_ip, sensor, signal_type, protocol, authenticated, \
                                category, weight, confidence, observed_at, hash) \
             SELECT '198.51.100.7'::inet, 's', 'honeypot_connection', 'tcp', true, \
                    (ARRAY['honeypot','network','ids'])[1 + g % 3]::category_enum, 1, 1, \
                    now() - make_interval(secs => g), decode(repeat('00', 32), 'hex') \
             FROM generate_series(1, 30000) g; \
             INSERT INTO event (source_ip, sensor, signal_type, protocol, authenticated, \
                                category, weight, confidence, observed_at, hash) \
             SELECT ('10.1.' || (g % 200) || '.' || (g % 250))::inet, 's', 'honeypot_connection', \
                    'tcp', true, 'honeypot', 1, 1, now() - make_interval(secs => g), \
                    decode(repeat('00', 32), 'hex') \
             FROM generate_series(1, 10000) g; \
             INSERT INTO event (source_ip, sensor, signal_type, protocol, authenticated, \
                                category, weight, confidence, observed_at, hash) \
             SELECT (ARRAY['198.51.100.7', '203.0.113.' || (g % 250)])[1 + g % 2]::inet, 's', \
                    'honeypot_connection', 'udp', false, 'waf', 1, 1, \
                    now() - make_interval(secs => g), decode(repeat('00', 32), 'hex') \
             FROM generate_series(1, 20000) g; \
             ANALYZE event",
        )
        .execute(&pool)
        .await
        .unwrap();

        let mut conn = pool.acquire().await.unwrap();
        sqlx::raw_sql("SET plan_cache_mode = force_custom_plan")
            .execute(&mut *conn)
            .await
            .unwrap();
        for ip in ["198.51.100.7", "10.1.5.5"] {
            for sql in [PROTOCOL_LABELS_SQL, FIRST_ESTABLISHED_SQL] {
                let plan: Vec<String> =
                    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("EXPLAIN {sql}")))
                        .bind(ip)
                        .fetch_all(&mut *conn)
                        .await
                        .unwrap();
                let plan = plan.join("\n");
                assert!(
                    !plan.contains("Sort"),
                    "the lookup must not sort the address's events ({ip}):\n{plan}"
                );
                assert!(
                    !plan.contains("event_observed_at_idx"),
                    "the lookup must not walk the observed_at index ({ip}):\n{plan}"
                );
                // Half the ledger's datagrams name the heavy address, in a category it has no
                // connection in, and the rest name addresses that sort after it. Read from the index
                // of every event the probe would step over them all.
                assert!(
                    plan.contains("event_source_category_tcp_idx")
                        && !plan.contains("event_source_category_observed_idx"),
                    "the lookup must probe the index of established events ({ip}):\n{plan}"
                );
                assert!(
                    plan.contains("Limit"),
                    "the lookup must take one row per category ({ip}):\n{plan}"
                );
            }
        }
        // The backward probe agrees with the plain definition over the same rows.
        for ip in ["198.51.100.7", "10.1.5.5"] {
            let oldest: Option<DateTime<Utc>> = sqlx::query_scalar(
                "SELECT min(observed_at) FROM event WHERE source_ip = $1::inet AND protocol = 'tcp'",
            )
            .bind(ip)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
            assert!(oldest.is_some(), "{ip}");
            assert_eq!(
                first_established(&pool, ip.parse().unwrap()).await.unwrap(),
                oldest,
                "{ip}"
            );
        }

        // Same answer as the per-category newest-event definition, for an address that lacks
        // categories (the probe lands on a neighbour's row and must discard it).
        let labels = category_protocol_labels(&pool, "198.51.100.7".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(labels.len(), 3, "honeypot, network, ids only: {labels:?}");
        assert!(
            !labels.contains_key(&Category::Waf),
            "ten thousand datagrams do not make a category"
        );
        assert!(!labels.contains_key(&Category::Auth));
    }

    async fn event_to(
        pool: &PgPool,
        ip: &str,
        wan: Option<&str>,
        signal: SignalType,
        ts: &str,
        metadata: serde_json::Value,
    ) {
        append_event(
            pool,
            EventInput::from_signal(
                ip.parse().unwrap(),
                wan.map(|w| w.parse().unwrap()),
                "sensor-sighting".into(),
                signal,
                Protocol::Tcp,
                true,
                ts.parse().unwrap(),
                metadata,
                None,
            ),
        )
        .await
        .unwrap();
    }

    #[sqlx::test(migrations = false)]
    async fn the_sighting_is_the_newest_connection_that_names_a_destination(pool: PgPool) {
        migrate(&pool).await;
        let ip = "198.51.100.60";
        // Older, in the honeypot category.
        event_to(
            &pool,
            ip,
            Some("192.0.2.10"),
            SignalType::HoneypotLoginAttempt,
            "2026-10-01T00:00:00Z",
            serde_json::json!({"local_port": 22, "remote_port": 40001}),
        )
        .await;
        // Newer, in another category: this one wins, port and address included.
        event_to(
            &pool,
            ip,
            Some("192.0.2.11"),
            SignalType::SshBruteForce,
            "2026-10-01T00:30:00Z",
            serde_json::json!({"local_port": 2222, "remote_port": 40002}),
        )
        .await;
        // Newest of all, but it names no destination (no wan_ip), so it cannot be a sighting.
        event_to(
            &pool,
            ip,
            None,
            SignalType::CatchallProbe,
            "2026-10-01T01:00:00Z",
            serde_json::json!({"local_port": 9999, "remote_port": 40003}),
        )
        .await;
        // Another address, newer: must not leak in.
        event_to(
            &pool,
            "198.51.100.61",
            Some("192.0.2.99"),
            SignalType::HoneypotLoginAttempt,
            "2026-10-01T02:00:00Z",
            serde_json::json!({"local_port": 5555, "remote_port": 40004}),
        )
        .await;

        let got = latest_sighting(&pool, ip.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.dest_ip, "192.0.2.11".parse::<IpAddr>().unwrap());
        assert_eq!(got.dest_port, 2222);
        assert_eq!(got.source_port, 40002);
        assert_eq!(
            got.observed_at,
            "2026-10-01T00:30:00Z".parse::<DateTime<Utc>>().unwrap()
        );
    }

    #[sqlx::test(migrations = false)]
    async fn an_address_with_no_recorded_destination_has_no_sighting(pool: PgPool) {
        migrate(&pool).await;
        let ip = "198.51.100.62";
        // A wan_ip without a port, then a port without a wan_ip, then an unusable port.
        event_to(
            &pool,
            ip,
            Some("192.0.2.10"),
            SignalType::HoneypotLoginAttempt,
            "2026-10-01T00:00:00Z",
            serde_json::json!({}),
        )
        .await;
        event_to(
            &pool,
            ip,
            None,
            SignalType::SshBruteForce,
            "2026-10-01T00:10:00Z",
            serde_json::json!({"local_port": 22}),
        )
        .await;
        event_to(
            &pool,
            ip,
            Some("192.0.2.10"),
            SignalType::CatchallProbe,
            "2026-10-01T00:20:00Z",
            serde_json::json!({"local_port": 0, "remote_port": 40000}),
        )
        .await;
        // A complete destination from before the source port was recorded: no port to send.
        event_to(
            &pool,
            ip,
            Some("192.0.2.10"),
            SignalType::HoneypotLoginAttempt,
            "2026-10-01T00:30:00Z",
            serde_json::json!({"local_port": 22}),
        )
        .await;
        assert_eq!(
            latest_sighting(&pool, ip.parse().unwrap()).await.unwrap(),
            None
        );
    }
}
