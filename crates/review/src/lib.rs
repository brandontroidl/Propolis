//! Public API surface for `review`: the review queue, gatekeeper, vendor
//! adapters, submission runner, and operator CLI for sub-project 4. The crate
//! scaffold, migrations, the review queue state machine, the gatekeeper, the
//! vendor adapters, the submission runner, and the operator CLI are wired;
//! `src/main.rs` (the `review` binary) composes them into the submission
//! daemon and CLI dispatch.

pub mod attack;
pub mod campaign;
pub mod cli;
pub mod fetcher;
pub mod gatekeeper;
pub mod ioc;
pub mod queue;
pub mod reserved;
pub mod spool;
pub mod submit;
pub mod upload_filter;
pub mod vendor;
pub mod virustotal;
pub mod volume;

pub use cli::{Cli, CliError, Command};
pub use gatekeeper::{
    CooldownBook, GateReason, GateResult, LastReport, VendorConfig, check, check_with,
};
pub use queue::{QueueEntry, ReviewError, ReviewQueue};
pub use submit::{HeldBreakdown, SubmissionRunner, SubmitError, SubmitResult};
pub use vendor::{
    AbuseIpDb, DShield, FullVendorConfig, OtxAdapter, Sighting, Spamhaus, VendorAdapter,
    VendorError, VendorReport, VendorResponse, build_categories, build_dshield_categories,
    build_otx_categories, build_spamhaus_categories,
};
pub use volume::{VOLUME_DECISION_LAPSE_DAYS, VolumeEntry, VolumeQueue};

/// This crate's own migrator, tracked under a table name distinct from
/// core-scoring's default `_sqlx_migrations`.
///
/// This crate's migrations (`review_queue`, `vendor_submission`) apply to the
/// same physical Postgres database as core-scoring's (`event`, `ip_score`) -
/// one database, two independent migration histories. sqlx's migration
/// bookkeeping table is a single flat table keyed only by version number,
/// with no per-crate namespacing: `Migrator::run_direct` rejects any row
/// already in that table whose version its OWN migration list does not
/// contain (`MigrateError::VersionMissing`), and since both crates' SQL files
/// start numbering at `0001`, a shared table would also hit a checksum
/// mismatch the moment the content at a shared version number differs
/// (`MigrateError::VersionMismatch`). Confirmed empirically: running this
/// crate's migrator against the default table name after core-scoring's had
/// already applied its own three migrations failed with `VersionMissing(3)`.
/// `dangerous_set_table_name` gives this crate its own independent
/// bookkeeping table so it never observes core-scoring's rows and vice versa.
/// The "dangerous" warning in sqlx's own docs is about renaming a table with
/// EXISTING tracked history mid-flight, which does not apply here since
/// `_sqlx_migrations_review` starts with no history but this crate's own.
pub fn migrator() -> sqlx::migrate::Migrator {
    let mut m = sqlx::migrate!();
    m.dangerous_set_table_name("_sqlx_migrations_review");
    m
}
