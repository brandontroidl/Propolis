//! Durable confirmed-ack state: the last CONFIRMED sequence number and rolling batch hash the
//! gateway has acked `Accepted` or `Duplicate`, persisted per shipping key so a restarted ship
//! cycle resumes from the last confirmed point rather than re-deriving it from the tailer cursor
//! alone. `key` is caller-chosen; this module has no opinion on its shape beyond "safe single
//! path component". Task 12 keys it by `COLLECTOR_ID` alone (never per sensor log): the gateway
//! keys its own seq/hash chain by the client certificate's CommonName, so every sensor log on
//! one collector must share exactly ONE `ConfirmedState` - a per-log key would let two logs both
//! ship "seq 1" under the same CN, and the gateway would accept the first and silently
//! `Duplicate`-drop the second's records. Same atomic-write discipline as
//! `gateway::state::CollectorState`: write to a temp file, fsync it, rename over the final path
//! (atomic on POSIX), then fsync the containing directory so the rename's own directory-entry
//! update is durable too.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use collector_wire::hash::ZERO_HASH;
use serde::{Deserialize, Serialize};

/// The last CONFIRMED sequence number and rolling batch hash for one shipping key, persisted as
/// JSON at `<dir>/<key>.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmedState {
    pub last_seq: u64,
    pub last_batch_hash: [u8; 32],
}

impl ConfirmedState {
    /// The state of a key the shipper has never confirmed anything for: no batches accepted
    /// yet, so the first batch built against this state must be `seq = 1` with
    /// `prev_batch_hash == ZERO_HASH`, matching `gateway::state::CollectorState::fresh`'s
    /// symmetric starting point on the gateway side.
    pub fn fresh() -> Self {
        Self {
            last_seq: 0,
            last_batch_hash: ZERO_HASH,
        }
    }

    /// Loads the persisted state for `key` from `dir`, or `Ok(None)` if no state file exists yet
    /// (this key's first-ever confirmed batch) or its content isn't valid JSON for
    /// `ConfirmedState` - both fold to "no usable state" so callers fail closed to `fresh()`
    /// rather than branching on which happened. Fails closed on an unsafe `key` before any
    /// filesystem access.
    pub fn load(dir: &Path, key: &str) -> io::Result<Option<Self>> {
        let path = safe_state_file_path(dir, key)?;
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(serde_json::from_slice(&bytes).ok())
    }

    /// `load` folded to `fresh()` on any missing/unreadable/corrupt state - the caller-facing
    /// convenience `ship_cycle` uses at the top of every cycle. `fresh()` is only correct for a
    /// genuinely NEW collector identity (this key has never shipped anything the gateway could
    /// have confirmed). It is NOT generally safe to assume re-shipping from seq 1 is absorbed by
    /// the gateway's `Duplicate` path: the tailer's cursor does not rewind, so a fresh state
    /// shipping seq 1 again carries whatever NEW records the tailer is currently positioned at -
    /// if this collector id's gateway state is already ahead (a rebuilt/re-provisioned collector
    /// reusing an old identity, or a lost/restored `ConfirmedState`), those new records would be
    /// silently `Duplicate`-dropped. `ship_cycle`'s `ChainDiverged` guard (`client.rs`) catches
    /// exactly that case and stops instead of losing them. Rebuilding a collector must therefore
    /// use a fresh collector id (CN) or have the gateway's per-collector state reset first - see
    /// `deploy/collector.env.example`.
    pub fn load_or_fresh(dir: &Path, key: &str) -> Self {
        Self::load(dir, key)
            .ok()
            .flatten()
            .unwrap_or_else(Self::fresh)
    }

    /// Persists this state atomically for `key` under `dir`. Fails closed on an unsafe `key`
    /// before any filesystem access.
    pub fn store(&self, dir: &Path, key: &str) -> io::Result<()> {
        let final_path = safe_state_file_path(dir, key)?;
        let json = serde_json::to_vec(self).map_err(io::Error::other)?;
        write_atomic(dir, &final_path, &format!("{key}.tmp"), &json)?;

        Ok(())
    }
}

/// The batch the shipper has built and is about to send, written to disk before the first send.
///
/// The gateway answers a repeated sequence number with `Duplicate` by number alone, so after a
/// lost acknowledgement the shipper cannot tell whether the gateway holds the batch it sent or
/// some other batch built later under the same number. Recording what was sent lets the next pass
/// rebuild exactly that batch first: the same log, the same number of lines read, and a hash that
/// must match. Then a `Duplicate` is proof the gateway holds those lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InFlight {
    /// The `PROPOLIS_SHIPPER_SENSOR_LOGS` name of the log the batch was read from.
    pub label: String,
    pub seq: u64,
    pub prev_batch_hash: [u8; 32],
    /// Lines the tailer returned for this batch, including any the origin policy dropped.
    pub lines_read: usize,
    pub batch_hash: [u8; 32],
}

impl InFlight {
    /// The record for `key`, if one is on disk and still describes the next batch: its number is
    /// the one after `confirmed`'s and it chains from `confirmed`'s hash. Anything else is left
    /// over from a batch that was confirmed or abandoned since, and is ignored. A file that is
    /// present but unreadable or not valid is an error, never "no record": ignoring it would
    /// reopen the loss this record exists to prevent.
    pub fn load(dir: &Path, key: &str, confirmed: &ConfirmedState) -> io::Result<Option<Self>> {
        let path = inflight_path(dir, key)?;
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let record: Self = serde_json::from_slice(&bytes).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} is not a valid in-flight record: {e}", path.display()),
            )
        })?;
        let current = record.seq == confirmed.last_seq + 1
            && record.prev_batch_hash == confirmed.last_batch_hash;
        Ok(current.then_some(record))
    }

    /// Persists the record atomically (temp file, fsync, rename, fsync of the directory).
    pub fn store(&self, dir: &Path, key: &str) -> io::Result<()> {
        let json = serde_json::to_vec(self).map_err(io::Error::other)?;
        write_atomic(
            dir,
            &inflight_path(dir, key)?,
            &format!("{key}.inflight.tmp"),
            &json,
        )
    }

    /// Removes the record once its batch is confirmed. A record that cannot be removed is
    /// harmless: it no longer matches the confirmed state, so [`InFlight::load`] ignores it.
    pub fn clear(dir: &Path, key: &str) {
        if let Ok(path) = inflight_path(dir, key) {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn inflight_path(dir: &Path, key: &str) -> io::Result<PathBuf> {
    safe_state_file_path(dir, key)?;
    Ok(dir.join(format!("{key}.inflight.json")))
}

fn write_atomic(dir: &Path, final_path: &Path, tmp_name: &str, bytes: &[u8]) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let tmp_path = dir.join(tmp_name);
    let mut tmp_file = File::create(&tmp_path)?;
    tmp_file.write_all(bytes)?;
    tmp_file.sync_all()?;
    drop(tmp_file);
    std::fs::rename(&tmp_path, final_path)?;
    File::open(dir)?.sync_all()
}

/// Validates `key` as a safe single path component and returns the state file path
/// `<dir>/<key>.json`. Rejects empty, `.`, `..`, an embedded path separator, or a control
/// character, any of which could otherwise escape `dir` or misbehave as a filename.
fn safe_state_file_path(dir: &Path, key: &str) -> io::Result<PathBuf> {
    if !is_safe_path_component(key) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsafe state key: {key:?}"),
        ));
    }
    Ok(dir.join(format!("{key}.json")))
}

fn is_safe_path_component(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && !id.contains('/')
        && !id.contains('\\')
        && !id.chars().any(|c| c.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = ConfirmedState {
            last_seq: 5,
            last_batch_hash: [7u8; 32],
        };
        state.store(dir.path(), "k1").expect("store");
        let loaded = ConfirmedState::load(dir.path(), "k1")
            .expect("load")
            .expect("present");
        assert_eq!(loaded, state);
    }

    #[test]
    fn a_missing_state_file_is_none_not_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(
            ConfirmedState::load(dir.path(), "never-seen").expect("load"),
            None
        );
    }

    #[test]
    fn load_or_fresh_falls_back_when_nothing_is_persisted() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(
            ConfirmedState::load_or_fresh(dir.path(), "never-seen"),
            ConfirmedState::fresh()
        );
    }

    #[test]
    fn unsafe_keys_are_rejected_before_touching_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fresh = ConfirmedState::fresh();
        for bad_key in ["a/b", "..", ".", "k1\u{0000}bad", "", "a\\b"] {
            assert!(
                ConfirmedState::load(dir.path(), bad_key).is_err(),
                "load should reject {bad_key:?}"
            );
            assert!(
                fresh.store(dir.path(), bad_key).is_err(),
                "store should reject {bad_key:?}"
            );
        }
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(|e| e.ok())
            .collect();
        assert!(entries.is_empty());
    }

    fn record(seq: u64, prev: [u8; 32]) -> InFlight {
        InFlight {
            label: "ssh".into(),
            seq,
            prev_batch_hash: prev,
            lines_read: 7,
            batch_hash: [9u8; 32],
        }
    }

    #[test]
    fn an_in_flight_record_round_trips_and_is_current_only_for_the_next_batch() {
        let dir = tempfile::tempdir().unwrap();
        let confirmed = ConfirmedState {
            last_seq: 4,
            last_batch_hash: [3u8; 32],
        };
        let rec = record(5, [3u8; 32]);
        rec.store(dir.path(), "k").unwrap();
        assert_eq!(
            InFlight::load(dir.path(), "k", &confirmed).unwrap(),
            Some(rec)
        );
        // Confirmed since (the record's batch is now the last confirmed one): ignored.
        let moved_on = ConfirmedState {
            last_seq: 5,
            last_batch_hash: [9u8; 32],
        };
        assert_eq!(InFlight::load(dir.path(), "k", &moved_on).unwrap(), None);
        // Same number, different chain: ignored.
        let other_chain = ConfirmedState {
            last_seq: 4,
            last_batch_hash: [1u8; 32],
        };
        assert_eq!(InFlight::load(dir.path(), "k", &other_chain).unwrap(), None);
    }

    #[test]
    fn a_corrupt_in_flight_record_is_an_error_and_a_missing_one_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let confirmed = ConfirmedState::fresh();
        assert_eq!(InFlight::load(dir.path(), "k", &confirmed).unwrap(), None);
        std::fs::write(dir.path().join("k.inflight.json"), b"{not json").unwrap();
        assert!(InFlight::load(dir.path(), "k", &confirmed).is_err());
        InFlight::clear(dir.path(), "k");
        assert_eq!(InFlight::load(dir.path(), "k", &confirmed).unwrap(), None);
    }
}
