//! What a visitor changed, for when the same address comes back.
//!
//! A ransom script drops the tables, disconnects, and connects again to check; an intruder adds a
//! key and logs in to try it. A host that has forgotten in between is a decoy. So the databases,
//! the Redis keys and the shell's written files are kept for the address that changed them, in
//! memory, for [`KEPT_FOR`], and every other address goes on seeing the host as it was built.
//!
//! Off until [`enable`]: the sensor binaries turn it on, and a test process, whose clients all
//! come from one address, starts every session clean.
//!
//! It lives in one process, so the MySQL and PostgreSQL ports (one sensor) share it, and the SSH
//! shell and the MySQL port (two sensors, two accounts, no common directory) do not.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::session_memory::unaccounted;
use crate::{decoy_pg, decoy_sql};

/// How long after its last change an address finds things as it left them.
pub const KEPT_FOR: Duration = Duration::from_secs(6 * 60 * 60);

static ON: AtomicBool = AtomicBool::new(false);

/// Keep changes from now on, for the life of the process.
pub fn enable() {
    ON.store(true, Ordering::Relaxed);
}

/// One kind of state, by the address it is kept for. The address changed longest ago makes room.
pub struct Kept<T> {
    entries: Mutex<Vec<(IpAddr, Instant, T)>>,
    most: usize,
}

impl<T: Clone> Kept<T> {
    pub const fn new(most: usize) -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            most,
        }
    }

    pub fn get(&self, reader: IpAddr) -> Option<T> {
        self.get_at(reader, Instant::now())
    }

    pub fn put(&self, reader: IpAddr, state: &T) {
        if ON.load(Ordering::Relaxed) {
            self.put_at(reader, state, Instant::now());
        }
    }

    fn get_at(&self, reader: IpAddr, now: Instant) -> Option<T> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .iter()
            .find(|e| e.0 == reader && now.saturating_duration_since(e.1) < KEPT_FOR)
            .map(|e| e.2.clone())
    }

    /// The copy belongs to no session: it outlives the one that made it.
    fn put_at(&self, reader: IpAddr, state: &T, now: Instant) {
        unaccounted(|| {
            let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            entries.retain(|e| e.0 != reader && now.saturating_duration_since(e.1) < KEPT_FOR);
            if entries.len() >= self.most {
                // In the order they were last changed, so the first is the oldest.
                entries.remove(0);
            }
            entries.push((reader, now, state.clone()));
        });
    }
}

/// Each holds at most the byte budget of one session (64 KiB) and its copies of the decoy's tables.
pub static MYSQL: Kept<decoy_sql::Session> = Kept::new(256);
pub static POSTGRES: Kept<decoy_pg::Session> = Kept::new(128);
/// Redis keys, for the shell's `redis-cli`.
pub static REDIS_CLI: Kept<Vec<(String, String)>> = Kept::new(256);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_is_kept_for_its_own_address_until_it_is_old_or_crowded_out() {
        let kept: Kept<u32> = Kept::new(2);
        let ip = |n: u8| IpAddr::from([203, 0, 113, n]);
        let start = Instant::now();
        // Off, nothing is kept.
        kept.put(ip(1), &1);
        assert_eq!(kept.get(ip(1)), None);

        kept.put_at(ip(1), &1, start);
        kept.put_at(ip(2), &2, start);
        assert_eq!(kept.get_at(ip(1), start), Some(1));
        assert_eq!(kept.get_at(ip(3), start), None);
        assert_eq!(kept.get_at(ip(1), start + KEPT_FOR), None);
        // A change renews an address, so the other makes room.
        kept.put_at(ip(1), &10, start);
        kept.put_at(ip(3), &3, start);
        assert_eq!(kept.get_at(ip(2), start), None);
        assert_eq!(kept.get_at(ip(1), start), Some(10));
        assert_eq!(kept.get_at(ip(3), start), Some(3));
    }
}
