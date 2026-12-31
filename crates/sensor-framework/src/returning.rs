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
//! It lives in one process. The databases and Redis keys also go to the host's other sensors
//! through [`crate::shared`], and whichever sensor's state is newest is the one shown; files do not.

use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::session_memory::unaccounted;
use crate::{decoy_pg, decoy_sql, shared};

/// How long after its last change an address finds things as it left them.
pub const KEPT_FOR: Duration = Duration::from_secs(6 * 60 * 60);

static ON: AtomicBool = AtomicBool::new(false);

/// Keep changes from now on, for the life of the process.
pub fn enable() {
    ON.store(true, Ordering::Relaxed);
}

/// [`enable`], and share the databases, the Redis keys and the HTTP visits with the other sensors
/// under `dir`, as `sensor`.
pub fn enable_shared(dir: &Path, sensor: &str) {
    enable();
    shared::enable(dir, sensor);
}

/// One kind of state, by the address it is kept for. The address changed longest ago makes room.
pub struct Kept<T> {
    entries: Mutex<Vec<(IpAddr, Instant, i64, T)>>,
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
        self.get_at(reader, Instant::now()).map(|(_, state)| state)
    }

    /// With when it was put, in milliseconds since 1970.
    pub fn dated(&self, reader: IpAddr) -> Option<(i64, T)> {
        self.get_at(reader, Instant::now())
    }

    /// Returns when it was put. What is shared of it carries that same time, so that this copy,
    /// which is the whole one, is not taken for the older.
    pub fn put(&self, reader: IpAddr, state: &T) -> i64 {
        let at = shared::now();
        if ON.load(Ordering::Relaxed) {
            self.put_at(reader, state, Instant::now(), at);
        }
        at
    }

    fn get_at(&self, reader: IpAddr, now: Instant) -> Option<(i64, T)> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .iter()
            .find(|e| e.0 == reader && now.saturating_duration_since(e.1) < KEPT_FOR)
            .map(|e| (e.2, e.3.clone()))
    }

    /// The copy belongs to no session: it outlives the one that made it.
    fn put_at(&self, reader: IpAddr, state: &T, now: Instant, at: i64) {
        unaccounted(|| {
            let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            entries.retain(|e| e.0 != reader && now.saturating_duration_since(e.1) < KEPT_FOR);
            if entries.len() >= self.most {
                // In the order they were last changed, so the first is the oldest.
                entries.remove(0);
            }
            entries.push((reader, now, at, state.clone()));
        });
    }
}

/// Each holds at most the byte budget of one session (64 KiB) and its copies of the decoy's tables.
static MYSQL: Kept<decoy_sql::Session> = Kept::new(256);
static POSTGRES: Kept<decoy_pg::Session> = Kept::new(128);
/// Redis keys, for the shell's `redis-cli`.
static REDIS_CLI: Kept<Vec<(String, String)>> = Kept::new(256);

/// The MySQL server as `reader` last left it, through any port or shell.
pub fn left_mysql(reader: IpAddr) -> Option<decoy_sql::Session> {
    let own = MYSQL.dated(reader);
    shared::newest(shared::MYSQL, reader, own.as_ref().map(|o| o.0))
        .and_then(|(_, left)| decoy_sql::Session::from_left(reader, left))
        .or(own.map(|o| o.1))
}

pub fn keep_mysql(reader: IpAddr, server: &decoy_sql::Session) {
    let at = MYSQL.put(reader, server);
    shared::put(shared::MYSQL, reader, &server.left(), at);
}

/// The same of PostgreSQL.
pub fn left_postgres(reader: IpAddr) -> Option<decoy_pg::Session> {
    let own = POSTGRES.dated(reader);
    shared::newest(shared::POSTGRES, reader, own.as_ref().map(|o| o.0))
        .and_then(|(_, left)| decoy_pg::Session::from_left(reader, left))
        .or(own.map(|o| o.1))
}

pub fn keep_postgres(reader: IpAddr, server: &decoy_pg::Session) {
    let at = POSTGRES.put(reader, server);
    shared::put(shared::POSTGRES, reader, &server.left(), at);
}

/// Every key of the Redis server, for the shell's `redis-cli`.
pub fn left_redis(reader: IpAddr) -> Option<Vec<(String, String)>> {
    let own = REDIS_CLI.dated(reader);
    shared_redis(reader, own.as_ref().map(|o| o.0)).or(own.map(|o| o.1))
}

pub fn keep_redis(reader: IpAddr, keys: &Vec<(String, String)>) {
    let at = REDIS_CLI.put(reader, keys);
    share_redis(reader, keys, at);
}

/// The keys another sensor left after `than`, for the Redis sensor, which keeps its own.
pub fn shared_redis(reader: IpAddr, than: Option<i64>) -> Option<Vec<(String, String)>> {
    let (_, mut keys) = shared::newest::<Vec<(String, String)>>(shared::REDIS, reader, than)?;
    if keys.len() > 256 || !keys.iter().all(|(k, _)| shared::plain(k, 512)) {
        return None;
    }
    // A password someone set is not shared; the decoy's own are the reader's to have.
    let decoys = crate::decoy::cache(reader);
    for (key, value) in &mut keys {
        if value.is_empty()
            && let Some((_, own)) = decoys.iter().find(|(k, _)| k == key)
        {
            value.clone_from(own);
        }
    }
    Some(keys)
}

/// Share the keys as they were at `at`, the values of the decoy's own and of secret names left out.
pub fn share_redis(reader: IpAddr, keys: &[(String, String)], at: i64) {
    let decoys = crate::decoy::cache(reader);
    let keys: Vec<(&str, &str)> = keys
        .iter()
        .map(|pair| {
            let (key, value) = pair;
            let hidden = shared::secret_name(key) || decoys.contains(pair);
            (key.as_str(), if hidden { "" } else { value.as_str() })
        })
        .collect();
    shared::put(shared::REDIS, reader, &keys, at);
}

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

        let state = |of, now| kept.get_at(of, now).map(|(_, state)| state);
        kept.put_at(ip(1), &1, start, 0);
        kept.put_at(ip(2), &2, start, 0);
        assert_eq!(state(ip(1), start), Some(1));
        assert_eq!(state(ip(3), start), None);
        assert_eq!(state(ip(1), start + KEPT_FOR), None);
        // A change renews an address, so the other makes room.
        kept.put_at(ip(1), &10, start, 0);
        kept.put_at(ip(3), &3, start, 0);
        assert_eq!(state(ip(2), start), None);
        assert_eq!(state(ip(1), start), Some(10));
        assert_eq!(state(ip(3), start), Some(3));
    }
}
