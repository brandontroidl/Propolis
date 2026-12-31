//! Canary credentials: made-up passwords left where an intruder looks for real ones, and the check
//! that recognises one when somebody logs in with it.
//!
//! Each password says who was shown it. It is the reader's address and the place it was planted,
//! encrypted and authenticated with `PROPOLIS_CANARY_KEY` and written as letters and digits. So
//! nothing about what was planted has to be stored or shared: any sensor holding the same key, on
//! this host or another site, recognises a canary by itself and learns which address read it,
//! even when a different one uses it.
//!
//! **The password invariant stands.** A sensor hands the submitted password to [`note`], which
//! either recognises a canary and records where it was planted and who read it, or records
//! nothing. The password itself, canary or not, is never stored or logged.
//!
//! The credentials open nothing: every host they name is this one, and the sensors accept any
//! password anyway. Without a key there are no canaries and the sensors behave as before.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

use sensor_wire::SensorEvent;
use sha2::{Digest, Sha256};

use crate::persona;

pub const ENV_CANARY_KEY: &str = "PROPOLIS_CANARY_KEY";

/// Shortest key accepted: 32 characters, 128 bits when they are hex.
pub const MIN_KEY_LEN: usize = 32;

const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Bytes of authentication tag: a password that is not a canary passes as one with chance 2^-40.
const TAG_LEN: usize = 5;

/// Characters in a canary shown to an IPv4 reader (10 bytes) and to an IPv6 one (14 bytes).
const V4_CHARS: usize = 14;
const V6_CHARS: usize = 19;

/// The most words [`Canaries::find`] tests in one text, so a request full of canary-length words
/// costs a bounded amount of hashing.
const MAX_WORDS_TESTED: usize = 256;

/// Where a canary was planted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// `/.env` on the web server.
    WebEnv,
    /// `/root/.bash_history` in the fake shell.
    ShellHistory,
    /// `/root/.my.cnf` in the fake shell.
    MysqlConfig,
    /// The portal's admin pages and the export they offer.
    PortalAdmin,
    /// The `settings` table behind the MySQL sensor.
    Database,
    /// The portal's settings in the Redis sensor.
    RedisCache,
    /// `/.git/config` on the web server.
    WebGit,
    /// The `settings` table in PostgreSQL.
    Postgres,
}

impl Place {
    const ALL: [Place; 8] = [
        Place::WebEnv,
        Place::ShellHistory,
        Place::MysqlConfig,
        Place::PortalAdmin,
        Place::Database,
        Place::RedisCache,
        Place::WebGit,
        Place::Postgres,
    ];

    fn code(self) -> u8 {
        match self {
            Place::WebEnv => 1,
            Place::ShellHistory => 2,
            Place::MysqlConfig => 3,
            Place::PortalAdmin => 4,
            Place::Database => 5,
            Place::RedisCache => 6,
            Place::WebGit => 7,
            Place::Postgres => 8,
        }
    }

    /// The name an event carries.
    pub fn label(self) -> &'static str {
        match self {
            Place::WebEnv => "web-env",
            Place::ShellHistory => "shell-history",
            Place::MysqlConfig => "mysql-config",
            Place::PortalAdmin => "portal-admin",
            Place::Database => "database",
            Place::RedisCache => "redis-cache",
            Place::WebGit => "web-git",
            Place::Postgres => "postgres",
        }
    }
}

/// A recognised canary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub place: Place,
    /// The address it was shown to; for IPv6 the /64, which is what one reader holds.
    pub read_by: String,
}

/// The key, reduced to a fixed length. Deliberately without `Debug`: it must not reach a log.
pub struct Canaries {
    key: [u8; 32],
}

impl Canaries {
    /// `None` for a key shorter than [`MIN_KEY_LEN`].
    pub fn new(key: &str) -> Option<Self> {
        let key = key.trim();
        (key.len() >= MIN_KEY_LEN).then(|| Self {
            key: Sha256::digest(key.as_bytes()).into(),
        })
    }

    /// SHA-256 over the key, a purpose and the data. The key and purpose have fixed lengths and
    /// every use keeps a prefix or a value nobody can extend, so no HMAC construction is needed.
    fn hash(&self, purpose: &[u8; 4], data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.key);
        h.update(purpose);
        h.update(data);
        h.finalize().into()
    }

    /// The password planted at `place` for `reader`: always the same one, so a reader that looks
    /// twice sees one file.
    pub fn password(&self, place: Place, reader: IpAddr) -> String {
        let mut body = vec![place.code()];
        let chars = match reader.to_canonical() {
            IpAddr::V4(v4) => {
                body.extend_from_slice(&v4.octets());
                V4_CHARS
            }
            IpAddr::V6(v6) => {
                body.extend_from_slice(&v6.octets()[..8]);
                V6_CHARS
            }
        };
        let tag = self.hash(b"tag\0", &body);
        let mask = self.hash(b"mask", &tag[..TAG_LEN]);
        let mut value: u128 = 0;
        for byte in tag[..TAG_LEN]
            .iter()
            .copied()
            .chain(body.iter().zip(mask).map(|(b, m)| b ^ m))
        {
            value = value << 8 | u128::from(byte);
        }
        let mut out = String::with_capacity(chars);
        for _ in 0..chars {
            out.push(char::from(ALPHABET[(value % 62) as usize]));
            value /= 62;
        }
        out
    }

    /// The canary `password` is, if it is one.
    pub fn check(&self, password: &str) -> Option<Hit> {
        let body_len = match password.len() {
            V4_CHARS => 5,
            V6_CHARS => 9,
            _ => return None,
        };
        let mut value: u128 = 0;
        for c in password.bytes().rev() {
            let digit = ALPHABET.iter().position(|&a| a == c)?;
            value = value * 62 + digit as u128;
        }
        let total = TAG_LEN + body_len;
        if value >> (8 * total) != 0 {
            return None;
        }
        let bytes = value.to_be_bytes();
        let (tag, sealed) = bytes[bytes.len() - total..].split_at(TAG_LEN);
        let mask = self.hash(b"mask", tag);
        let body: Vec<u8> = sealed.iter().zip(mask).map(|(b, m)| b ^ m).collect();
        if self.hash(b"tag\0", &body)[..TAG_LEN] != *tag {
            return None;
        }
        let place = Place::ALL.into_iter().find(|p| p.code() == body[0])?;
        let read_by = if let Ok(v4) = <[u8; 4]>::try_from(&body[1..]) {
            Ipv4Addr::from(v4).to_string()
        } else {
            let mut octets = [0u8; 16];
            octets[..8].copy_from_slice(&body[1..]);
            format!("{}/64", Ipv6Addr::from(octets))
        };
        Some(Hit { place, read_by })
    }

    /// The first canary among the words of `text`: a form, a JSON body, a query string.
    pub fn find(&self, text: &str) -> Option<Hit> {
        text.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| matches!(w.len(), V4_CHARS | V6_CHARS))
            .take(MAX_WORDS_TESTED)
            .find_map(|w| self.check(w))
    }

    /// The `/.env` of a small PHP site, as `reader` is shown it.
    pub fn web_env(&self, reader: IpAddr) -> String {
        let password = self.password(Place::WebEnv, reader);
        let host = persona::hostname();
        // Looks like Laravel's own key: 32 bytes in base64. Fixed for a deployment.
        let app_key = base64(&self.hash(b"app\0", b""));
        format!(
            "APP_NAME=Portal\nAPP_ENV=production\nAPP_KEY=base64:{app_key}\nAPP_DEBUG=false\n\
             APP_URL=http://{host}\n\nLOG_CHANNEL=daily\n\n\
             DB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=portal\n\
             DB_USERNAME=deploy\nDB_PASSWORD={password}\n\n\
             CACHE_DRIVER=redis\nSESSION_DRIVER=redis\nREDIS_HOST=127.0.0.1\n\
             REDIS_PASSWORD={password}\nREDIS_PORT=6379\n\n\
             MAIL_MAILER=smtp\nMAIL_HOST=127.0.0.1\nMAIL_PORT=25\nMAIL_USERNAME=deploy\n\
             MAIL_PASSWORD={password}\nMAIL_FROM_ADDRESS=noreply@{host}\n"
        )
    }

    /// The portal checkout's `.git/config`, whose remote carries a password.
    pub fn web_git(&self, reader: IpAddr) -> String {
        format!(
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\
             \tlogallrefupdates = true\n[remote \"origin\"]\n\
             \turl = http://deploy:{}@{}/git/portal.git\n\
             \tfetch = +refs/heads/*:refs/remotes/origin/*\n\
             [branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n",
            self.password(Place::WebGit, reader),
            persona::hostname()
        )
    }

    /// The files planted in the fake shell for `reader`: path, content and mode.
    pub fn shell_files(&self, reader: IpAddr) -> HashMap<&'static str, String> {
        let history = self.password(Place::ShellHistory, reader);
        let mysql = self.password(Place::MysqlConfig, reader);
        HashMap::from([
            (
                "/root/.bash_history",
                format!(
                    "apt update\napt upgrade -y\ndf -h\nsystemctl status nginx\ncd /opt\nls -la\n\
                     redis-cli -a {history} ping\n\
                     sshpass -p {history} ssh deploy@localhost\ntail -n 50 /var/log/syslog\nexit\n"
                ),
            ),
            (
                "/root/.my.cnf",
                format!("[client]\nuser=deploy\npassword={mysql}\nhost=127.0.0.1\n"),
            ),
            // The site the HTTP sensor serves, as the same reader sees it over HTTP.
            ("/var/www/portal/.env", self.web_env(reader)),
            ("/var/www/portal/.git/HEAD", GIT_HEAD.to_string()),
            ("/var/www/portal/.git/config", self.web_git(reader)),
        ])
    }
}

/// The branch the portal checkout is on.
pub const GIT_HEAD: &str = "ref: refs/heads/main\n";

pub(crate) fn base64(bytes: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(B64[(n >> (18 - 6 * i) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

static ACTIVE: OnceLock<Option<Canaries>> = OnceLock::new();
static INSTALLED: OnceLock<Canaries> = OnceLock::new();

/// This process's canaries, or `None` when no key is set. Read from the environment once. A key
/// that is too short is reported and leaves them off: a guessable key would let anyone tell a
/// canary from a real password.
pub fn active() -> Option<&'static Canaries> {
    if let Some(installed) = INSTALLED.get() {
        return Some(installed);
    }
    ACTIVE
        .get_or_init(|| {
            let key = std::env::var(ENV_CANARY_KEY).ok()?;
            if key.trim().is_empty() {
                return None;
            }
            let canaries = Canaries::new(&key);
            if canaries.is_none() {
                tracing::error!(
                    "{ENV_CANARY_KEY} is shorter than {MIN_KEY_LEN} characters; canary credentials are off"
                );
            }
            canaries
        })
        .as_ref()
}

/// Use `canaries` instead of the environment's, for the rest of this process. For tests.
#[doc(hidden)]
pub fn install(canaries: Canaries) {
    let _ = INSTALLED.set(canaries);
}

/// Record on `event` that `password` was a canary, if it was. Anything else leaves no trace.
pub fn note(event: &mut SensorEvent, password: &[u8]) {
    if let Some(hit) = recognise(password) {
        record(&mut event.metadata, &hit);
    }
}

/// The canary `password` is, for a parser that drops the password before its event exists.
pub fn recognise(password: &[u8]) -> Option<Hit> {
    active()?.check(std::str::from_utf8(password).ok()?.trim())
}

/// Write `hit` into an event's metadata.
pub fn record(metadata: &mut serde_json::Value, hit: &Hit) {
    metadata["canary"] = serde_json::json!({
        "planted": hit.place.label(),
        "read_by": hit.read_by,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    fn canaries() -> Canaries {
        Canaries::new(KEY).unwrap()
    }

    #[test]
    fn a_canary_names_its_place_and_reader_to_any_holder_of_the_key() {
        for place in Place::ALL {
            for (reader, read_by) in [
                ("203.0.113.5", "203.0.113.5"),
                ("0.0.0.0", "0.0.0.0"),
                ("255.255.255.255", "255.255.255.255"),
                ("::ffff:203.0.113.5", "203.0.113.5"),
                ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"),
            ] {
                let password = canaries().password(place, reader.parse().unwrap());
                assert!(password.bytes().all(|b| b.is_ascii_alphanumeric()));
                // Another site: same key, nothing else shared.
                let hit = canaries().check(&password).unwrap();
                assert_eq!((hit.place, hit.read_by.as_str()), (place, read_by));
            }
        }
    }

    #[test]
    fn nothing_else_is_taken_for_a_canary() {
        let c = canaries();
        let real = c.password(Place::WebEnv, "203.0.113.5".parse().unwrap());
        // Every one-character change.
        for i in 0..real.len() {
            for &a in ALPHABET {
                let mut p = real.clone().into_bytes();
                if p[i] != a {
                    p[i] = a;
                    assert_eq!(c.check(std::str::from_utf8(&p).unwrap()), None);
                }
            }
        }
        for p in [
            "",
            "hunter2",
            "zzzzzzzzzzzzzz",
            "zzzzzzzzzzzzzzzzzzz",
            "admin!admin!12",
        ] {
            assert_eq!(c.check(p), None, "{p}");
        }
        let other = Canaries::new("another key, long enough to be one").unwrap();
        assert_eq!(other.check(&real), None);
        assert!(Canaries::new("short").is_none());
    }

    #[test]
    fn a_canary_is_found_in_a_form_and_in_json() {
        let c = canaries();
        let p = c.password(Place::MysqlConfig, "203.0.113.5".parse().unwrap());
        for text in [
            format!("log=deploy&pwd={p}&wp-submit=1"),
            format!(r#"{{"user":"deploy","pass":"{p}"}}"#),
        ] {
            assert_eq!(c.find(&text).unwrap().place, Place::MysqlConfig);
        }
        assert_eq!(c.find("log=deploy&pwd=hunter2"), None);
    }

    #[test]
    fn the_planted_files_carry_canaries_and_name_no_other_host() {
        let c = canaries();
        let reader = "203.0.113.5".parse().unwrap();
        let env = c.web_env(reader);
        assert_eq!(c.find(&env).unwrap().place, Place::WebEnv);
        for line in env.lines().filter(|l| l.contains("_HOST=")) {
            assert!(line.ends_with("=127.0.0.1"), "{line}");
        }
        assert!(!env.contains("AWS"));
        for (path, text) in c.shell_files(reader) {
            if text == GIT_HEAD {
                continue;
            }
            assert_eq!(c.find(&text).unwrap().read_by, "203.0.113.5", "{path}");
        }
        assert_eq!(base64(b"any carnal pleas"), "YW55IGNhcm5hbCBwbGVhcw==");
    }
}
