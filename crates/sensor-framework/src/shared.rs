//! What one sensor lets the others know, so that the host an address sees is one host: a table
//! dropped through the MySQL port is gone from the SSH shell's `mysql`, and the shell's nginx log
//! has the visits the address made over HTTP.
//!
//! The sensors are separate services under separate accounts, and stay so. Each that takes part
//! owns one directory, `<dir>/<sensor>`, which it alone can write, with one file in it that the
//! others can read (`deploy/provision.sh`, group `propolis-shared`). It appends lines of
//! `ADDRESS MILLISECONDS KIND JSON`, and only names, rows and visits: never a submitted password
//! ([`secret_name`]), never a captured file.
//!
//! A reader trusts nothing in it. The file must be a plain file of at most [`MAX_FILE`] bytes; a
//! kind counts only in the file of a sensor that has it ([`SENSORS`]); and every value is checked
//! before the decoys use it. So a sensor that has been taken over can show an intruder a false
//! table or log line, and nothing more.
//!
//! Off until [`crate::returning::enable_shared`], and whenever the directory is missing.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::returning::KEPT_FOR;
use crate::session_memory::unaccounted;

/// Where `deploy/provision.sh` makes the directories.
pub const DEFAULT_DIR: &str = "/var/lib/propolis/shared";
const FILE_NAME: &str = "state";

/// The largest file, which is then rewritten with what still counts.
const MAX_FILE: u64 = 512 * 1024;
/// What a rewrite keeps, newest first.
const MAX_LIVE: usize = 256 * 1024;
/// One line. A larger state is not shared.
const MAX_LINE: usize = 32 * 1024;
/// Bytes a second a sensor writes on average, whatever its visitors do, and the most at once.
const RATE: usize = 16 * 1024;
const BURST: usize = 256 * 1024;
/// Visits remembered of one address.
pub const MAX_VISITS: usize = 40;

pub(crate) const MYSQL: &str = "mysql";
pub(crate) const POSTGRES: &str = "postgres";
pub(crate) const REDIS: &str = "redis";
const VISIT: &str = "visit";

/// Each sensor that takes part, and the kinds its file is read for.
const SENSORS: [(&str, &[&str]); 5] = [
    ("cred", &[MYSQL, POSTGRES]),
    ("http", &[VISIT]),
    ("redis", &[REDIS]),
    ("ssh", &[MYSQL, POSTGRES, REDIS]),
    ("telnet", &[MYSQL, POSTGRES, REDIS]),
];

/// Milliseconds since 1970, on the clock every sensor of the host shares.
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn kept_ms() -> i64 {
    i64::try_from(KEPT_FOR.as_millis()).unwrap_or(i64::MAX)
}

/// Whether a column, key or parameter of this name holds a password or the like, whose value a
/// visitor may have submitted and which is therefore not shared.
pub(crate) fn secret_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["pass", "pwd", "secret", "token", "auth", "credential"]
        .iter()
        .any(|word| name.contains(word))
        || name == "pw"
}

/// A name or text no protocol's framing can be broken with.
pub(crate) fn plain(text: &str, most: usize) -> bool {
    text.len() <= most && !text.chars().any(char::is_control)
}

/// One HTTP request as nginx logs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Visit {
    /// `GET /admin HTTP/1.1`, already escaped as nginx escapes it.
    pub request: String,
    pub status: u16,
    pub size: u64,
    pub referer: String,
    pub agent: String,
}

/// `text` as nginx writes a variable in its log: `"`, `\` and every byte outside printable ASCII
/// as `\xHH`, and `-` for none. Cut to `most` characters.
pub fn log_text(text: &str, most: usize) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        let piece = match b {
            b'"' | b'\\' | 0..=0x1f | 0x7f..=0xff => format!("\\x{b:02X}"),
            _ => char::from(b).to_string(),
        };
        if out.len() + piece.len() > most {
            break;
        }
        out.push_str(&piece);
    }
    if out.is_empty() {
        out.push('-');
    }
    out
}

/// One sensor's part: its own file and every sensor's.
struct Share {
    dir: PathBuf,
    writer: Mutex<Writer>,
    /// The text of each of [`SENSORS`]' files when it was last read, and which file that was.
    read: Mutex<[Seen; SENSORS.len()]>,
}

#[derive(Default)]
struct Seen {
    /// Inode, length and modification time.
    of: (u64, u64, i64),
    text: Arc<str>,
}

struct Writer {
    path: PathBuf,
    allowance: usize,
    refilled: Instant,
}

static SHARE: OnceLock<Share> = OnceLock::new();

/// Take part as `sensor`, if its directory is there and can be written.
pub(crate) fn enable(dir: &Path, sensor: &str) {
    match Share::open(dir, sensor) {
        Ok(share) => {
            let _ = SHARE.set(share);
        }
        Err(error) => tracing::info!(
            dir = %dir.display(), %error,
            "nothing is shared with the other sensors; each remembers a visitor on its own"
        ),
    }
}

pub(crate) fn put<T: Serialize>(kind: &str, reader: IpAddr, state: &T, at: i64) {
    if let Some(share) = SHARE.get() {
        unaccounted(|| share.put(kind, reader, state, at));
    }
}

/// The newest state of `kind` any sensor left for `reader`, and when, if that is after `than`.
pub(crate) fn newest<T: DeserializeOwned>(
    kind: &str,
    reader: IpAddr,
    than: Option<i64>,
) -> Option<(i64, T)> {
    let share = SHARE.get()?;
    let (at, json) = unaccounted(|| share.lines(kind, reader, now()).pop())?;
    if than.is_some_and(|than| at <= than) {
        return None;
    }
    Some((at, serde_json::from_str(&json).ok()?))
}

/// Note a request `reader` made over HTTP.
pub fn visited(reader: IpAddr, visit: &Visit) {
    put(VISIT, reader, visit, now());
}

/// The last requests `reader` made over HTTP, oldest first, with their times in milliseconds.
pub fn visits(reader: IpAddr) -> Vec<(i64, Visit)> {
    let Some(share) = SHARE.get() else {
        return Vec::new();
    };
    share.visits(reader, now())
}

impl Share {
    fn open(dir: &Path, sensor: &str) -> std::io::Result<Self> {
        let path = dir.join(sensor).join(FILE_NAME);
        append(&path, b"")?;
        Ok(Self {
            dir: dir.to_path_buf(),
            writer: Mutex::new(Writer {
                path,
                allowance: BURST,
                refilled: Instant::now(),
            }),
            read: Mutex::default(),
        })
    }

    fn put<T: Serialize>(&self, kind: &str, reader: IpAddr, state: &T, at: i64) {
        let Ok(json) = serde_json::to_string(state) else {
            return;
        };
        let line = format!("{reader} {at} {kind} {json}\n");
        if line.len() > MAX_LINE {
            return;
        }
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(error) = writer.write(&line, at) {
            tracing::warn!(%error, "could not write what is shared with the other sensors");
        }
    }

    /// The JSON of each line of `kind` for `reader`, oldest first.
    fn lines(&self, kind: &str, reader: IpAddr, now: i64) -> Vec<(i64, String)> {
        let mut found: Vec<(i64, String)> = Vec::new();
        for (n, (sensor, kinds)) in SENSORS.iter().enumerate() {
            if !kinds.contains(&kind) {
                continue;
            }
            let text = self.text(n, sensor);
            found.extend(
                live(&text, now)
                    .filter(|l| l.kind == kind && l.reader == reader)
                    .map(|l| (l.at, l.json.to_string())),
            );
        }
        found.sort_by_key(|(at, _)| *at);
        found
    }

    fn visits(&self, reader: IpAddr, now: i64) -> Vec<(i64, Visit)> {
        let mut all: Vec<(i64, Visit)> = unaccounted(|| self.lines(VISIT, reader, now))
            .into_iter()
            .filter_map(|(at, json)| Some((at, serde_json::from_str::<Visit>(&json).ok()?)))
            .filter(|(_, v)| {
                [&v.request, &v.referer, &v.agent]
                    .iter()
                    .all(|text| plain(text, 1024) && text.is_ascii() && !text.contains('"'))
            })
            .collect();
        all.drain(..all.len().saturating_sub(MAX_VISITS));
        all
    }

    /// The file of the `n`th sensor, read again only when it has changed.
    fn text(&self, n: usize, sensor: &str) -> Arc<str> {
        let path = self.dir.join(sensor).join(FILE_NAME);
        let mut read = self.read.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(seen) = read.get_mut(n) else {
            return Arc::default();
        };
        // Opened before it is looked at, and without waiting: the name may be a link or a pipe.
        let opened = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .and_then(|file| Ok((file.metadata()?, file)));
        let Ok((meta, file)) = opened else {
            *seen = Seen::default();
            return Arc::default();
        };
        if !meta.is_file() || meta.len() > MAX_FILE {
            *seen = Seen::default();
            return Arc::default();
        }
        let of = (
            meta.ino(),
            meta.len(),
            meta.mtime()
                .saturating_mul(1_000_000_000)
                .saturating_add(meta.mtime_nsec()),
        );
        if seen.of != of {
            let mut bytes = Vec::new();
            let whole = file.take(meta.len()).read_to_end(&mut bytes).is_ok();
            *seen = Seen {
                of,
                text: match whole {
                    true => String::from_utf8_lossy(&bytes).into(),
                    false => Arc::default(),
                },
            };
        }
        Arc::clone(&seen.text)
    }
}

impl Writer {
    fn write(&mut self, line: &str, at: i64) -> std::io::Result<()> {
        let elapsed = self.refilled.elapsed().as_millis();
        let earned = usize::try_from(elapsed).unwrap_or(BURST).min(1_000_000) * RATE / 1000;
        if earned > 0 {
            self.allowance = self.allowance.saturating_add(earned).min(BURST);
            self.refilled = Instant::now();
        }
        let Some(left) = self.allowance.checked_sub(line.len()) else {
            return Ok(());
        };
        self.allowance = left;
        let size = std::fs::metadata(&self.path).map_or(0, |m| m.len());
        if size + line.len() as u64 <= MAX_FILE {
            return append(&self.path, line.as_bytes());
        }
        let mut old = Vec::new();
        File::open(&self.path)?
            .take(MAX_FILE)
            .read_to_end(&mut old)?;
        let mut kept = compacted(&String::from_utf8_lossy(&old), at);
        kept.push_str(line);
        let fresh = self.path.with_extension("new");
        // Its own directory, so the name can only be left over from a rewrite that was cut short.
        let _ = std::fs::remove_file(&fresh);
        append(&fresh, kept.as_bytes())?;
        std::fs::rename(&fresh, &self.path)
    }
}

/// Add to the file at `path`, which is made if need be. The directory gives it its group.
fn append(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?
        .write_all(bytes)
}

struct Line<'a> {
    reader: IpAddr,
    at: i64,
    kind: &'a str,
    json: &'a str,
    whole: &'a str,
}

/// The well-formed lines young enough to count. One still being written has no end yet.
fn live(text: &str, now: i64) -> impl Iterator<Item = Line<'_>> {
    text.split_inclusive('\n').filter_map(move |whole| {
        let mut words = whole.strip_suffix('\n')?.splitn(4, ' ');
        let line = Line {
            reader: words.next()?.parse().ok()?,
            at: words.next()?.parse().ok()?,
            kind: words.next()?,
            json: words.next()?,
            whole,
        };
        let age = now.checked_sub(line.at)?;
        // A little ahead is the clock being set; far ahead is a lie that would never age.
        (whole.len() <= MAX_LINE && (-5_000..kept_ms()).contains(&age)).then_some(line)
    })
}

/// The lines a rewrite keeps: the newest state of each kind for each address, its last
/// [`MAX_VISITS`] visits, and of those the newest [`MAX_LIVE`] bytes.
fn compacted(text: &str, now: i64) -> String {
    let lines: Vec<Line<'_>> = live(text, now).collect();
    let mut seen: std::collections::HashMap<(IpAddr, &str), usize> = Default::default();
    let mut size = 0;
    let mut kept: Vec<&str> = Vec::new();
    for line in lines.iter().rev() {
        let count = seen.entry((line.reader, line.kind)).or_default();
        *count += 1;
        if *count > if line.kind == VISIT { MAX_VISITS } else { 1 } {
            continue;
        }
        size += line.whole.len();
        if size > MAX_LIVE {
            break;
        }
        kept.push(line.whole);
    }
    kept.reverse();
    kept.concat()
}

#[cfg(test)]
#[path = "shared_tests.rs"]
mod tests;
