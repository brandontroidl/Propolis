//! In-memory fake filesystem backing the fake shell's `cat`/`ls` canned responses (Task 13). See
//! "Fake shell" in `internal/design/02-sensor-framework.md`. Every path here is static content
//! baked in at construction - there is no real filesystem underneath, so there is nothing for an
//! attacker's path argument to traverse into, and every session gets an identical, fresh
//! snapshot with no state leaking from one attacker to the next.
//!
//! Every file is internally consistent with one fictional host (hostname `server01`, Ubuntu
//! 22.04 "Jammy", kernel matching `/proc/version`): the detectability section of the design doc
//! calls out "not contradicting oneself" as the realistic bar this layer clears, so `/etc/hosts`,
//! `/etc/hostname`, and `/etc/os-release` all agree with each other rather than being independent
//! guesses. No content anywhere references a real public address: every IP is loopback or an
//! IPv6 multicast/link-local group, never a routable address of any kind - stricter than the
//! RFC 5737/RFC 1918 documentation-only ranges this project's *emitted events* use, since a
//! plain default `/etc/hosts` has no routable address in it at all.
//!
//! The model is one node type over two layers: an immutable persona [`Snapshot`] built at
//! construction, and a per-session overlay of created nodes and tombstones. Paths given to the
//! public methods are logical (symlinks unresolved); every content, directory and exec operation
//! resolves them to a physical path first, so `/bin/busybox` and `/usr/bin/busybox` are one file.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use crate::binaries::{self, BinaryImage};
use crate::budget::{BudgetError, BudgetLimits, ConnectionBudget, FsCounters};
use crate::elf_body::ElfBody;
use crate::etc;
use crate::persona;
use crate::returning::Kept;

/// Unix seconds stamped on every baked node (2024-01-01T00:00:00Z). Persona data: invisible until
/// a `stat` is modeled, and kept a constant so this module never reads the clock.
pub const PERSONA_MTIME: i64 = 1_704_067_200;

/// Upper bound on the bytes one `read_all` returns. The connection's cumulative output is bounded
/// separately, by the egress budget each transport charges.
pub const READ_CAP: u64 = 1 << 20;

/// Symlinks followed while resolving one path before giving up with `ELOOP` (Linux's
/// `MAXSYMLINKS`).
const MAX_SYMLINK_HOPS: u32 = 40;

const MODE_FILE: u32 = 0o100_644;
const MODE_REGULAR: u32 = 0o100_000;
const MODE_EXECUTABLE: u32 = 0o100_755;
const MODE_DIRECTORY: u32 = 0o040_755;
const MODE_SYMLINK: u32 = 0o120_777;
const MODE_DEVICE: u32 = 0o020_666;
const EXEC_BITS: u32 = 0o111;

/// Seeds for the two random devices, so `cat /dev/urandom` is deterministic per session.
const RANDOM_SEED: u64 = 0x5eed_0001;
const URANDOM_SEED: u64 = 0x5eed_0002;

/// One filesystem object. Size is always derived (a `Regular`'s blob length, a symlink's target
/// length, zero for the rest), never stored.
#[derive(Debug, Clone)]
pub struct Node {
    pub kind: NodeKind,
    pub meta: Metadata,
}

#[derive(Debug, Clone)]
pub enum NodeKind {
    Regular(Blob),
    Directory(DirListing),
    Symlink { target: String },
    Device(Device),
}

/// Static child names of a modeled directory. Overlay-created children are merged at list time,
/// never stored here, so a snapshot's listing is immutable.
#[derive(Debug, Clone)]
pub struct DirListing {
    entries: Vec<String>,
}

impl DirListing {
    pub fn entries(&self) -> &[String] {
        &self.entries
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Device {
    /// Reads EOF, discards writes.
    Null,
    /// Reads zeros, discards writes.
    Zero,
    /// Reads zeros, refuses writes with `ENOSPC`.
    Full,
    /// Reads a deterministic counter-mode stream, discards writes.
    Random,
    Urandom,
    /// Reads EOF, discards writes.
    Tty,
    /// `/dev/fd/N` behaviour, reserved for the fd table; nothing constructs it yet.
    FdLink(u8),
}

impl Device {
    fn read(self, off: u64, max_len: u64) -> Vec<u8> {
        let len = usize::try_from(max_len.min(READ_CAP)).unwrap_or(0);
        match self {
            Device::Null | Device::Tty | Device::FdLink(_) => Vec::new(),
            Device::Zero | Device::Full => vec![0; len],
            Device::Random | Device::Urandom => {
                let seed = if self == Device::Random {
                    RANDOM_SEED
                } else {
                    URANDOM_SEED
                };
                (0..len)
                    .map(|i| counter_byte(seed, off.saturating_add(i as u64)))
                    .collect()
            }
        }
    }

    fn write(self) -> Result<(), FsError> {
        match self {
            Device::Full => Err(FsError::NoSpace),
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Metadata {
    /// Full `st_mode`, type bits included (`0o100_644` file, `0o040_755` directory).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Unix seconds.
    pub mtime: i64,
}

/// The kind of a node as `stat` reports it. Every modeled device is a character device; the box
/// models no block device, FIFO or socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Regular,
    Directory,
    Symlink,
    CharDevice,
}

/// What [`FakeFs::stat`] reports: the node's metadata, its size, and the policy of the mount its
/// physical path sits on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    pub kind: FileKind,
    /// Full `st_mode`, type bits included.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
    /// A regular file's length, a symlink's target length, zero for the rest.
    pub size: u64,
    /// The node's mount is `ro`: nothing under it can be written.
    pub read_only: bool,
    /// The node's mount is `noexec`: a file under it cannot be executed.
    pub no_exec: bool,
    /// Where the node lives once every link is followed. Two paths name one file exactly when
    /// this is equal.
    pub physical: String,
}

impl Metadata {
    fn root_owned(mode: u32) -> Self {
        Self {
            mode,
            uid: 0,
            gid: 0,
            mtime: PERSONA_MTIME,
        }
    }
}

impl Node {
    pub fn regular(blob: Blob, mode: u32) -> Self {
        Self {
            kind: NodeKind::Regular(blob),
            meta: Metadata::root_owned(mode),
        }
    }

    pub fn directory(entries: Vec<String>) -> Self {
        Self {
            kind: NodeKind::Directory(DirListing { entries }),
            meta: Metadata::root_owned(MODE_DIRECTORY),
        }
    }

    pub fn symlink(target: &str) -> Self {
        Self {
            kind: NodeKind::Symlink {
                target: target.to_string(),
            },
            meta: Metadata::root_owned(MODE_SYMLINK),
        }
    }

    pub fn device(device: Device) -> Self {
        Self {
            kind: NodeKind::Device(device),
            meta: Metadata::root_owned(MODE_DEVICE),
        }
    }
}

/// Bytes of the recorded header every synthetic executable starts with.
pub const ELF_HEADER_LEN: usize = 64;

/// A synthetic executable: a recorded header, then a body generated from it out to `len`
/// ([`crate::elf_body`]). The whole file is this description, so it costs the same to hold
/// whatever its size, and any range of it costs only the bytes asked for.
///
/// The first newline a line-reading command meets is one the header carries or the one at
/// `newline_at`; with neither, wherever the generated body puts its first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfImage {
    pub header: [u8; ELF_HEADER_LEN],
    pub len: u64,
    /// The offset, at or past the header, of the image's first `0x0a`.
    pub newline_at: Option<u64>,
    /// The program the image is: it seeds the body and picks the strings its `.rodata` holds.
    pub name: &'static str,
}

impl ElfImage {
    /// Byte `index` of the file; meaningful for `index < len`. Builds the layout each call: read
    /// a range through [`ElfImage::body`] instead.
    pub fn byte_at(&self, index: u64) -> u8 {
        self.body().byte_at(index)
    }

    /// The generated content, laid out once for any number of reads.
    pub fn body(&self) -> ElfBody {
        ElfBody::new(self)
    }
}

/// Bounded byte content of a regular file. Baked files are one small `Bytes` piece; `Fill`,
/// `Counter` and `Elf` are large synthetic bodies with O(1) storage.
#[derive(Debug, Clone)]
pub struct Blob {
    /// Invariant: `len` is the sum of the pieces' lengths; at most 64 pieces.
    pieces: Vec<Piece>,
    len: u64,
}

#[derive(Debug, Clone)]
enum Piece {
    Bytes(Arc<Vec<u8>>),
    Fill { byte: u8, len: u64 },
    Counter { seed: u64, len: u64 },
    Elf(ElfImage),
}

impl Piece {
    fn len(&self) -> u64 {
        match self {
            Piece::Bytes(bytes) => bytes.len() as u64,
            Piece::Fill { len, .. } | Piece::Counter { len, .. } => *len,
            Piece::Elf(image) => image.len,
        }
    }

    /// Append the bytes at piece-local offsets `[from, to)`; `to` is at most `self.len()`.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn append_range(&self, from: u64, to: u64, out: &mut Vec<u8>) {
        match self {
            Piece::Bytes(bytes) => {
                let from = usize::try_from(from).unwrap_or(usize::MAX);
                let to = usize::try_from(to).unwrap_or(usize::MAX);
                if let Some(slice) = bytes.get(from..to) {
                    out.extend_from_slice(slice);
                }
            }
            Piece::Fill { byte, .. } => {
                let n = usize::try_from(to.saturating_sub(from)).unwrap_or(0);
                out.resize(out.len().saturating_add(n), *byte);
            }
            Piece::Counter { seed, .. } => {
                out.extend((from..to).map(|i| counter_byte(*seed, i)));
            }
            Piece::Elf(image) => image.body().append_range(from, to, out),
        }
    }
}

/// Byte `index` of the deterministic counter-mode stream for `seed` (splitmix64 over 8-byte
/// blocks).
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn counter_byte(seed: u64, index: u64) -> u8 {
    let block = (index >> 3).wrapping_add(1);
    let mut z = seed.wrapping_add(block.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    let lane = usize::try_from(index & 7).unwrap_or(0);
    z.to_le_bytes().get(lane).copied().unwrap_or(0)
}

impl Blob {
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        let mut bytes: Vec<u8> = bytes.into();
        // Text built piece by piece has room to grow that a stored file never uses.
        bytes.shrink_to_fit();
        let len = bytes.len() as u64;
        Self {
            pieces: vec![Piece::Bytes(Arc::new(bytes))],
            len,
        }
    }

    /// `len` copies of `byte`, stored in O(1).
    pub fn fill(byte: u8, len: u64) -> Self {
        Self {
            pieces: vec![Piece::Fill { byte, len }],
            len,
        }
    }

    /// `len` bytes of the deterministic counter-mode stream for `seed`, stored in O(1).
    pub fn counter(seed: u64, len: u64) -> Self {
        Self {
            pieces: vec![Piece::Counter { seed, len }],
            len,
        }
    }

    /// `parts` one after the other; at most 64 of them.
    pub fn join(parts: impl IntoIterator<Item = Self>) -> Self {
        let pieces: Vec<Piece> = parts.into_iter().flat_map(|p| p.pieces).take(64).collect();
        Self {
            len: pieces.iter().map(Piece::len).fold(0, u64::saturating_add),
            pieces,
        }
    }

    /// A whole file that is `image`, stored in O(1).
    pub fn elf(image: ElfImage) -> Self {
        Self {
            len: image.len,
            pieces: vec![Piece::Elf(image)],
        }
    }

    /// The image this blob is, when it is exactly one and nothing has been added to it.
    pub fn as_elf(&self) -> Option<ElfImage> {
        match self.pieces.as_slice() {
            [Piece::Elf(image)] => Some(*image),
            _ => None,
        }
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Materialized bytes only; `Fill`, `Counter` and `Elf` pieces contribute nothing. The
    /// connection budget sums this over the overlay.
    pub fn owned_bytes(&self) -> u64 {
        self.pieces
            .iter()
            .map(|piece| match piece {
                Piece::Bytes(bytes) => bytes.len() as u64,
                Piece::Fill { .. } | Piece::Counter { .. } | Piece::Elf(_) => 0,
            })
            .sum()
    }

    /// The bytes in `[off, off + min(max_len, len - off))`, empty when `off >= len`. Allocates at
    /// most `max_len` bytes; an overflowing `off + max_len` saturates to the blob's end instead of
    /// wrapping.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn read_range(&self, off: u64, max_len: u64) -> Vec<u8> {
        let end = off.saturating_add(max_len).min(self.len);
        if off >= end {
            return Vec::new();
        }
        let want = usize::try_from(end.saturating_sub(off)).unwrap_or(0);
        let mut out = Vec::with_capacity(want);
        let mut piece_start = 0u64;
        for piece in &self.pieces {
            let piece_end = piece_start.saturating_add(piece.len());
            if piece_end > off && piece_start < end {
                let from = off.max(piece_start).saturating_sub(piece_start);
                let to = end.min(piece_end).saturating_sub(piece_start);
                piece.append_range(from, to, &mut out);
            }
            piece_start = piece_end;
            if piece_start >= end {
                break;
            }
        }
        out
    }
}

/// One row of a mount table. `opts` is the comma-separated option string `/proc/mounts` shows.
#[derive(Debug, Clone, Copy)]
pub struct MountEntry {
    pub source: &'static str,
    pub point: &'static str,
    pub fstype: &'static str,
    pub opts: &'static str,
}

impl MountEntry {
    const fn new(
        source: &'static str,
        point: &'static str,
        fstype: &'static str,
        opts: &'static str,
    ) -> Self {
        Self {
            source,
            point,
            fstype,
            opts,
        }
    }

    fn opt(&self, name: &str) -> bool {
        self.opts.split(',').any(|opt| opt == name)
    }

    /// Whether `path` is the mount point or below it, on a component boundary (`/systemx` is not
    /// under `/system`).
    fn covers(&self, path: &str) -> bool {
        self.point == "/"
            || path == self.point
            || path
                .strip_prefix(self.point)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// The immutable persona filesystem.
struct Snapshot {
    nodes: HashMap<String, Node>,
    mounts: &'static [MountEntry],
}

impl Snapshot {
    /// The mount governing `physical_path`: the covering entry with the longest mount point.
    fn mount_for(&self, physical_path: &str) -> Option<&MountEntry> {
        self.mounts
            .iter()
            .filter(|mount| mount.covers(physical_path))
            .max_by_key(|mount| mount.point.len())
    }

    fn is_ro(&self, physical_path: &str) -> bool {
        self.mount_for(physical_path)
            .is_some_and(|mount| mount.opt("ro"))
    }

    fn is_noexec(&self, physical_path: &str) -> bool {
        self.mount_for(physical_path)
            .is_some_and(|mount| mount.opt("noexec"))
    }
}

/// What the session changed on top of the snapshot. Overlay nodes are keyed by physical path.
#[derive(Default, Clone)]
struct Overlay {
    nodes: HashMap<String, Node>,
    /// Physical paths removed this session, baked-in ones included: a file the shell said it
    /// deleted must stop being readable, or the next `cat` contradicts the `rm`.
    tombstones: HashSet<String>,
}

/// The mutable state that outlives one shell and is shared by every channel of a connection
/// (see [`FakeFs::share`]): the written-file overlay and the `chattr` side table.
///
/// It sits behind a `std::sync::Mutex`, which is not re-entrant. Every public [`FakeFs`] method
/// that needs it locks once at the top and passes the guard's contents to private helpers
/// (`node_at`, `resolve`, `lookup`, ...) that take `&Persistent`; no helper locks, so no path
/// can lock twice. No guard is held across an `.await` (this module has none).
#[derive(Default, Clone)]
struct Persistent {
    overlay: Overlay,
    /// `chattr` bits by physical path; an entry keeps its slot (and charge) once made.
    attrs: HashMap<String, u32>,
    /// Modes and owners given to files the box shipped, by physical path. Beside them and not in
    /// the overlay, because a file there is one the attacker wrote ([`FakeFs::is_session_file`]).
    metas: HashMap<String, Metadata>,
}

/// A user and the groups it is in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Who {
    pub uid: u32,
    /// The primary group first.
    pub gids: Vec<u32>,
}

/// The most one address's files may take while it is away: bytes of content in all, bytes of one
/// file, and paths. A file over them is left out, and is gone when its writer returns.
const KEPT_BYTES: u64 = 512 * 1024;
const KEPT_FILE: u64 = 128 * 1024;
const KEPT_PATHS: usize = 256;

/// What each address last left behind ([`crate::returning`]).
static LEFT: Kept<Persistent> = Kept::new(32);

/// The written state of one connection, which it leaves for its address's next one when the last
/// share of it goes, however the connection ended.
#[derive(Default)]
struct Written {
    state: Mutex<Persistent>,
    /// The address it is kept for, once [`FakeFs::returning`] named one.
    reader: OnceLock<std::net::IpAddr>,
}

impl Drop for Written {
    fn drop(&mut self) {
        let Some(&reader) = self.reader.get() else {
            return;
        };
        let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        let p = &mut state.overlay;
        if p.nodes.is_empty()
            && p.tombstones.is_empty()
            && state.attrs.is_empty()
            && state.metas.is_empty()
        {
            return;
        }
        // Smallest first, so one large payload does not cost the notes and keys beside it.
        let mut sizes: Vec<(u64, String)> = p
            .nodes
            .iter()
            .map(|(path, node)| (node_owned_bytes(node), path.clone()))
            .collect();
        sizes.sort_unstable();
        let mut held = 0u64;
        for (n, (size, path)) in sizes.iter().enumerate() {
            held = held.saturating_add(*size);
            if n >= KEPT_PATHS || *size > KEPT_FILE || held > KEPT_BYTES {
                p.nodes.remove(path);
            }
        }
        let mut gone: Vec<String> = p.tombstones.drain().collect();
        gone.sort_unstable();
        gone.truncate(KEPT_PATHS);
        p.tombstones.extend(gone);
        let mut attrs: Vec<(String, u32)> = state.attrs.drain().collect();
        attrs.sort_unstable();
        attrs.truncate(KEPT_PATHS);
        state.attrs.extend(attrs);
        let mut metas: Vec<(String, Metadata)> = state.metas.drain().collect();
        metas.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        metas.truncate(KEPT_PATHS);
        state.metas.extend(metas);
        LEFT.put(reader, state);
    }
}

/// A snapshot of a plausible Linux filesystem, built fresh by `new()` for every session, plus what
/// the attacker changed. Files an attacker creates (a bare redirection, a download, a `cp`) live
/// for the session, and with [`FakeFs::returning`] for the same address's next one: loaders probe for a writable directory that way before choosing where
/// to drop a payload, and the probe must succeed where a real box would let it. The hostname- and
/// OS-bearing files are sourced from [`crate::persona`] so they cannot contradict the shell's
/// `uname`, the sensor prompts, or the other sensors' banners.
pub struct FakeFs {
    snapshot: Arc<Snapshot>,
    /// Written files, removals and `chattr` bits. Shared by every filesystem made with
    /// [`FakeFs::share`], so the channels of one connection see one set of files.
    persistent: Arc<Written>,
    /// The account whose permissions reads and writes are held to; root unless `su` changed it.
    /// Per instance: each shell has its own.
    who: Who,
    /// Charged by every write, so no writer can bypass it. Shared with the other filesystems and
    /// shells on the same connection.
    budget: Arc<ConnectionBudget>,
    /// Nodes the shell derives from state the snapshot cannot hold (the process table behind
    /// `/proc/<pid>`), keyed by physical path. Read after the snapshot and never charged: the
    /// owner replaces the whole set, bounded by [`GENERATED_MAX`], and a session's own writes
    /// and removals land in the overlay above it. Per instance, never shared: each shell's
    /// process table is its own.
    generated: HashMap<String, Node>,
    /// Canary files this connection's source is shown ([`crate::canary`]), by physical path. Empty
    /// without a key. Files the box shipped, so not session files and never charged.
    planted: Arc<HashMap<String, Node>>,
    /// The time a write stamps on what it writes: the session's clock, so a file written now
    /// lists with today's date (a fixed 2024 date on a file the attacker just wrote was a tell).
    clock: FsClock,
}

/// Where a filesystem reads the time it stamps on writes.
pub type FsClock = fn() -> chrono::DateTime<chrono::Utc>;

/// What [`FakeFs::checkpoint`] saved.
pub(crate) struct FsCheckpoint {
    persistent: Persistent,
    generated: HashMap<String, Node>,
    counters: FsCounters,
}

/// The most generated nodes one filesystem holds. The shell's process table is about ninety rows
/// (kernel threads with four nodes each, the rest with nine); the bound only keeps a caller's bug
/// from growing the map.
pub const GENERATED_MAX: usize = 2_048;

impl Default for FakeFs {
    fn default() -> Self {
        Self::new()
    }
}

/// Assembles a snapshot's nodes. Everything starts root-owned; only the modeled binaries are
/// executable.
struct Builder {
    nodes: HashMap<String, Node>,
}

impl Builder {
    fn new() -> Self {
        Self {
            nodes: HashMap::new(),
        }
    }

    fn file(&mut self, path: &str, content: impl Into<Vec<u8>>) {
        self.nodes.insert(
            path.to_string(),
            Node::regular(Blob::from_bytes(content), MODE_FILE),
        );
    }

    fn binary(&mut self, path: &str, content: impl Into<Vec<u8>>) {
        self.nodes.insert(
            path.to_string(),
            Node::regular(Blob::from_bytes(content), MODE_EXECUTABLE),
        );
    }

    /// A modeled Ubuntu binary at its physical path, with its recorded mode.
    fn image(&mut self, binary: &BinaryImage) {
        self.nodes.insert(
            binary.path.to_string(),
            Node::regular(binary.blob(), binary.mode),
        );
    }

    fn dir(&mut self, path: &str, entries: &[&str]) {
        self.nodes.insert(
            path.to_string(),
            Node::directory(entries.iter().map(|e| e.to_string()).collect()),
        );
    }

    /// A file with its own permission bits, group and date, where the stock `0644 root:root` at the
    /// persona's date would be wrong (`/etc/shadow` is `0640 root:shadow`).
    fn file_meta(
        &mut self,
        path: &str,
        content: impl Into<Vec<u8>>,
        permissions: u32,
        gid: u32,
        mtime: i64,
    ) {
        let mut node = Node::regular(Blob::from_bytes(content), MODE_REGULAR | permissions);
        node.meta.gid = gid;
        node.meta.mtime = mtime;
        self.nodes.insert(path.to_string(), node);
    }

    /// A directory with its own permission bits (`/root` is `0700`).
    fn dir_mode(&mut self, path: &str, entries: &[&str], permissions: u32) {
        let mut node = Node::directory(entries.iter().map(|e| e.to_string()).collect());
        node.meta.mode = 0o040_000 | permissions;
        self.nodes.insert(path.to_string(), node);
    }

    /// Give the node already built at `path` the group `gid`.
    fn set_gid(&mut self, path: &str, gid: u32) {
        if let Some(node) = self.nodes.get_mut(path) {
            node.meta.gid = gid;
        }
    }

    fn symlink(&mut self, path: &str, target: &str) {
        self.nodes.insert(path.to_string(), Node::symlink(target));
    }

    /// The host's ordinary files (`crate::host_files`) and the made-up portal's site and
    /// configuration (`crate::portal_files`), each entry listed in
    /// its directory, and every directory on the way made and listed.
    fn portal(&mut self) {
        for (path, text, permissions) in crate::host_files::made() {
            let node = Node::regular(Blob::from_bytes(text), MODE_REGULAR | permissions);
            self.list(path, node);
        }
        for (path, target) in crate::host_files::LINKS {
            self.list(path, Node::symlink(target));
        }
        let files = crate::host_files::FILES
            .iter()
            .chain(crate::portal_files::FILES);
        for &(path, content, permissions, (uid, gid)) in files {
            let mut node = match path.strip_suffix('/') {
                Some(_) => {
                    let mut dir = Node::directory(Vec::new());
                    dir.meta.mode = 0o040_000 | permissions;
                    dir
                }
                None => Node::regular(Blob::from_bytes(content), MODE_REGULAR | permissions),
            };
            node.meta.uid = uid;
            node.meta.gid = gid;
            self.list(path.trim_end_matches('/'), node);
        }
        self.list(
            "/etc/nginx/sites-enabled/portal",
            Node::symlink("/etc/nginx/sites-available/portal"),
        );
    }

    /// Put `node` at `path` and name it in its directory, making and naming what is missing above.
    fn list(&mut self, path: &str, node: Node) {
        self.nodes.insert(path.to_string(), node);
        let mut path = path;
        while let Some((parent, name)) = path.rsplit_once('/') {
            let parent = if parent.is_empty() { "/" } else { parent };
            let above = self
                .nodes
                .entry(parent.to_string())
                .or_insert_with(|| Node::directory(Vec::new()));
            if let NodeKind::Directory(listing) = &mut above.kind
                && !listing.entries.iter().any(|entry| entry == name)
            {
                listing.entries.push(name.to_string());
                listing.entries.sort_unstable();
            }
            if parent == "/" {
                break;
            }
            path = parent;
        }
    }

    fn device(&mut self, path: &str, device: Device) {
        self.nodes.insert(path.to_string(), Node::device(device));
    }

    /// An empty directory node for every child the `/` listing advertises that has no node yet,
    /// except the names in `files`, which the listing shows but the box does not model as
    /// directories.
    fn advertise_root_children(&mut self, files: &[&str]) {
        let children: Vec<String> = match self.nodes.get("/").map(|n| &n.kind) {
            Some(NodeKind::Directory(listing)) => listing.entries.clone(),
            _ => Vec::new(),
        };
        for child in children {
            let path = format!("/{child}");
            if !files.contains(&child.as_str()) && !self.nodes.contains_key(&path) {
                self.nodes.insert(path, Node::directory(Vec::new()));
            }
        }
    }

    /// Give every node a directory for each missing ancestor (`/proc/self` exists because
    /// `/proc/self/mounts` does). Idempotent.
    fn ensure_ancestor_dirs(&mut self) {
        let paths: Vec<String> = self.nodes.keys().cloned().collect();
        for path in paths {
            let mut current = path;
            while let Some(parent) = parent_of(&current) {
                if parent == current {
                    break;
                }
                if !self.nodes.contains_key(&parent) {
                    self.nodes
                        .insert(parent.clone(), Node::directory(Vec::new()));
                }
                current = parent;
            }
        }
    }

    fn finish(mut self, mounts: &'static [MountEntry]) -> Snapshot {
        self.ensure_ancestor_dirs();
        Snapshot {
            nodes: self.nodes,
            mounts,
        }
    }
}

impl FakeFs {
    fn from_snapshot(snapshot: Snapshot) -> Self {
        Self {
            snapshot: Arc::new(snapshot),
            persistent: Arc::new(Written::default()),
            who: Who::default(),
            budget: ConnectionBudget::new(BudgetLimits::default()),
            generated: HashMap::new(),
            planted: Arc::default(),
            clock: chrono::Utc::now,
        }
    }

    /// A filesystem over the same persona, written files and budget as this one, with an empty
    /// generated set. One connection builds one filesystem and shares it per channel, so a file
    /// written through one channel is readable through another, while each shell keeps its own
    /// `/proc/<pid>`.
    pub fn share(&self) -> FakeFs {
        FakeFs {
            snapshot: Arc::clone(&self.snapshot),
            persistent: Arc::clone(&self.persistent),
            who: Who::default(),
            budget: Arc::clone(&self.budget),
            generated: HashMap::new(),
            planted: Arc::clone(&self.planted),
            clock: self.clock,
        }
    }

    /// This filesystem holding the canary files `reader` is shown; unchanged when no canary key is
    /// set. Call it before sharing.
    pub fn with_canaries(mut self, reader: std::net::IpAddr) -> Self {
        if let Some(canaries) = crate::canary::active() {
            let mut planted = HashMap::new();
            for (path, text) in canaries.shell_files(reader) {
                let site = path.starts_with("/var/www/");
                let own = |mut node: Node| {
                    // The site's checkout is `deploy`'s, and the web server reads it.
                    if site {
                        node.meta.uid = etc::DEPLOY.0;
                        node.meta.gid = etc::WWW_DATA.1;
                    }
                    node
                };
                let mode = MODE_REGULAR | if site { 0o644 } else { 0o600 };
                if let Some((parent, name)) = path.rsplit_once('/')
                    && parent.ends_with("/.git")
                {
                    let dir = planted
                        .entry(parent.to_string())
                        .or_insert_with(|| own(Node::directory(Vec::new())));
                    if let NodeKind::Directory(listing) = &mut dir.kind {
                        listing.entries.push(name.to_string());
                        listing.entries.sort_unstable();
                    }
                }
                planted.insert(
                    path.to_string(),
                    own(Node::regular(Blob::from_bytes(text), mode)),
                );
            }
            self.planted = Arc::new(planted);
        }
        self
    }

    /// This filesystem with the SSH host key pair whose public half is `public` (RFC 8709's blob),
    /// the one the SSH port presents, or a made-up one where that is not known. The private half
    /// is always made up. Call it before sharing.
    pub fn with_host_key(mut self, public: Option<&[u8]>) -> Self {
        let mut planted = (*self.planted).clone();
        for (path, text, permissions) in crate::host_files::ssh_host_key(public) {
            let node = Node::regular(Blob::from_bytes(text), MODE_REGULAR | permissions);
            planted.insert(path.to_string(), node);
        }
        self.planted = Arc::new(planted);
        self
    }

    /// This filesystem with what `reader`'s last connection wrote and removed, as far as this
    /// one's budget has room, and leaving its own changes for the next. Call it once the budget is
    /// set and before sharing.
    ///
    /// A directory the host shipped comes back even if it was removed. A loader that runs
    /// `rm -rf /tmp` and calls again an hour later must still find somewhere to put its payload.
    pub fn returning(self, reader: std::net::IpAddr) -> Self {
        if let Some(left) = LEFT.get(reader) {
            let mut guard = self.lock();
            let p = &mut *guard;
            for path in left.overlay.tombstones {
                let shipped = self.node_at(p, &path).map(|node| &node.kind);
                if matches!(shipped, Some(kind) if !matches!(kind, NodeKind::Directory(_))) {
                    self.budget.charge_node_unchecked();
                    p.overlay.tombstones.insert(path);
                }
            }
            for (path, node) in left.overlay.nodes {
                let bytes = node_owned_bytes(&node).saturating_add(path.len() as u64);
                if self.budget.charge_bytes(bytes).is_ok() && self.budget.charge_node().is_ok() {
                    p.overlay.nodes.insert(path, node);
                }
            }
            for (path, bits) in left.attrs {
                if self.budget.charge_node().is_ok() {
                    p.attrs.insert(path, bits);
                }
            }
            for (path, meta) in left.metas {
                if self.budget.charge_node().is_ok() {
                    p.metas.insert(path, meta);
                }
            }
        }
        let _ = self.persistent.reader.set(reader);
        self
    }

    /// Hold reads and writes to `who`'s permissions from now on.
    pub fn set_who(&mut self, who: &Who) {
        if self.who != *who {
            self.who = who.clone();
        }
    }

    /// Whether the account may not use the live node at `physical` with every one of `bits` (4
    /// read, 2 write, 1 search or run), or may not pass a directory above it. Nothing is refused
    /// to root, nor for what is not there.
    fn denies(&self, p: &Persistent, physical: &str, bits: u32) -> bool {
        if self.who.uid == 0 {
            return false;
        }
        let refused = |path: &str, bits: u32| {
            self.node_at(p, path).is_some_and(|node| {
                let meta = self.meta_of(p, path, node);
                let shift = if meta.uid == self.who.uid {
                    6
                } else if self.who.gids.contains(&meta.gid) {
                    3
                } else {
                    0
                };
                let symlink = matches!(node.kind, NodeKind::Symlink { .. });
                !symlink && (meta.mode >> shift) & bits != bits
            })
        };
        physical
            .match_indices('/')
            .any(|(at, _)| refused(physical.get(..at.max(1)).unwrap_or("/"), 1))
            || refused(physical, bits)
    }

    /// [`Self::denies`] for a change to the directory `physical` is in: to make, remove or replace
    /// the name. In a sticky directory only the owner of a file may remove it.
    fn denies_entry(&self, p: &Persistent, physical: &str) -> bool {
        let parent = match physical.rfind('/') {
            Some(0) | None => "/",
            Some(at) => physical.get(..at).unwrap_or("/"),
        };
        let owner = |path: &str| {
            self.node_at(p, path)
                .map(|node| self.meta_of(p, path, node))
        };
        let sticky = matches!(
            (owner(parent), owner(physical)),
            (Some(dir), Some(file))
                if dir.mode & 0o1000 != 0 && dir.uid != self.who.uid && file.uid != self.who.uid
        );
        self.denies(p, parent, 3) || (self.who.uid != 0 && sticky)
    }

    /// Whether the account is refused `path` for `bits`, every link followed.
    pub fn refuses(&self, path: &str, bits: u32) -> bool {
        let p = self.lock();
        self.who.uid != 0
            && self
                .resolve(&p, path, true)
                .is_ok_and(|physical| self.denies(&p, &physical, bits))
    }

    /// Whether a refused removal of `path` is the sticky directory's doing: the account may write
    /// to the directory, and the file in it is someone else's.
    pub fn held_by_sticky(&self, path: &str) -> bool {
        let parent = path.rfind('/').map_or("/", |at| &path[..at.max(1)]);
        !self.refuses(parent, 3)
    }

    /// Whether the account may change the mode of `path`: it owns it, or is root.
    pub fn owns(&self, path: &str) -> bool {
        self.who.uid == 0
            || self
                .stat(path, true)
                .is_some_and(|stat| stat.uid == self.who.uid)
    }

    /// Stamp writes with `clock` instead of the system clock. A shell with a fixed clock (a
    /// replay) hands it down so its listings repeat byte for byte.
    pub fn set_clock(&mut self, clock: FsClock) {
        self.clock = clock;
    }

    /// `node` with this filesystem's time as its modification time, and the account's.
    fn stamped(&self, mut node: Node) -> Node {
        if self.who.uid != 0 {
            node.meta.uid = self.who.uid;
            node.meta.gid = self.who.gids.first().copied().unwrap_or(0);
        }
        node.meta.mtime = (self.clock)().timestamp();
        node
    }

    /// Everything a shell line can change here: the shared written state, this instance's generated
    /// nodes and the budget counters the writes moved. A line that turns out to wait for its input
    /// is run once to find that out and then put back with [`Self::rollback`], so its writes
    /// happen only once, when it runs for real.
    pub(crate) fn checkpoint(&self) -> FsCheckpoint {
        FsCheckpoint {
            persistent: self.lock().clone(),
            generated: self.generated.clone(),
            counters: self.budget.fs_counters(),
        }
    }

    /// Put back the state [`Self::checkpoint`] saved. The shared state is replaced in place, so
    /// every share of this filesystem sees the rollback: nothing else can have run in between,
    /// since one connection's shells all run on its one task and a line runs to completion.
    pub(crate) fn rollback(&mut self, saved: FsCheckpoint) {
        *self.lock() = saved.persistent;
        self.generated = saved.generated;
        self.budget.restore_fs_counters(saved.counters);
    }

    /// The shared state, locked. A poisoned lock is recovered: every mutation below leaves the
    /// maps consistent between statements that can panic, and a honeypot channel must not wedge
    /// the others over one panic.
    fn lock(&self) -> MutexGuard<'_, Persistent> {
        self.persistent
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Replace the generated nodes with `nodes` (physical path to node), keeping at most
    /// [`GENERATED_MAX`] of them in path order so the kept set does not depend on map order.
    /// The snapshot and the session's overlay are untouched, and a path the snapshot holds is
    /// still answered by the snapshot.
    pub fn set_generated(&mut self, nodes: HashMap<String, Node>) {
        let mut paths: Vec<String> = nodes.keys().cloned().collect();
        paths.sort_unstable();
        paths.truncate(GENERATED_MAX);
        let mut nodes = nodes;
        self.generated = paths
            .into_iter()
            .filter_map(|path| nodes.remove(&path).map(|node| (path, node)))
            .collect();
    }

    /// Replace one generated node, or add it while the set has room: the nodes that follow the
    /// clock (`/proc/uptime`, `/proc/loadavg`) are refreshed this way without rebuilding the set.
    pub fn put_generated(&mut self, path: &str, node: Node) {
        if self.generated.len() < GENERATED_MAX || self.generated.contains_key(path) {
            self.generated.insert(path.to_string(), node);
        }
    }

    /// This filesystem charging `budget` instead of its own standard-limits one, so it shares a
    /// ceiling with the rest of its connection.
    pub fn with_budget(mut self, budget: Arc<ConnectionBudget>) -> Self {
        self.budget = budget;
        self
    }

    /// The mount table this persona presents, in mount order.
    pub fn mounts(&self) -> &'static [MountEntry] {
        self.snapshot.mounts
    }

    /// The mount `logical_abs` sits on once every link is followed, `None` when nothing is there.
    pub fn mount_of(&self, logical_abs: &str) -> Option<MountEntry> {
        let p = self.lock();
        let physical = self.resolve(&p, logical_abs, true).ok()?;
        self.node_at(&p, &physical)?;
        self.snapshot.mount_for(&physical).copied()
    }

    /// The budget this filesystem charges; a shell built on it charges the same one.
    pub fn budget(&self) -> &Arc<ConnectionBudget> {
        &self.budget
    }

    pub fn new() -> Self {
        let host = persona::hostname();
        let mut b = Builder::new();

        b.file("/etc/hostname", format!("{host}\n"));
        // The account database a real 22.04 server has (`crate::etc`): every account the process
        // table runs a daemon as, and every group the files and `ls -l` name.
        b.file("/etc/passwd", etc::PASSWD);
        b.file("/etc/group", etc::GROUP);
        b.file_meta(
            "/etc/shadow",
            etc::shadow(),
            0o640,
            etc::SHADOW_GID,
            PERSONA_MTIME,
        );
        b.file_meta(
            "/etc/gshadow",
            etc::gshadow(),
            0o640,
            etc::SHADOW_GID,
            PERSONA_MTIME,
        );
        b.file_meta(
            "/etc/netplan/00-installer-config.yaml",
            etc::NETPLAN,
            0o600,
            0,
            PERSONA_MTIME,
        );
        b.dir("/etc/netplan", &["00-installer-config.yaml"]);
        // What `pam_env` reads into every login's `LANG` (the value `env` shows).
        b.file("/etc/default/locale", "LANG=C.UTF-8\n");
        b.dir("/etc/default", &["locale"]);
        // The synthetic resolver is the model gateway (the same 172.31.16.1 `ip route` shows),
        // never a real nameserver: `nslookup` and `dig` name it and query nothing.
        b.file("/etc/resolv.conf", "nameserver 172.31.16.1\n");
        b.file(
            "/etc/hosts",
            format!(
                "127.0.0.1 localhost\n\
                 127.0.1.1 {host}\n\
                 \n\
                 ::1 localhost ip6-localhost ip6-loopback\n\
                 ff02::1 ip6-allnodes\n\
                 ff02::2 ip6-allrouters\n"
            ),
        );
        // `/etc/os-release` is a link to the file base-files installs, as on the reference.
        b.file("/usr/lib/os-release", etc::os_release());
        b.symlink("/etc/os-release", "../usr/lib/os-release");
        b.file("/proc/version", format!("{}\n", persona::proc_version()));
        // One mount table behind every file that exposes it, so `cat /proc/mounts`,
        // `/proc/self/mounts`, `/etc/mtab` (a symlink to the second, as on Ubuntu), `mountinfo`
        // and the shell's `mount` cannot disagree. `cat /proc/mounts` used to say "No such
        // file", which no Linux box does.
        b.file("/proc/mounts", render_mounts(&MOUNT_TABLE));
        b.dir("/proc/self", &["mountinfo", "mounts"]);
        b.file("/proc/self/mounts", render_mounts(&MOUNT_TABLE));
        b.file("/proc/self/mountinfo", render_mountinfo(&MOUNT_TABLE));
        b.file("/proc/cpuinfo", UBUNTU_CPUINFO);
        b.file("/proc/meminfo", render_meminfo(&UBUNTU_MEMINFO));
        // The kernel's own files; the pid directories, `net`, `uptime` and `loadavg` are the
        // shell's generated set and join the listing from there. procfs and sysfs roots are 0555.
        b.dir_mode(
            "/proc",
            &["cpuinfo", "meminfo", "mounts", "self", "version"],
            0o555,
        );

        b.dir(
            "/",
            &[
                "bin", "boot", "dev", "etc", "home", "lib", "lib32", "lib64", "libx32", "media",
                "mnt", "opt", "proc", "root", "run", "sbin", "srv", "sys", "tmp", "usr", "var",
            ],
        );
        // A freshly-booted honeypot has an empty /tmp, sticky and world-writable as every Linux
        // has it, and a /root holding only the dotfiles a root that has logged in before has (so
        // a plain `ls` lists nothing there, and `ls -a` what the reference listed).
        b.dir_mode("/tmp", &[], 0o1777);
        b.dir_mode("/root", &[".bashrc", ".cache", ".profile", ".ssh"], 0o700);
        b.file_meta(
            "/root/.bashrc",
            etc::ROOT_BASHRC,
            0o644,
            0,
            etc::ROOT_BASHRC_MTIME,
        );
        b.file_meta(
            "/root/.profile",
            etc::ROOT_PROFILE,
            0o644,
            0,
            etc::ROOT_PROFILE_MTIME,
        );
        b.dir_mode("/root/.cache", &["motd.legal-displayed"], 0o700);
        b.file("/root/.cache/motd.legal-displayed", "");
        b.dir_mode("/root/.ssh", &[], 0o700);
        b.dir("/etc/alternatives", &["awk"]);
        // Where a persistence script writes first after the spool.
        b.file("/etc/crontab", etc::CRONTAB);
        b.file("/etc/cron.d/e2scrub_all", etc::CRON_E2SCRUB);
        b.dir("/etc/cron.d", &[".placeholder", "e2scrub_all"]);
        b.file("/etc/cron.d/.placeholder", etc::CRON_PLACEHOLDER);
        for period in ["hourly", "daily", "weekly", "monthly"] {
            b.dir(&format!("/etc/cron.{period}"), &[".placeholder"]);
            b.file(
                &format!("/etc/cron.{period}/.placeholder"),
                etc::CRON_PLACEHOLDER,
            );
        }
        b.dir(
            "/etc",
            &[
                "alternatives",
                "cron.d",
                "cron.daily",
                "cron.hourly",
                "cron.monthly",
                "cron.weekly",
                "crontab",
                "default",
                "group",
                "gshadow",
                "hostname",
                "mtab",
                "netplan",
                "passwd",
                "hosts",
                "os-release",
                "resolv.conf",
                "shadow",
                "systemd",
            ],
        );
        b.dir("/home", &["ubuntu"]);
        // Every mount point in the table is a directory the box presents, so `cd` into one
        // that `cat /proc/mounts` lists never fails.
        b.dir("/boot", &["efi", "grub"]);
        b.dir("/boot/efi", &["EFI"]);
        b.dir_mode(
            "/sys",
            &[
                "block",
                "bus",
                "class",
                "dev",
                "devices",
                "firmware",
                "fs",
                "hypervisor",
                "kernel",
                "module",
                "power",
            ],
            0o555,
        );
        b.dir("/sys/fs", &["bpf", "cgroup", "ext4", "fuse", "pstore"]);
        b.dir("/sys/fs/cgroup", &[]);
        b.dir("/sys/fs/bpf", &[]);
        b.dir("/sys/fs/pstore", &[]);
        b.dir("/sys/fs/fuse", &["connections"]);
        b.dir("/sys/fs/fuse/connections", &[]);
        b.dir(
            "/sys/kernel",
            &[
                "config",
                "debug",
                "mm",
                "security",
                "slab",
                "tracing",
                "uevent_seqnum",
            ],
        );
        b.dir("/sys/kernel/config", &[]);
        b.dir("/sys/kernel/debug", &[]);
        b.dir("/sys/kernel/security", &[]);
        b.dir("/sys/kernel/tracing", &[]);
        b.dir("/dev/pts", &["0", "ptmx"]);
        b.dir("/dev/hugepages", &[]);
        b.dir("/dev/mqueue", &[]);
        b.dir("/run/lock", &[]);
        b.dir("/run/user", &["0"]);
        b.dir("/run/user/0", &[]);
        // The directories a loader probes for somewhere writable (`>/var/run/.x && cd /var/run`,
        // then /mnt, /usr, /dev, /dev/shm, /tmp, /var). Every one exists on a real Ubuntu box,
        // so each probe must succeed here or the chain's `&& cd` never runs and the loader's
        // final marker, which it keys its next stage on, is never printed. Listings are the
        // stock contents, minus anything that would need a deeper model to be consistent.
        b.dir(
            "/var",
            &[
                "backups", "cache", "lib", "local", "lock", "log", "mail", "opt", "run", "spool",
                "tmp",
            ],
        );
        b.dir_mode("/var/tmp", &[], 0o1777);
        // cron's spool: `crontab` writes the user's table here as group `crontab`, and the
        // directory is `drwx-wx--T root crontab` as Debian's cron package makes it.
        b.dir("/var/spool", &["cron"]);
        b.dir("/var/spool/cron", &["crontabs"]);
        b.dir_mode("/var/spool/cron/crontabs", &[], 0o1730);
        b.set_gid("/var/spool/cron/crontabs", etc::CRONTAB_GID);
        // The units a stock server enables, as the symlinks `systemctl enable` made: `systemctl
        // is-enabled`, `enable` and `disable` read and change these and nothing else.
        let mut wants_dirs: Vec<(&str, Vec<&str>)> = Vec::new();
        for &(target, unit) in etc::ENABLED_UNITS {
            match wants_dirs.iter_mut().find(|(t, _)| *t == target) {
                Some((_, units)) => units.push(unit),
                None => wants_dirs.push((target, vec![unit])),
            }
            b.symlink(
                &format!("/etc/systemd/system/{target}.wants/{unit}"),
                &format!("/lib/systemd/system/{unit}"),
            );
        }
        let mut system_entries: Vec<String> = wants_dirs
            .iter()
            .map(|(target, _)| format!("{target}.wants"))
            .collect();
        for (target, units) in &wants_dirs {
            let mut units = units.clone();
            units.sort_unstable();
            b.dir(&format!("/etc/systemd/system/{target}.wants"), &units);
        }
        for (alias, unit) in [
            ("sshd.service", "ssh.service"),
            ("syslog.service", "rsyslog.service"),
            ("redis.service", "redis-server.service"),
        ] {
            b.symlink(
                &format!("/etc/systemd/system/{alias}"),
                &format!("/lib/systemd/system/{unit}"),
            );
            system_entries.push(alias.to_string());
        }
        system_entries.sort_unstable();
        let system_entries: Vec<&str> = system_entries.iter().map(String::as_str).collect();
        b.dir("/etc/systemd/system", &system_entries);
        b.dir("/etc/systemd/user", &[]);
        b.dir("/etc/systemd", &["system", "user"]);
        b.dir("/run", &["lock", "user"]);
        b.dir("/mnt", &[]);
        b.dir(
            "/usr",
            &[
                "bin", "games", "include", "lib", "lib32", "lib64", "libx32", "local", "sbin",
                "share", "src",
            ],
        );
        b.dir(
            "/dev",
            &[
                "hugepages",
                "mqueue",
                "null",
                "zero",
                "random",
                "urandom",
                "tty",
                "pts",
                "shm",
                "stdin",
                "stdout",
                "stderr",
            ],
        );
        b.dir("/dev/shm", &[]);
        b.advertise_root_children(&[]);

        // The binaries a loader chain touches: `cp /bin/busybox .` then running the copy is a
        // standard Mirai staging step, and probes read `/bin/echo` and `/bin/ls` for the ELF
        // header. Each is a synthetic image with the recorded header and size. They live at their
        // physical `/usr/bin` paths; `/bin` is the usrmerge symlink.
        for binary in binaries::BINARIES {
            b.image(binary);
        }
        for alias in binaries::ALIASES {
            match (alias.via, binaries::find(alias.target)) {
                (Some(via), Some(target)) => {
                    b.symlink(alias.path, via);
                    b.symlink(via, target.path);
                }
                _ => b.symlink(alias.path, alias.target),
            }
        }
        b.binary(binaries::WHICH_PATH, binaries::WHICH_SCRIPT);
        // The usrmerge layout: the top-level names are symlinks into /usr, with relative targets
        // as the real ones have, and their targets must be directories.
        // 22.04's amd64 base-files carries the multilib pair too (recorded `ls -la /`).
        for name in ["bin", "sbin", "lib", "lib32", "lib64", "libx32"] {
            b.symlink(&format!("/{name}"), &format!("usr/{name}"));
        }
        // iproute2 ships `ip` in /usr/bin and links /usr/sbin/ip to it (recorded), so `which ip`
        // finds /usr/sbin/ip first.
        b.symlink("/usr/sbin/ip", "/bin/ip");
        b.dir("/usr/sbin", &["ip", "sshd"]);
        // `crontab` is setgid `crontab`, so it can write the spool (recorded `-rwxr-sr-x root
        // crontab`).
        b.set_gid("/usr/bin/crontab", etc::CRONTAB_GID);
        b.dir("/usr/lib", &["os-release"]);
        b.dir("/usr/lib32", &[]);
        b.dir("/usr/lib64", &[]);
        b.dir("/usr/libx32", &[]);
        b.symlink("/var/run", "/run");
        b.symlink("/var/lock", "/run/lock");
        b.symlink("/etc/mtab", "/proc/self/mounts");

        b.device("/dev/null", Device::Null);
        b.device("/dev/zero", Device::Zero);
        b.device("/dev/random", Device::Random);
        b.device("/dev/urandom", Device::Urandom);
        b.device("/dev/tty", Device::Tty);
        // The fd links point into /proc/self/fd, which the shell generates (`procs.rs`) from its
        // process table. A filesystem with no shell on top has no such directory, so opening one
        // fails as a dangling link does.
        b.symlink("/dev/stdin", "/proc/self/fd/0");
        b.symlink("/dev/stdout", "/proc/self/fd/1");
        b.symlink("/dev/stderr", "/proc/self/fd/2");
        b.symlink("/dev/fd", "/proc/self/fd");

        b.portal();

        Self::from_snapshot(b.finish(&MOUNT_TABLE))
    }

    /// The rooted Nexus 5 `sensor-adb` presents: the same snapshot machinery over an Android
    /// filesystem, so a bot that reaches ADB and looks around finds the phone the CNXN banner
    /// claimed. Its identity comes from [`crate::persona`]'s Android half, the same way the
    /// server's comes from the Ubuntu half.
    pub fn android() -> Self {
        let mut b = Builder::new();
        b.file(
            "/default.prop",
            "#\n# ADDITIONAL_DEFAULT_PROPERTIES\n#\n\
             ro.secure=0\n\
             ro.allow.mock.location=0\n\
             ro.debuggable=1\n\
             ro.adb.secure=0\n\
             persist.sys.usb.config=adb\n",
        );
        b.file("/system/build.prop", android_build_prop());
        b.file(
            "/proc/version",
            format!("{}\n", persona::android_proc_version()),
        );
        b.file(
            "/proc/cpuinfo",
            "Processor\t: ARMv7 Processor rev 0 (v7l)\n\
             processor\t: 0\n\
             BogoMIPS\t: 38.40\n\
             Features\t: swp half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt \n\
             CPU implementer\t: 0x51\n\
             CPU architecture: 7\n\
             CPU variant\t: 0x2\n\
             CPU part\t: 0x06f\n\
             CPU revision\t: 0\n\
             \n\
             Hardware\t: Qualcomm MSM 8974 HAMMERHEAD (Flattened Device Tree)\n",
        );
        b.file(
            "/system/etc/hosts",
            "127.0.0.1       localhost\n::1             ip6-localhost\n",
        );
        b.file("/proc/meminfo", render_meminfo(&ANDROID_MEMINFO));
        b.file("/proc/mounts", render_mounts(&ANDROID_MOUNT_TABLE));
        b.dir("/proc/self", &["mountinfo", "mounts"]);
        b.file("/proc/self/mounts", render_mounts(&ANDROID_MOUNT_TABLE));
        b.file(
            "/proc/self/mountinfo",
            render_mountinfo(&ANDROID_MOUNT_TABLE),
        );

        b.dir(
            "/",
            &[
                "acct",
                "cache",
                "config",
                "d",
                "data",
                "default.prop",
                "dev",
                "etc",
                "init",
                "init.rc",
                "mnt",
                "oem",
                "persist",
                "proc",
                "root",
                "sbin",
                "sdcard",
                "storage",
                "sys",
                "system",
                "ueventd.rc",
                "vendor",
            ],
        );
        b.dir(
            "/system",
            &[
                "app",
                "bin",
                "build.prop",
                "etc",
                "fonts",
                "framework",
                "lib",
                "media",
                "priv-app",
                "tts",
                "usr",
                "vendor",
                "xbin",
            ],
        );
        b.dir(
            "/system/bin",
            &[
                "am",
                "app_process",
                "base64",
                "cat",
                "chmod",
                "cp",
                "cut",
                "dalvikvm",
                "date",
                "df",
                "du",
                "dumpsys",
                "env",
                "find",
                "free",
                "getenforce",
                "getprop",
                "head",
                "hostname",
                "id",
                "ifconfig",
                "ip",
                "linker",
                "logcat",
                "ls",
                "md5sum",
                "mkdir",
                "mount",
                "mv",
                "nc",
                "netstat",
                "nslookup",
                "od",
                "ping",
                "pm",
                "ps",
                "reboot",
                "rm",
                "route",
                "screencap",
                "setprop",
                "sh",
                "sha1sum",
                "sha256sum",
                "sleep",
                "stat",
                "tail",
                "toolbox",
                "top",
                "toybox",
                "tr",
                "umount",
                "uptime",
                "wc",
                "which",
                "wm",
            ],
        );
        b.dir("/system/xbin", &["busybox", "su"]);
        b.dir("/system/etc", &["hosts"]);
        b.dir(
            "/data",
            &[
                "anr",
                "app",
                "backup",
                "dalvik-cache",
                "data",
                "local",
                "media",
                "misc",
                "property",
                "system",
                "user",
            ],
        );
        b.dir("/data/local", &["tmp"]);
        // The two directories every ADB-borne dropper writes to.
        b.dir("/data/local/tmp", &[]);
        b.dir(
            "/sdcard",
            &[
                "Alarms",
                "Android",
                "DCIM",
                "Download",
                "Movies",
                "Music",
                "Notifications",
                "Pictures",
                "Podcasts",
                "Ringtones",
            ],
        );
        b.dir("/storage", &["emulated", "self"]);
        b.dir("/storage/emulated", &["0", "legacy"]);
        b.dir("/storage/emulated/0", &[]);
        b.dir("/cache", &["backup", "lost+found", "recovery"]);
        b.dir("/dev", &["block", "cpuctl", "null", "socket", "zero"]);
        b.dir("/mnt", &["asec", "obb", "runtime", "secure", "shell"]);
        b.dir("/sys", &["block", "class", "devices", "fs", "kernel"]);
        b.dir("/proc", &[]);
        b.dir("/root", &[]);
        b.dir("/sbin", &["adbd", "healthd", "ueventd", "watchdogd"]);
        b.dir("/vendor", &["firmware", "lib"]);
        // The root listing shows these three but the box models no content for them, so they are
        // not directories.
        b.advertise_root_children(&["default.prop", "init", "init.rc", "ueventd.rc"]);

        for binary in ANDROID_EXECUTABLE_BINARIES {
            b.binary(binary, "\u{7f}ELF\u{1}\u{1}\u{1}\0");
        }
        b.device("/dev/null", Device::Null);
        b.device("/dev/zero", Device::Zero);

        Self::from_snapshot(b.finish(&ANDROID_MOUNT_TABLE))
    }

    /// The live node at a physical path: an overlay node shadows the snapshot's, and a tombstone
    /// hides both.
    fn node_at<'a>(&'a self, p: &'a Persistent, physical: &str) -> Option<&'a Node> {
        if p.overlay.tombstones.contains(physical) {
            return None;
        }
        p.overlay
            .nodes
            .get(physical)
            .or_else(|| self.snapshot.nodes.get(physical))
            .or_else(|| self.planted.get(physical))
            .or_else(|| self.generated.get(physical))
    }

    /// The mode, owner and time of `node`, the live one at `physical`.
    fn meta_of(&self, p: &Persistent, physical: &str, node: &Node) -> Metadata {
        match p.metas.get(physical) {
            // The shipped file's time still moves, for a log that is still written.
            Some(meta) if !p.overlay.nodes.contains_key(physical) => Metadata {
                mtime: node.meta.mtime,
                ..*meta
            },
            _ => node.meta,
        }
    }

    /// Give the node `path` names the mode and owner of `meta`. The caller has decided that the
    /// account may. A shipped file's first change is charged like a node slot.
    pub fn set_meta(&mut self, path: &str, follow: bool, meta: Metadata) -> Result<(), FsError> {
        let mut guard = self.lock();
        let p = &mut *guard;
        let physical = self.resolve(p, path, follow)?;
        let old = match self.node_at(p, &physical) {
            Some(node) => self.meta_of(p, &physical, node),
            None => return Err(FsError::NoSuchFile),
        };
        if self.snapshot.is_ro(&physical) {
            return Err(FsError::ReadOnly);
        }
        if ["/proc/", "/sys/"]
            .iter()
            .any(|top| physical.starts_with(top))
        {
            return Err(FsError::AccessDenied);
        }
        if (old.mode, old.uid, old.gid) == (meta.mode, meta.uid, meta.gid) {
            return Ok(());
        }
        if let Some(node) = p.overlay.nodes.get_mut(&physical) {
            node.meta = Metadata {
                mtime: node.meta.mtime,
                ..meta
            };
            return Ok(());
        }
        if !p.metas.contains_key(&physical) {
            let bytes = physical.len() as u64;
            self.budget.charge_bytes(bytes)?;
            if let Err(error) = self.budget.charge_node() {
                self.budget.refund_bytes(bytes);
                return Err(error.into());
            }
        }
        p.metas.insert(physical, meta);
        Ok(())
    }

    /// Resolve a logical absolute path to a physical one, following symlinks component by
    /// component. A relative link target joins against the link's parent, an absolute one
    /// restarts at `/`. `follow_final` false leaves a symlink in the last position alone (what
    /// `rm` acts on). The last component may be absent, so a creator can resolve the path it is
    /// about to make.
    fn resolve(
        &self,
        p: &Persistent,
        logical_abs: &str,
        follow_final: bool,
    ) -> Result<String, FsError> {
        self.resolve_with(p, logical_abs, follow_final, false)
    }

    /// [`Self::resolve`], with `allow_missing` letting a missing non-final component stand: the
    /// rest of the path is then kept as typed (`..` still climbing), as `realpath -m` does.
    fn resolve_with(
        &self,
        p: &Persistent,
        logical_abs: &str,
        follow_final: bool,
        allow_missing: bool,
    ) -> Result<String, FsError> {
        let mut pending: VecDeque<String> = logical_abs
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .map(str::to_string)
            .collect();
        let mut resolved: Vec<String> = Vec::new();
        let mut hops = 0u32;
        while let Some(component) = pending.pop_front() {
            if component == ".." {
                resolved.pop();
                continue;
            }
            let candidate = format!("/{}", join_with(&resolved, &component));
            let is_last = pending.is_empty();
            match self.node_at(p, &candidate).map(|node| &node.kind) {
                Some(NodeKind::Symlink { target }) if !is_last || follow_final => {
                    hops = hops.saturating_add(1);
                    if hops > MAX_SYMLINK_HOPS {
                        return Err(FsError::TooManyLinks);
                    }
                    if target.starts_with('/') {
                        resolved.clear();
                    }
                    for part in target.split('/').rev().filter(|c| !c.is_empty()) {
                        pending.push_front(part.to_string());
                    }
                }
                Some(NodeKind::Directory(_)) => resolved.push(component),
                Some(_) if !is_last => return Err(FsError::NotADirectory),
                None if !is_last && !allow_missing => {
                    return Err(FsError::NoSuchDirectory(candidate));
                }
                Some(_) | None => resolved.push(component),
            }
        }
        Ok(format!("/{}", resolved.join("/")))
    }

    /// What the symlink at `logical_abs` points to, exactly as stored (`usr/bin` for `/bin`), or
    /// `None` when the path is not a symlink or does not exist. Only the final component is left
    /// unfollowed; the directories leading to it resolve as they do for any path.
    pub fn link_target(&self, logical_abs: &str) -> Option<String> {
        let p = self.lock();
        let physical = self.resolve(&p, logical_abs, false).ok()?;
        match self.node_at(&p, &physical).map(|node| &node.kind) {
            Some(NodeKind::Symlink { target }) => Some(target.clone()),
            _ => None,
        }
    }

    /// The physical path `logical_abs` names once every symlink is followed, for the way `mode`
    /// asks for it. `None` when the mode's requirement fails or resolution does (a loop, a
    /// non-directory in the middle).
    pub fn canonicalize(&self, logical_abs: &str, mode: Canonical) -> Option<String> {
        let p = self.lock();
        let physical = self
            .resolve_with(&p, logical_abs, true, mode == Canonical::AllowMissing)
            .ok()?;
        if mode == Canonical::Existing && self.node_at(&p, &physical).is_none() {
            return None;
        }
        Some(physical)
    }

    /// The physical path and live node `path` names, following every symlink.
    fn lookup<'a>(&'a self, p: &'a Persistent, path: &str) -> Option<(String, &'a Node)> {
        let physical = self.resolve(p, path, true).ok()?;
        let node = self.node_at(p, &physical)?;
        Some((physical, node))
    }

    /// The attributes of the node `logical_abs` names, for `test` and the like. `follow` false
    /// leaves a symlink in the last position alone (`test -L`). `None` when nothing is there, a
    /// dangling link's target included.
    pub fn stat(&self, logical_abs: &str, follow: bool) -> Option<Stat> {
        let p = self.lock();
        let physical = self.resolve(&p, logical_abs, follow).ok()?;
        let node = self.node_at(&p, &physical)?;
        let (kind, size) = match &node.kind {
            NodeKind::Regular(blob) => (FileKind::Regular, blob.len()),
            NodeKind::Directory(_) => (FileKind::Directory, 0),
            NodeKind::Symlink { target } => (FileKind::Symlink, target.len() as u64),
            NodeKind::Device(_) => (FileKind::CharDevice, 0),
        };
        let meta = self.meta_of(&p, &physical, node);
        Some(Stat {
            kind,
            mode: meta.mode,
            uid: meta.uid,
            gid: meta.gid,
            mtime: meta.mtime,
            size,
            read_only: self.snapshot.is_ro(&physical),
            no_exec: self.snapshot.is_noexec(&physical),
            physical,
        })
    }

    /// Mark a file the attacker created this session executable (`chmod +x` / `chmod 777`).
    /// Returns false when `path` is not such a file.
    #[cfg(test)]
    fn mark_executable(&mut self, path: &str) -> bool {
        let mut guard = self.lock();
        let p = &mut *guard;
        let Ok(physical) = self.resolve(p, path, true) else {
            return false;
        };
        if p.overlay.tombstones.contains(&physical) {
            return false;
        }
        match p.overlay.nodes.get_mut(&physical) {
            Some(node) if matches!(node.kind, NodeKind::Regular(_)) => {
                node.meta.mode |= EXEC_BITS;
                true
            }
            _ => false,
        }
    }

    /// Whether running `path` as a command would start: a regular file with an execute bit, not
    /// on a `noexec` mount.
    pub fn is_executable(&self, path: &str) -> bool {
        let p = self.lock();
        self.lookup(&p, path).is_some_and(|(physical, node)| {
            matches!(node.kind, NodeKind::Regular(_))
                && self.meta_of(&p, &physical, node).mode & EXEC_BITS != 0
                && !self.snapshot.is_noexec(&physical)
        })
    }

    /// Up to `max_len` bytes of `path` from `off`. A directory is `IsADirectory`, an absent or
    /// removed path `NoSuchFile`; a device answers with its own stream.
    pub fn read_range(&self, path: &str, off: u64, max_len: u64) -> Result<Vec<u8>, FsError> {
        let p = self.lock();
        let physical = self.resolve(&p, path, true).map_err(|error| match error {
            FsError::NoSuchDirectory(_) => FsError::NoSuchFile,
            other => other,
        })?;
        if self.denies(&p, &physical, 4) {
            return Err(FsError::AccessDenied);
        }
        match self.node_at(&p, &physical).map(|node| &node.kind) {
            Some(NodeKind::Regular(blob)) => Ok(blob.read_range(off, max_len)),
            Some(NodeKind::Device(device)) => Ok(device.read(off, max_len)),
            Some(NodeKind::Directory(_)) => Err(FsError::IsADirectory),
            Some(NodeKind::Symlink { .. }) | None => Err(FsError::NoSuchFile),
        }
    }

    /// The first `cap` bytes of `path`.
    pub fn read_all(&self, path: &str, cap: u64) -> Result<Vec<u8>, FsError> {
        self.read_range(path, 0, cap)
    }

    /// The content and mode of a regular file, for `cp`: cloning the blob shares its pieces.
    pub fn content_and_mode(&self, path: &str) -> Result<(Blob, u32), FsError> {
        let p = self.lock();
        let found = self.lookup(&p, path);
        if found
            .as_ref()
            .is_some_and(|(physical, _)| self.denies(&p, physical, 4))
        {
            return Err(FsError::AccessDenied);
        }
        match found.map(|(_, node)| node) {
            Some(Node {
                kind: NodeKind::Regular(blob),
                meta,
            }) => Ok((blob.clone(), meta.mode)),
            Some(Node {
                kind: NodeKind::Directory(_),
                ..
            }) => Err(FsError::IsADirectory),
            _ => Err(FsError::NoSuchFile),
        }
    }

    /// The names in directory `path`: the modeled ones plus what the session created, less what
    /// it removed. `None` for anything that is not a directory this box presents.
    pub fn list_dir(&self, path: &str) -> Option<Vec<String>> {
        let p = self.lock();
        let (physical, node) = self.lookup(&p, path)?;
        let NodeKind::Directory(listing) = &node.kind else {
            return None;
        };
        if self.denies(&p, &physical, 4) {
            return None;
        }
        let prefix = if physical == "/" {
            "/".to_string()
        } else {
            format!("{physical}/")
        };
        let mut entries = listing.entries.clone();
        // The generated children come in path order, so a listing never depends on map order.
        let mut generated: Vec<&str> = self
            .generated
            .keys()
            .chain(self.planted.keys())
            .filter_map(|key| key.strip_prefix(&prefix))
            .filter(|name| !name.is_empty() && !name.contains('/'))
            .collect();
        generated.sort_unstable();
        for name in generated {
            if !entries.iter().any(|entry| entry == name) {
                entries.push(name.to_string());
            }
        }
        for key in p.overlay.nodes.keys() {
            if let Some(name) = key
                .strip_prefix(&prefix)
                .filter(|name| !name.is_empty() && !name.contains('/'))
                && !entries.iter().any(|entry| entry == name)
            {
                entries.push(name.to_string());
            }
        }
        entries.retain(|name| !p.overlay.tombstones.contains(&format!("{prefix}{name}")));
        Some(entries)
    }

    /// Whether `path` names a file or device this box presents (a baked-in or created one).
    pub fn file_exists(&self, path: &str) -> bool {
        let p = self.lock();
        self.lookup(&p, path).is_some_and(|(_, node)| {
            matches!(node.kind, NodeKind::Regular(_) | NodeKind::Device(_))
        })
    }

    /// Whether `path`, every link followed, is a regular file this session wrote rather than one
    /// the box shipped: running it runs the attacker's file, never the modeled command that
    /// happens to share its name.
    pub fn is_session_file(&self, path: &str) -> bool {
        let p = self.lock();
        self.lookup(&p, path).is_some_and(|(physical, node)| {
            matches!(node.kind, NodeKind::Regular(_)) && p.overlay.nodes.contains_key(&physical)
        })
    }

    /// Whether `path` is a directory this box presents, following symlinks. `cd` and the write
    /// probes consult this, so the shell never lets an attacker enter a directory that `ls /`
    /// did not show, and never refuses one it did.
    pub fn is_dir(&self, path: &str) -> bool {
        let p = self.lock();
        self.lookup(&p, path)
            .is_some_and(|(_, node)| matches!(node.kind, NodeKind::Directory(_)))
    }

    /// Resolve a write target to its physical path, mapping a missing parent under a read-only
    /// mount to the refusal a real write there gets.
    fn resolve_for_write(&self, p: &Persistent, path: &str) -> Result<String, FsError> {
        self.resolve_for_write_with(p, path, true)
    }

    /// [`Self::resolve_for_write`] with `follow_final` false for a call that creates the name
    /// itself rather than writing through it (a symlink replaces nothing it points at).
    fn resolve_for_write_with(
        &self,
        p: &Persistent,
        path: &str,
        follow_final: bool,
    ) -> Result<String, FsError> {
        self.resolve(p, path, follow_final)
            .map_err(|error| match error {
                FsError::NoSuchDirectory(missing) if self.snapshot.is_ro(&missing) => {
                    FsError::ReadOnly
                }
                other => other,
            })
    }

    /// Write `bytes` to `path`, as a download saving its body or a redirection does.
    ///
    /// Bytes that are exactly a modeled binary (`cat /proc/self/exe > FILE`) are stored as that
    /// image, which is the same content held in O(1) instead of a couple of megabytes.
    pub fn write_file(&mut self, path: &str, bytes: &[u8]) -> Result<(), FsError> {
        let blob = binaries::image_blob_for(bytes).unwrap_or_else(|| Blob::from_bytes(bytes));
        self.write_blob(path, blob, MODE_FILE)
    }

    /// [`Self::write_file`] with the permission bits the uploader asked for (an SCP `C0755` line,
    /// an ADB SEND mode, SFTP attrs), so a pushed 0755 binary is runnable and a 0644 one is not.
    /// Only the low nine bits are taken; the file-type bits are always a regular file's.
    pub fn write_file_mode(&mut self, path: &str, bytes: &[u8], perm: u32) -> Result<(), FsError> {
        let blob = binaries::image_blob_for(bytes).unwrap_or_else(|| Blob::from_bytes(bytes));
        self.write_blob(path, blob, MODE_REGULAR | (perm & 0o777))
    }

    /// Write `blob` to `path` with `mode`. Fails the way a real write does, so a loader dropping
    /// into a directory this box denies, or onto a read-only mount, sees the refusal rather than
    /// a success it can never verify. A device target takes the write into its own semantics and
    /// stores nothing. Overwriting a file keeps its mode and owner: a payload saved over a
    /// `chmod`ed name stays runnable, and a key file made private stays so.
    ///
    /// The name is checked first, then the connection budget is charged for the blob's
    /// materialized bytes (net of what the path already held) and, for a path with no overlay
    /// slot yet, one node. A refusal inserts nothing.
    pub fn write_blob(&mut self, path: &str, blob: Blob, mode: u32) -> Result<(), FsError> {
        self.budget.check_name(path)?;
        let mut guard = self.lock();
        let p = &mut *guard;
        let physical = self.resolve_for_write(p, path)?;
        if self.snapshot.is_ro(&physical) {
            return Err(FsError::ReadOnly);
        }
        let refused = match self.node_at(p, &physical) {
            Some(_) => self.denies(p, &physical, 2),
            None => self.denies_entry(p, &physical),
        };
        if refused {
            return Err(FsError::AccessDenied);
        }
        let mut mode = mode;
        let mut owner = None;
        match self
            .node_at(p, &physical)
            .map(|node| (&node.kind, self.meta_of(p, &physical, node)))
        {
            Some((NodeKind::Directory(_), _)) => return Err(FsError::IsADirectory),
            Some((NodeKind::Device(device), _)) => return device.write(),
            Some((NodeKind::Regular(_), existing)) => {
                // Writing into a file leaves its mode; a sender that names one adds to it.
                mode = match mode == MODE_FILE {
                    true => existing.mode,
                    false => mode | (existing.mode & EXEC_BITS),
                };
                owner = Some((existing.uid, existing.gid));
            }
            _ => {}
        }
        let new_bytes = blob.owned_bytes();
        let old_bytes = overlay_owned_bytes(p, &physical);
        // A path already holding an overlay node or a tombstone owns its slot; only a baked or
        // brand-new path needs one.
        let needs_slot =
            !p.overlay.nodes.contains_key(&physical) && !p.overlay.tombstones.contains(&physical);
        // A new slot also holds its path, charged with the content and kept charged for the life
        // of the slot: a tombstone keeps the path resident.
        let path_bytes = if needs_slot {
            u64::try_from(physical.len()).unwrap_or(u64::MAX)
        } else {
            0
        };
        let charged = new_bytes.saturating_add(path_bytes);
        self.budget.replace_bytes(old_bytes, charged)?;
        if needs_slot && let Err(error) = self.budget.charge_node() {
            // Undoing a swap that just fit cannot itself be refused.
            let _ = self.budget.replace_bytes(charged, old_bytes);
            return Err(error.into());
        }
        p.overlay.tombstones.remove(&physical);
        let mut node = self.stamped(Node::regular(blob, mode));
        // Writing into a file does not change whose it is.
        if let Some(owner) = owner {
            (node.meta.uid, node.meta.gid) = owner;
        }
        p.overlay.nodes.insert(physical, node);
        Ok(())
    }

    /// Remove `path` (a symlink itself, never its target). `Ok(false)` when nothing was there:
    /// `rm` without `-f` reports that, and the caller decides. A removed file stops being
    /// readable, listed and executable.
    pub fn remove_path(&mut self, path: &str) -> Result<bool, FsError> {
        let mut guard = self.lock();
        let p = &mut *guard;
        let physical = match self.resolve(p, path, false) {
            Ok(physical) => physical,
            Err(FsError::NoSuchDirectory(missing)) if self.snapshot.is_ro(&missing) => {
                return Err(FsError::ReadOnly);
            }
            Err(_) => return Ok(false),
        };
        if self.snapshot.is_ro(&physical) {
            return Err(FsError::ReadOnly);
        }
        if self.node_at(p, &physical).is_some() && self.denies_entry(p, &physical) {
            return Err(FsError::AccessDenied);
        }
        let existing = self.node_at(p, &physical).map(|node| &node.kind);
        let existed = existing.is_some();
        let is_directory = matches!(existing, Some(NodeKind::Directory(_)));
        if is_directory {
            let below = format!("{physical}/");
            let doomed: Vec<String> = p
                .overlay
                .nodes
                .keys()
                .filter(|key| key.starts_with(&below))
                .cloned()
                .collect();
            for key in doomed {
                if let Some(node) = p.overlay.nodes.remove(&key) {
                    self.budget.refund_bytes(node_owned_bytes(&node));
                }
            }
        }
        // The bytes come back; the node slot does not. A created node's slot becomes the
        // tombstone's, and a baked path's tombstone takes a new one.
        let below = format!("{physical}/");
        for (key, bits) in &mut p.attrs {
            if *key == physical || key.starts_with(&below) {
                *bits = 0;
            }
        }
        p.metas
            .retain(|key, _| *key != physical && !key.starts_with(&below));
        let removed = p.overlay.nodes.remove(&physical);
        if let Some(node) = &removed {
            self.budget.refund_bytes(node_owned_bytes(node));
        }
        if existed {
            p.overlay.tombstones.insert(physical);
            if removed.is_none() {
                self.budget.charge_node_unchecked();
            }
        }
        Ok(existed)
    }

    /// `mkdir path`, with the failures a real `mkdir` distinguishes.
    pub fn make_dir(&mut self, path: &str) -> Result<(), FsError> {
        self.budget.check_name(path)?;
        let mut guard = self.lock();
        let p = &mut *guard;
        let physical = self.resolve_for_write(p, path)?;
        if self.snapshot.is_ro(&physical) {
            return Err(FsError::ReadOnly);
        }
        if self.node_at(p, &physical).is_some() {
            return Err(FsError::Exists);
        }
        if self.denies_entry(p, &physical) {
            return Err(FsError::AccessDenied);
        }
        // No live node here, so a tombstone is the only thing that can already own the slot.
        if !p.overlay.tombstones.contains(&physical) {
            let path_bytes = u64::try_from(physical.len()).unwrap_or(u64::MAX);
            self.budget.charge_bytes(path_bytes)?;
            if let Err(error) = self.budget.charge_node() {
                self.budget.refund_bytes(path_bytes);
                return Err(error.into());
            }
        }
        p.overlay.tombstones.remove(&physical);
        p.overlay
            .nodes
            .insert(physical, self.stamped(Node::directory(Vec::new())));
        Ok(())
    }

    /// Model `> path` with no command: create an empty file if its directory exists, else fail
    /// the way the shell would.
    pub fn create_file(&mut self, path: &str) -> Result<(), FsError> {
        self.write_file(path, b"")
    }

    /// `symlink(target, path)`: a link node holding `target` exactly as typed. The target is
    /// never resolved here, so a dangling link is fine; the final component of `path` is the new
    /// name, never followed. The path and the target text are charged with the node, and stay
    /// charged for the life of the slot as a directory's do.
    pub fn create_symlink(&mut self, path: &str, target: &str) -> Result<(), FsError> {
        self.budget.check_name(path)?;
        let mut guard = self.lock();
        let p = &mut *guard;
        let physical = self.resolve_for_write_with(p, path, false)?;
        if self.snapshot.is_ro(&physical) {
            return Err(FsError::ReadOnly);
        }
        if self.node_at(p, &physical).is_some() {
            return Err(FsError::Exists);
        }
        if self.denies_entry(p, &physical) {
            return Err(FsError::AccessDenied);
        }
        if !p.overlay.tombstones.contains(&physical) {
            let held = physical.len().saturating_add(target.len());
            let bytes = u64::try_from(held).unwrap_or(u64::MAX);
            self.budget.charge_bytes(bytes)?;
            if let Err(error) = self.budget.charge_node() {
                self.budget.refund_bytes(bytes);
                return Err(error.into());
            }
        }
        p.overlay.tombstones.remove(&physical);
        p.overlay
            .nodes
            .insert(physical, self.stamped(Node::symlink(target)));
        Ok(())
    }

    /// Give the file the session wrote at `path` the group `gid`, as a setgid tool's own write
    /// does (`crontab` installs into its spool as group `crontab`). Only a node this session
    /// wrote changes; `false` when there is none.
    pub fn set_written_group(&mut self, path: &str, gid: u32) -> bool {
        let mut guard = self.lock();
        let p = &mut *guard;
        let Ok(physical) = self.resolve(p, path, false) else {
            return false;
        };
        match p.overlay.nodes.get_mut(&physical) {
            Some(node) => {
                node.meta.gid = gid;
                true
            }
            None => false,
        }
    }

    /// The ext2 attribute bits (`chattr`) of the node `path` names, or `None` when nothing is
    /// there. Stored only: no write or removal consults them.
    pub fn attrs(&self, path: &str) -> Option<u32> {
        let p = self.lock();
        let physical = self.resolve(&p, path, true).ok()?;
        self.node_at(&p, &physical)?;
        Some(p.attrs.get(&physical).copied().unwrap_or(0))
    }

    /// Apply a `chattr` change to the node `path` names and return the bits it now holds. The
    /// bits live beside the overlay's nodes, keyed by physical path, so a modeled file needs no
    /// copy of itself to carry them; a path's first nonzero set is charged like a node slot and
    /// that slot stays charged. Removing a path zeroes its bits (a new file is a new inode).
    pub fn change_attrs(
        &mut self,
        path: &str,
        change: AttrChange,
        bits: u32,
    ) -> Result<u32, FsError> {
        let mut guard = self.lock();
        let p = &mut *guard;
        let physical = self.resolve(p, path, true).map_err(|error| match error {
            FsError::NoSuchDirectory(_) => FsError::NoSuchFile,
            other => other,
        })?;
        if self.node_at(p, &physical).is_none() {
            return Err(FsError::NoSuchFile);
        }
        if self.snapshot.is_ro(&physical) {
            return Err(FsError::ReadOnly);
        }
        let held = p.attrs.get(&physical).copied();
        let current = held.unwrap_or(0);
        let next = match change {
            AttrChange::Add => current | bits,
            AttrChange::Remove => current & !bits,
            AttrChange::Replace => bits,
        };
        if held.is_none() {
            if next == 0 {
                return Ok(0);
            }
            let bytes = u64::try_from(physical.len()).unwrap_or(u64::MAX);
            self.budget.charge_bytes(bytes)?;
            if let Err(error) = self.budget.charge_node() {
                self.budget.refund_bytes(bytes);
                return Err(error.into());
            }
        }
        p.attrs.insert(physical, next);
        Ok(next)
    }
}

/// The ext2 attribute bits `chattr` stores, with the kernel's `FS_*_FL` values.
pub const ATTR_IMMUTABLE: u32 = 0x0000_0010;
pub const ATTR_APPEND_ONLY: u32 = 0x0000_0020;

/// How one `chattr` mode argument edits the stored bits: `+` adds, `-` clears, `=` replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttrChange {
    Add,
    Remove,
    Replace,
}

/// Bytes charged for the overlay node at `physical`: its blob's materialized bytes, zero for
/// anything else.
fn overlay_owned_bytes(p: &Persistent, physical: &str) -> u64 {
    p.overlay.nodes.get(physical).map_or(0, node_owned_bytes)
}

/// The bytes a node was charged: a regular file's materialized blob bytes, nothing for the rest.
fn node_owned_bytes(node: &Node) -> u64 {
    match &node.kind {
        NodeKind::Regular(blob) => blob.owned_bytes(),
        _ => 0,
    }
}

/// `resolved` components followed by `component`, `/`-joined.
fn join_with(resolved: &[String], component: &str) -> String {
    let mut parts: Vec<&str> = resolved.iter().map(String::as_str).collect();
    parts.push(component);
    parts.join("/")
}

/// Which components of a path [`FakeFs::canonicalize`] requires to exist: `readlink -f`,
/// `-e` and `-m`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Canonical {
    /// All but the last (`-f`).
    ParentsExist,
    /// All of them (`-e`).
    Existing,
    /// None (`-m`).
    AllowMissing,
}

/// Why an operation on the filesystem failed, so the shell can print what the real command prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsError {
    /// The parent directory does not exist; carries it for the message.
    NoSuchDirectory(String),
    /// The account may not read, write or pass it (`EACCES`).
    AccessDenied,
    /// The path is under a read-only mount (`/system` on the Android device).
    ReadOnly,
    /// `mkdir` on a path that is already there.
    Exists,
    /// A read or exec target that is absent or was removed.
    NoSuchFile,
    /// A read or copy target that is a directory.
    IsADirectory,
    /// A non-final path component that is not a directory.
    NotADirectory,
    /// Symlink resolution exceeded [`MAX_SYMLINK_HOPS`] (`ELOOP`).
    TooManyLinks,
    /// A write to `/dev/full`, or one the connection budget has no room for (`ENOSPC`).
    NoSpace,
    /// One write bigger than the connection's whole content budget (`EFBIG`).
    FileTooLarge,
    /// A path or path component over the name limits (`ENAMETOOLONG`).
    NameTooLong,
}

impl From<BudgetError> for FsError {
    fn from(error: BudgetError) -> Self {
        match error {
            BudgetError::NoSpace => Self::NoSpace,
            BudgetError::TooLarge => Self::FileTooLarge,
            BudgetError::NameTooLong => Self::NameTooLong,
        }
    }
}

/// The Android device's equivalents. `/system/xbin/busybox` is there because this device is
/// rooted (it hands out a root shell over ADB, which a stock one does not) and a rooted phone
/// almost always carries busybox; `su` for the same reason.
const ANDROID_EXECUTABLE_BINARIES: [&str; 44] = [
    "/system/bin/sh",
    "/system/bin/toybox",
    "/system/bin/toolbox",
    "/system/xbin/busybox",
    "/system/xbin/su",
    "/system/bin/app_process",
    "/system/bin/am",
    "/system/bin/dumpsys",
    "/system/bin/getenforce",
    "/system/bin/pm",
    "/system/bin/screencap",
    "/system/bin/wm",
    "/system/bin/logcat",
    "/system/bin/env",
    "/system/bin/ps",
    "/system/bin/top",
    "/system/bin/ifconfig",
    "/system/bin/ip",
    "/system/bin/netstat",
    "/system/bin/route",
    "/system/bin/df",
    "/system/bin/du",
    "/system/bin/free",
    "/system/bin/stat",
    "/system/bin/find",
    "/system/bin/nslookup",
    "/system/bin/nc",
    "/system/bin/base64",
    "/system/bin/cp",
    "/system/bin/cut",
    "/system/bin/head",
    "/system/bin/id",
    "/system/bin/md5sum",
    "/system/bin/mkdir",
    "/system/bin/mv",
    "/system/bin/od",
    "/system/bin/rm",
    "/system/bin/sha1sum",
    "/system/bin/sha256sum",
    "/system/bin/sleep",
    "/system/bin/tail",
    "/system/bin/tr",
    "/system/bin/wc",
    "/system/bin/which",
];

/// `/system/build.prop` on the impersonated device, resolved from [`crate::persona`] so it
/// cannot disagree with the ADB banner or `uname`.
fn android_build_prop() -> String {
    format!(
        "# begin build properties\n\
         # autogenerated by buildinfo.sh\n\
         ro.build.id={build_id}\n\
         ro.build.display.id={build_id} release-keys\n\
         ro.build.version.incremental=3565761\n\
         ro.build.version.sdk={sdk}\n\
         ro.build.version.release={release}\n\
         ro.build.type=user\n\
         ro.build.tags=release-keys\n\
         ro.product.model={model}\n\
         ro.product.brand=google\n\
         ro.product.name={device}\n\
         ro.product.device={device}\n\
         ro.product.board={device}\n\
         ro.product.cpu.abi=armeabi-v7a\n\
         ro.product.manufacturer=LGE\n\
         ro.board.platform=msm8974\n\
         ro.build.fingerprint={fingerprint}\n\
         # end build properties\n",
        build_id = persona::ANDROID_BUILD_ID,
        sdk = persona::ANDROID_SDK,
        release = persona::ANDROID_RELEASE,
        model = persona::ANDROID_MODEL,
        device = persona::ANDROID_DEVICE,
        fingerprint = persona::android_fingerprint(),
    )
}

/// The Android device's mount table: a read-only `/system`, a writable `/data`, and the FUSE
/// `/sdcard` a dropper reaches for. The read-only rootfs governs every path no submount claims
/// (`/vendor`, `/root`), which is why those refuse writes.
const ANDROID_MOUNT_TABLE: [MountEntry; 12] = [
    MountEntry::new("rootfs", "/", "rootfs", "ro,seclabel,relatime"),
    MountEntry::new(
        "tmpfs",
        "/dev",
        "tmpfs",
        "rw,seclabel,nosuid,relatime,mode=755",
    ),
    MountEntry::new(
        "devpts",
        "/dev/pts",
        "devpts",
        "rw,seclabel,relatime,mode=600",
    ),
    MountEntry::new("proc", "/proc", "proc", "rw,relatime"),
    MountEntry::new("sysfs", "/sys", "sysfs", "rw,seclabel,relatime"),
    MountEntry::new("selinuxfs", "/sys/fs/selinux", "selinuxfs", "rw,relatime"),
    MountEntry::new(
        "/dev/block/platform/msm_sdcc.1/by-name/system",
        "/system",
        "ext4",
        "ro,seclabel,relatime,data=ordered",
    ),
    MountEntry::new(
        "/dev/block/platform/msm_sdcc.1/by-name/userdata",
        "/data",
        "ext4",
        "rw,seclabel,nosuid,nodev,relatime,noauto_da_alloc,data=ordered",
    ),
    MountEntry::new(
        "/dev/block/platform/msm_sdcc.1/by-name/cache",
        "/cache",
        "ext4",
        "rw,seclabel,nosuid,nodev,relatime,data=ordered",
    ),
    MountEntry::new(
        "/dev/block/platform/msm_sdcc.1/by-name/persist",
        "/persist",
        "ext4",
        "rw,seclabel,nosuid,nodev,relatime,data=ordered",
    ),
    MountEntry::new(
        "/data/media",
        "/storage/emulated",
        "sdcardfs",
        "rw,nosuid,nodev,noexec,noatime",
    ),
    MountEntry::new(
        "/data/media",
        "/sdcard",
        "sdcardfs",
        "rw,nosuid,nodev,noexec,noatime",
    ),
];

/// The directory holding `path`, or `None` when `path` has no `/` at all.
fn parent_of(path: &str) -> Option<String> {
    match path.rfind('/') {
        Some(0) => Some("/".to_string()),
        Some(i) => Some(path[..i].to_string()),
        None => None,
    }
}

/// The mounted filesystems of a stock Ubuntu 22.04 cloud image on one virtual disk, in mount
/// order. Every mount point exists in the directory model above. Rendered into `/proc/mounts`,
/// `/proc/self/mountinfo` and the `mount` command, and consulted for each path's read-only and
/// `noexec` policy.
pub const MOUNT_TABLE: [MountEntry; 20] = [
    MountEntry::new("sysfs", "/sys", "sysfs", "rw,nosuid,nodev,noexec,relatime"),
    MountEntry::new("proc", "/proc", "proc", "rw,nosuid,nodev,noexec,relatime"),
    MountEntry::new(
        "udev",
        "/dev",
        "devtmpfs",
        "rw,nosuid,relatime,size=1968376k,nr_inodes=492094,mode=755,inode64",
    ),
    MountEntry::new(
        "devpts",
        "/dev/pts",
        "devpts",
        "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000",
    ),
    MountEntry::new(
        "tmpfs",
        "/run",
        "tmpfs",
        "rw,nosuid,nodev,noexec,relatime,size=402244k,mode=755,inode64",
    ),
    // Ubuntu's cloud images boot without an initramfs root device name, so the root filesystem
    // shows as `/dev/root` (the Xen disk's first partition, `xvda1`).
    MountEntry::new(
        "/dev/root",
        "/",
        "ext4",
        "rw,relatime,discard,errors=remount-ro",
    ),
    MountEntry::new(
        "securityfs",
        "/sys/kernel/security",
        "securityfs",
        "rw,nosuid,nodev,noexec,relatime",
    ),
    MountEntry::new("tmpfs", "/dev/shm", "tmpfs", "rw,nosuid,nodev,inode64"),
    MountEntry::new(
        "tmpfs",
        "/run/lock",
        "tmpfs",
        "rw,nosuid,nodev,noexec,relatime,size=5120k,inode64",
    ),
    MountEntry::new(
        "cgroup2",
        "/sys/fs/cgroup",
        "cgroup2",
        "rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot",
    ),
    MountEntry::new(
        "pstore",
        "/sys/fs/pstore",
        "pstore",
        "rw,nosuid,nodev,noexec,relatime",
    ),
    MountEntry::new(
        "bpf",
        "/sys/fs/bpf",
        "bpf",
        "rw,nosuid,nodev,noexec,relatime,mode=700",
    ),
    MountEntry::new(
        "hugetlbfs",
        "/dev/hugepages",
        "hugetlbfs",
        "rw,relatime,pagesize=2M",
    ),
    MountEntry::new(
        "mqueue",
        "/dev/mqueue",
        "mqueue",
        "rw,nosuid,nodev,noexec,relatime",
    ),
    MountEntry::new(
        "debugfs",
        "/sys/kernel/debug",
        "debugfs",
        "rw,nosuid,nodev,noexec,relatime",
    ),
    MountEntry::new(
        "tracefs",
        "/sys/kernel/tracing",
        "tracefs",
        "rw,nosuid,nodev,noexec,relatime",
    ),
    MountEntry::new(
        "fusectl",
        "/sys/fs/fuse/connections",
        "fusectl",
        "rw,nosuid,nodev,noexec,relatime",
    ),
    MountEntry::new(
        "configfs",
        "/sys/kernel/config",
        "configfs",
        "rw,nosuid,nodev,noexec,relatime",
    ),
    MountEntry::new(
        "/dev/xvda15",
        "/boot/efi",
        "vfat",
        "rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro",
    ),
    MountEntry::new(
        "tmpfs",
        "/run/user/0",
        "tmpfs",
        "rw,nosuid,nodev,relatime,size=402240k,nr_inodes=100560,mode=700,inode64",
    ),
];

/// The one vCPU of the Ubuntu host, an EC2 Xen guest on a Broadwell E5-2686 v4. The layout (the
/// tab-padded keys, the blank line that ends a processor's block) is the 5.15 kernel's, recorded on
/// 2026-10-07 from a reference host's `/proc/cpuinfo`; the values describe this persona's CPU and
/// are [unverified]: composed from what EC2 publishes for its `t2` family, not captured from one.
/// `nproc` counts its `processor` entries and `top` its one `%Cpu(s)` line, so the three agree.
pub const UBUNTU_CPUINFO: &str = "processor\t: 0\n\
vendor_id\t: GenuineIntel\n\
cpu family\t: 6\n\
model\t\t: 79\n\
model name\t: Intel(R) Xeon(R) CPU E5-2686 v4 @ 2.30GHz\n\
stepping\t: 1\n\
microcode\t: 0xb000040\n\
cpu MHz\t\t: 2299.998\n\
cache size\t: 46080 KB\n\
physical id\t: 0\n\
siblings\t: 1\n\
core id\t\t: 0\n\
cpu cores\t: 1\n\
apicid\t\t: 0\n\
initial apicid\t: 0\n\
fpu\t\t: yes\n\
fpu_exception\t: yes\n\
cpuid level\t: 13\n\
wp\t\t: yes\n\
flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx rdtscp lm constant_tsc rep_good nopl xtopology cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm cpuid_fault invpcid_single pti fsgsbase bmi1 avx2 smep bmi2 erms invpcid xsaveopt\n\
bugs\t\t: cpu_meltdown spectre_v1 spectre_v2 spec_store_bypass l1tf mds swapgs itlb_multihit mmio_stale_data\n\
bogomips\t: 4599.99\n\
clflush size\t: 64\n\
cache_alignment\t: 64\n\
address sizes\t: 46 bits physical, 48 bits virtual\n\
power management:\n\
\n";

/// One `/proc/meminfo` line: the field, its value, and whether the kernel writes ` kB` after it
/// (the huge-page counts are bare numbers).
type MemLine = (&'static str, u64, bool);

/// The Ubuntu host's memory [unverified: composed, not captured]. The totals are the ones `top`
/// already reports for this host (3923.7 MiB, which the `udev` and `/run` sizes in the mount table
/// also imply), and the rest is arranged so the kernel's own identities hold: the anon and file
/// LRU lists add up to `Active` and `Inactive`, `Slab` is its two halves, and the file lists equal
/// `Buffers` + `Cached` less `Shmem`.
const UBUNTU_MEMINFO: [MemLine; 50] = [
    ("MemTotal", 4_017_836, true),
    ("MemFree", 2_405_196, true),
    ("MemAvailable", 3_452_180, true),
    ("Buffers", 163_204, true),
    ("Cached", 1_039_408, true),
    ("SwapCached", 0, true),
    ("Active", 563_524, true),
    ("Inactive", 936_236, true),
    ("Active(anon)", 95_320, true),
    ("Inactive(anon)", 203_424, true),
    ("Active(file)", 468_204, true),
    ("Inactive(file)", 732_812, true),
    ("Unevictable", 18_432, true),
    ("Mlocked", 18_432, true),
    ("SwapTotal", 0, true),
    ("SwapFree", 0, true),
    ("Dirty", 156, true),
    ("Writeback", 0, true),
    ("AnonPages", 298_744, true),
    ("Mapped", 212_880, true),
    ("Shmem", 1_596, true),
    ("KReclaimable", 80_548, true),
    ("Slab", 142_148, true),
    ("SReclaimable", 79_816, true),
    ("SUnreclaim", 62_332, true),
    ("KernelStack", 3_232, true),
    ("PageTables", 5_716, true),
    ("Bounce", 0, true),
    ("WritebackTmp", 0, true),
    ("CommitLimit", 2_008_918, true),
    ("Committed_AS", 2_512_364, true),
    ("VmallocTotal", 34_359_738_367, true),
    ("VmallocUsed", 24_692, true),
    ("VmallocChunk", 0, true),
    ("Percpu", 1_216, true),
    ("HardwareCorrupted", 0, true),
    ("AnonHugePages", 0, true),
    ("ShmemHugePages", 0, true),
    ("ShmemPmdMapped", 0, true),
    ("FileHugePages", 0, true),
    ("FilePmdMapped", 0, true),
    ("HugePages_Total", 0, false),
    ("HugePages_Free", 0, false),
    ("HugePages_Rsvd", 0, false),
    ("HugePages_Surp", 0, false),
    ("Hugepagesize", 2_048, true),
    ("Hugetlb", 0, true),
    ("DirectMap4k", 235_520, true),
    ("DirectMap2M", 3_958_784, true),
    ("DirectMap1G", 0, true),
];

/// The Nexus 5's memory [unverified: composed, not captured]: 2 GiB less what the radio and the
/// graphics carve out, no swap, and the 3.4 kernel's fields (no `MemAvailable`, which arrived in
/// 3.14). The same identities hold as for the Ubuntu host, plus `HighTotal` + `LowTotal` =
/// `MemTotal` and likewise for the free halves.
const ANDROID_MEMINFO: [MemLine; 37] = [
    ("MemTotal", 1_875_408, true),
    ("MemFree", 112_432, true),
    ("Buffers", 4_724, true),
    ("Cached", 612_844, true),
    ("SwapCached", 0, true),
    ("Active", 502_316, true),
    ("Inactive", 804_460, true),
    ("Active(anon)", 312_000, true),
    ("Inactive(anon)", 377_208, true),
    ("Active(file)", 190_316, true),
    ("Inactive(file)", 427_252, true),
    ("Unevictable", 0, true),
    ("Mlocked", 0, true),
    ("HighTotal", 1_085_440, true),
    ("HighFree", 41_208, true),
    ("LowTotal", 789_968, true),
    ("LowFree", 71_224, true),
    ("SwapTotal", 0, true),
    ("SwapFree", 0, true),
    ("Dirty", 24, true),
    ("Writeback", 0, true),
    ("AnonPages", 689_208, true),
    ("Mapped", 301_120, true),
    ("Shmem", 12_340, true),
    ("Slab", 78_440, true),
    ("SReclaimable", 28_116, true),
    ("SUnreclaim", 50_324, true),
    ("KernelStack", 6_320, true),
    ("PageTables", 12_408, true),
    ("NFS_Unstable", 0, true),
    ("Bounce", 0, true),
    ("WritebackTmp", 0, true),
    ("CommitLimit", 937_704, true),
    ("Committed_AS", 1_432_604, true),
    ("VmallocTotal", 245_760, true),
    ("VmallocUsed", 169_356, true),
    ("VmallocChunk", 6_300, true),
];

/// `/proc/meminfo` as the kernel writes it: the name and colon padded to 16 columns, the value
/// right-aligned in 8, then ` kB` where the field has a unit (a name too long for that gets one
/// space and a five-column value).
fn render_meminfo(lines: &[MemLine]) -> String {
    let mut out = String::new();
    for &(name, value, kb) in lines {
        let label = format!("{name}:");
        let unit = if kb { " kB" } else { "" };
        if label.len() > 16 {
            // The kernel prints `HardwareCorrupted` with a format of its own, one space and a
            // five-column value.
            out.push_str(&format!("{label} {value:>5}{unit}\n"));
        } else {
            out.push_str(&format!("{label:<16}{value:>8}{unit}\n"));
        }
    }
    out
}

/// `/proc/mounts` format: `source mountpoint type options 0 0`.
fn render_mounts(table: &[MountEntry]) -> String {
    let mut out = String::new();
    for m in table {
        out.push_str(&format!(
            "{} {} {} {} 0 0\n",
            m.source, m.point, m.fstype, m.opts
        ));
    }
    out
}

/// `/proc/self/mountinfo` format: `id parent major:minor root mountpoint mount-opts - type
/// source super-opts`. Ids are sequential from the table; the per-mount options are the flags
/// (`rw,nosuid,...`) and the super options the rest, as the kernel splits them.
fn render_mountinfo(table: &[MountEntry]) -> String {
    let root_pos = table.iter().position(|m| m.point == "/").unwrap_or(0);
    let mut out = String::new();
    for (i, m) in table.iter().enumerate() {
        let id = 20 + i;
        let parent = if m.point == "/" { 1 } else { 20 + root_pos };
        let (mount_opts, super_opts): (Vec<&str>, Vec<&str>) = m.opts.split(',').partition(|o| {
            matches!(
                *o,
                "rw" | "ro" | "nosuid" | "nodev" | "noexec" | "relatime" | "noatime"
            )
        });
        let super_opts = if super_opts.is_empty() {
            "rw".to_string()
        } else {
            format!("rw,{}", super_opts.join(","))
        };
        out.push_str(&format!(
            "{id} {parent} 0:{} / {} {} - {} {} {super_opts}\n",
            i + 21,
            m.point,
            mount_opts.join(","),
            m.fstype,
            m.source
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve_in(fs: &FakeFs, path: &str, follow_final: bool) -> Result<String, FsError> {
        let p = fs.lock();
        fs.resolve(&p, path, follow_final)
    }

    fn read_string(fs: &FakeFs, path: &str) -> String {
        String::from_utf8(fs.read_all(path, 8192).unwrap()).unwrap()
    }

    /// Every file that exposes the mount table agrees, and every mount point it names is a
    /// directory the shell will `cd` into: a table naming a path `ls` denies is the same
    /// contradiction as the missing file was.
    #[test]
    fn mount_table_is_exposed_consistently_and_every_mount_point_exists() {
        let fs = FakeFs::new();
        let mounts = read_string(&fs, "/proc/mounts");
        assert_eq!(read_string(&fs, "/proc/self/mounts"), mounts);
        assert_eq!(read_string(&fs, "/etc/mtab"), mounts);
        assert!(mounts.contains("/dev/root / ext4 rw,relatime,discard,errors=remount-ro 0 0\n"));
        assert_eq!(mounts.lines().count(), MOUNT_TABLE.len());
        let info = read_string(&fs, "/proc/self/mountinfo");
        assert_eq!(info.lines().count(), MOUNT_TABLE.len());
        assert!(info.contains(" / / rw,relatime - ext4 /dev/root rw,discard,errors=remount-ro\n"));
        for m in MOUNT_TABLE {
            assert!(
                fs.is_dir(m.point),
                "{} is mounted but not a directory",
                m.point
            );
        }
        assert!(fs.list_dir("/etc").unwrap().contains(&"mtab".to_string()));
    }

    /// A path's mount is the longest one covering where the path really is, so a link into `/usr`
    /// is on the root disk and a link into `/run` is on the `/run` tmpfs; a path that is not there
    /// has none.
    #[test]
    fn mount_of_follows_links_to_the_longest_covering_mount() {
        let fs = FakeFs::new();
        let point = |path: &str| fs.mount_of(path).map(|m| m.point);
        assert_eq!(point("/"), Some("/"));
        assert_eq!(point("/etc/passwd"), Some("/"));
        assert_eq!(point("/bin/busybox"), Some("/"));
        assert_eq!(point("/run/user"), Some("/run"));
        assert_eq!(point("/run/user/0"), Some("/run/user/0"));
        assert_eq!(point("/var/run/lock"), Some("/run/lock"));
        assert_eq!(point("/boot/efi"), Some("/boot/efi"));
        assert_eq!(point("/nonexistent"), None);
        assert_eq!(fs.mounts().len(), MOUNT_TABLE.len());
        let phone = FakeFs::android();
        assert_eq!(
            phone.mount_of("/sdcard").map(|m| m.fstype),
            Some("sdcardfs")
        );
        assert_eq!(phone.mount_of("/system").map(|m| m.point), Some("/system"));
        assert_eq!(phone.mounts().len(), 12);
    }

    /// The Android snapshot describes one device, and the same device the ADB banner announces.
    #[test]
    fn the_android_snapshot_is_one_coherent_device() {
        let mut fs = FakeFs::android();
        let build_prop = read_string(&fs, "/system/build.prop");
        for expected in [
            persona::ANDROID_MODEL,
            persona::ANDROID_DEVICE,
            persona::ANDROID_RELEASE,
            persona::ANDROID_SDK,
            persona::ANDROID_BUILD_ID,
        ] {
            assert!(build_prop.contains(expected), "build.prop lacks {expected}");
        }
        assert!(read_string(&fs, "/proc/version").contains(persona::ANDROID_KERNEL_RELEASE));
        // The directories an ADB dropper writes to, and the ones it lists first.
        for dir in ["/data/local/tmp", "/sdcard", "/system/bin", "/system/xbin"] {
            assert!(fs.is_dir(dir), "{dir} must exist");
        }
        assert!(fs.is_executable("/system/xbin/busybox"), "rooted device");
        assert!(fs.is_executable("/system/bin/sh"));
        // /system is mounted read-only, and the mount table says so, so a payload dropped there
        // is refused rather than silently accepted.
        let mounts = read_string(&fs, "/proc/mounts");
        assert!(mounts.contains(" /system ext4 ro,"), "{mounts}");
        assert!(mounts.contains(" /data ext4 rw,"), "{mounts}");
        assert_eq!(
            fs.write_file("/system/bin/payload", b"x"),
            Err(FsError::ReadOnly)
        );
        assert_eq!(fs.make_dir("/system/evil"), Err(FsError::ReadOnly));
        assert_eq!(
            fs.remove_path("/system/bin/sh"),
            Err(FsError::ReadOnly),
            "a read-only mount refuses deletions too"
        );
        assert!(fs.write_file("/data/local/tmp/payload", b"x").is_ok());
        assert!(fs.write_file("/sdcard/payload", b"x").is_ok());
        // Nothing from the Linux server leaks into the phone.
        assert!(fs.read_all("/etc/os-release", 8192).is_err());
        assert!(!fs.is_dir("/home"));
    }

    #[test]
    fn every_directory_the_loader_probes_exists_and_is_listable() {
        let fs = FakeFs::new();
        for dir in [
            "/var/run", "/mnt", "/usr", "/dev", "/dev/shm", "/tmp", "/var",
        ] {
            assert!(fs.is_dir(dir), "{dir} must exist");
            assert!(fs.list_dir(dir).is_some(), "{dir} must be listable");
        }
    }

    #[test]
    fn root_listing_entries_and_file_ancestors_are_directories_too() {
        let fs = FakeFs::new();
        assert!(fs.is_dir("/"));
        assert!(fs.is_dir("/bin"), "advertised by ls /");
        assert!(fs.is_dir("/proc"), "ancestor of /proc/cpuinfo");
        assert!(!fs.is_dir("/nonexistent"));
        assert!(!fs.is_dir("/etc/hostname"), "a file is not a directory");
    }

    #[test]
    fn create_file_needs_an_existing_directory_and_then_shows_in_the_listing() {
        let mut fs = FakeFs::new();
        assert_eq!(fs.create_file("/tmp/.x"), Ok(()));
        assert!(fs.list_dir("/tmp").unwrap().contains(&".x".to_string()));
        assert_eq!(fs.read_all("/tmp/.x", 8192), Ok(Vec::new()));
        assert_eq!(
            fs.create_file("/nonexistent/.x"),
            Err(FsError::NoSuchDirectory("/nonexistent".to_string()))
        );
        assert!(
            !fs.list_dir("/").unwrap().contains(&".x".to_string()),
            "a file created in /tmp must not appear at /"
        );
    }

    // The `is_dir` and `list_dir` goldens below were captured from the string-map FakeFs this
    // node model replaced, so they pin what the shell answered before the refactor. Paths the
    // old heuristics answered wrongly are left out and asserted separately where they change.

    const UBUNTU_DIRS: &[&str] = &[
        "/",
        "/bin",
        "/boot",
        "/boot/efi",
        "/dev",
        "/dev/hugepages",
        "/dev/mqueue",
        "/dev/pts",
        "/dev/shm",
        "/etc",
        "/home",
        "/lib",
        "/lib64",
        "/media",
        "/mnt",
        "/opt",
        "/proc",
        "/proc/self",
        "/root",
        "/run",
        "/run/lock",
        "/run/user",
        "/run/user/0",
        "/sbin",
        "/srv",
        "/sys",
        "/sys/fs",
        "/sys/fs/bpf",
        "/sys/fs/cgroup",
        "/sys/fs/fuse",
        "/sys/fs/fuse/connections",
        "/sys/fs/pstore",
        "/sys/kernel",
        "/sys/kernel/config",
        "/sys/kernel/debug",
        "/sys/kernel/security",
        "/sys/kernel/tracing",
        "/tmp",
        "/usr",
        "/usr/bin",
        "/var",
        "/var/run",
        "/var/tmp",
    ];

    const UBUNTU_NOT_DIRS: &[&str] = &[
        "/bin/bash",
        "/bin/busybox",
        "/bin/sh",
        "/etc/hostname",
        "/etc/hosts",
        "/etc/mtab",
        "/etc/os-release",
        "/etc/passwd",
        "/nonexistent",
        "/proc/cpuinfo",
        "/proc/mounts",
        "/proc/self/mountinfo",
        "/proc/self/mounts",
        "/proc/self/nothing",
        "/proc/version",
        "/tmp/x",
        "/usr/bin/wget",
        "/usr/share",
    ];

    const ANDROID_DIRS: &[&str] = &[
        "/",
        "/acct",
        "/cache",
        "/config",
        "/d",
        "/data",
        "/data/local",
        "/data/local/tmp",
        "/dev",
        "/etc",
        "/mnt",
        "/oem",
        "/persist",
        "/proc",
        "/proc/self",
        "/root",
        "/sbin",
        "/sdcard",
        "/storage",
        "/storage/emulated",
        "/storage/emulated/0",
        "/sys",
        "/system",
        "/system/bin",
        "/system/etc",
        "/system/xbin",
        "/vendor",
    ];

    const ANDROID_NOT_DIRS: &[&str] = &[
        "/dev/pts",
        "/etc/hostname",
        "/nonexistent",
        "/proc/cpuinfo",
        "/proc/mounts",
        "/proc/self/mountinfo",
        "/proc/self/mounts",
        "/proc/self/nothing",
        "/proc/version",
        "/sys/fs/selinux",
        "/system/bin/app_process",
        "/system/bin/env",
        "/system/bin/ps",
        "/system/bin/sh",
        "/system/bin/toolbox",
        "/system/bin/top",
        "/system/bin/toybox",
        "/system/build.prop",
        "/system/etc/hosts",
        "/system/xbin/busybox",
        "/system/xbin/su",
        "/tmp/x",
        "/usr/lib",
        "/usr/sbin",
        "/usr/share",
    ];

    const UBUNTU_LISTINGS: &str = "\
/: bin boot dev etc home lib lib32 lib64 libx32 media mnt opt proc root run sbin srv sys tmp usr var
/boot: efi grub
/boot/efi: EFI
/dev: hugepages mqueue null pts random shm stderr stdin stdout tty urandom zero
/dev/hugepages:
/dev/mqueue:
/dev/pts: 0 ptmx
/dev/shm:
/etc: alternatives apt bash.bashrc cron.d cron.daily cron.hourly cron.monthly cron.weekly crontab debian_version default environment fstab group gshadow host.conf hostname hosts init.d issue issue.net ld.so.conf ld.so.conf.d localtime login.defs lsb-release machine-id modules mtab mysql netplan nginx nsswitch.conf os-release pam.d passwd php postgresql profile profile.d redis resolv.conf shadow shells ssh sudoers sudoers.d sysctl.conf sysctl.d systemd timezone
/etc/systemd: system user
/etc/systemd/system: getty.target.wants graphical.target.wants multi-user.target.wants redis.service sshd.service sysinit.target.wants syslog.service
/etc/systemd/system/sysinit.target.wants: apparmor.service blk-availability.service keyboard-setup.service lvm2-monitor.service multipathd.service systemd-timesyncd.service
/home: deploy ubuntu
/mnt:
/root: .bashrc .cache .profile .ssh
/run: lock user
/run/lock:
/run/user: 0
/run/user/0:
/sys: block bus class dev devices firmware fs hypervisor kernel module power
/sys/fs: bpf cgroup ext4 fuse pstore
/sys/fs/bpf:
/sys/fs/cgroup:
/sys/fs/fuse: connections
/sys/fs/fuse/connections:
/sys/fs/pstore:
/sys/kernel: config debug mm security slab tracing uevent_seqnum
/sys/kernel/config:
/sys/kernel/debug:
/sys/kernel/security:
/sys/kernel/tracing:
/tmp:
/usr: bin games include lib lib32 lib64 libx32 local sbin share src
/var: backups cache lib local lock log mail opt run spool tmp www
/var/spool: cron
/var/spool/cron: crontabs
/var/spool/cron/crontabs:
/var/tmp:
";

    const ANDROID_LISTINGS: &str = "\
/: acct cache config d data default.prop dev etc init init.rc mnt oem persist proc root sbin sdcard storage sys system ueventd.rc vendor
/cache: backup lost+found recovery
/data: anr app backup dalvik-cache data local media misc property system user
/data/local: tmp
/data/local/tmp:
/dev: block cpuctl null socket zero
/mnt: asec obb runtime secure shell
/proc:
/root:
/sbin: adbd healthd ueventd watchdogd
/sdcard: Alarms Android DCIM Download Movies Music Notifications Pictures Podcasts Ringtones
/storage: emulated self
/storage/emulated: 0 legacy
/storage/emulated/0:
/sys: block class devices fs kernel
/system: app bin build.prop etc fonts framework lib media priv-app tts usr vendor xbin
/system/bin: am app_process base64 cat chmod cp cut dalvikvm date df du dumpsys env find free getenforce getprop head hostname id ifconfig ip linker logcat ls md5sum mkdir mount mv nc netstat nslookup od ping pm ps reboot rm route screencap setprop sh sha1sum sha256sum sleep stat tail toolbox top toybox tr umount uptime wc which wm
/system/etc: hosts
/system/xbin: busybox su
/vendor: firmware lib
";

    const ANDROID_PROC_MOUNTS: &str = "\
rootfs / rootfs ro,seclabel,relatime 0 0
tmpfs /dev tmpfs rw,seclabel,nosuid,relatime,mode=755 0 0
devpts /dev/pts devpts rw,seclabel,relatime,mode=600 0 0
proc /proc proc rw,relatime 0 0
sysfs /sys sysfs rw,seclabel,relatime 0 0
selinuxfs /sys/fs/selinux selinuxfs rw,relatime 0 0
/dev/block/platform/msm_sdcc.1/by-name/system /system ext4 ro,seclabel,relatime,data=ordered 0 0
/dev/block/platform/msm_sdcc.1/by-name/userdata /data ext4 rw,seclabel,nosuid,nodev,relatime,noauto_da_alloc,data=ordered 0 0
/dev/block/platform/msm_sdcc.1/by-name/cache /cache ext4 rw,seclabel,nosuid,nodev,relatime,data=ordered 0 0
/dev/block/platform/msm_sdcc.1/by-name/persist /persist ext4 rw,seclabel,nosuid,nodev,relatime,data=ordered 0 0
/data/media /storage/emulated sdcardfs rw,nosuid,nodev,noexec,noatime 0 0
/data/media /sdcard sdcardfs rw,nosuid,nodev,noexec,noatime 0 0
";

    #[test]
    fn is_dir_answers_as_the_string_map_model_did() {
        for (name, fs, dirs, not_dirs) in [
            ("ubuntu", FakeFs::new(), UBUNTU_DIRS, UBUNTU_NOT_DIRS),
            ("android", FakeFs::android(), ANDROID_DIRS, ANDROID_NOT_DIRS),
        ] {
            for path in dirs {
                assert!(fs.is_dir(path), "{name}: {path} was a directory");
            }
            for path in not_dirs {
                assert!(!fs.is_dir(path), "{name}: {path} was not a directory");
            }
        }
        // The two names the usrmerge symlinks need as targets were not directories before; the
        // three root-listing entries below are files the listing shows but no content backs.
        let ubuntu = FakeFs::new();
        assert!(ubuntu.is_dir("/usr/sbin") && ubuntu.is_dir("/usr/lib"));
        let android = FakeFs::android();
        for file in ["/default.prop", "/init", "/init.rc", "/ueventd.rc"] {
            assert!(!android.is_dir(file), "{file} is listed, not a directory");
        }
    }

    #[test]
    fn list_dir_answers_as_the_string_map_model_did() {
        for (name, fs, listings) in [
            ("ubuntu", FakeFs::new(), UBUNTU_LISTINGS),
            ("android", FakeFs::android(), ANDROID_LISTINGS),
        ] {
            for line in listings.lines() {
                let (path, names) = line.split_once(':').unwrap();
                let mut listed = fs
                    .list_dir(path)
                    .unwrap_or_else(|| panic!("{name}: {path} was listable"));
                listed.sort();
                assert_eq!(listed.join(" "), names.trim(), "{name}: ls {path}");
            }
        }
        // /var/run was an empty directory and is /run now, as on a real box; /proc lists the
        // kernel's own files (a shell adds its pid directories).
        let fs = FakeFs::new();
        assert_eq!(fs.list_dir("/var/run"), fs.list_dir("/run"));
        assert_eq!(
            fs.list_dir("/proc"),
            Some(
                [
                    "cmdline",
                    "cpuinfo",
                    "devices",
                    "filesystems",
                    "meminfo",
                    "modules",
                    "mounts",
                    "partitions",
                    "self",
                    "swaps",
                    "sys",
                    "version"
                ]
                .map(String::from)
                .to_vec()
            )
        );
    }

    #[test]
    fn android_proc_mounts_bytes_are_unchanged() {
        let fs = FakeFs::android();
        assert_eq!(read_string(&fs, "/proc/mounts"), ANDROID_PROC_MOUNTS);
        assert_eq!(read_string(&fs, "/proc/self/mounts"), ANDROID_PROC_MOUNTS);
    }

    /// A small deterministic generator, so the property test needs no new dependency and replays
    /// identically.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// A blob of random pieces and its full materialization, computed piece by piece rather than
    /// through `read_range`.
    fn random_blob(rng: &mut Rng) -> (Blob, Vec<u8>) {
        let mut pieces = Vec::new();
        let mut naive = Vec::new();
        for _ in 0..rng.below(7) {
            let len = rng.below(40);
            match rng.below(4) {
                3 => {
                    // Lengths straddle the 64-byte header, and the planted newline may land in it
                    // (where the header wins), at its edge, or in the filler.
                    let len = rng.below(200);
                    let mut header = [0u8; ELF_HEADER_LEN];
                    header.iter_mut().for_each(|byte| *byte = rng.next() as u8);
                    let newline_at = (rng.below(2) == 0).then(|| rng.below(220));
                    naive.extend((0..len).map(|i| {
                        if let Some(byte) = header.get(i as usize) {
                            *byte
                        } else if newline_at == Some(i) {
                            0x0a
                        } else {
                            0x80 | (i & 0x3f) as u8
                        }
                    }));
                    // Random bytes are no ELF header the generator lays out, so the body is the
                    // filler it keeps for one.
                    pieces.push(Piece::Elf(ElfImage {
                        header,
                        len,
                        newline_at,
                        name: "",
                    }));
                }
                0 => {
                    let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
                    naive.extend_from_slice(&bytes);
                    pieces.push(Piece::Bytes(Arc::new(bytes)));
                }
                1 => {
                    let byte = rng.next() as u8;
                    naive.extend(std::iter::repeat_n(byte, len as usize));
                    pieces.push(Piece::Fill { byte, len });
                }
                _ => {
                    let seed = rng.next();
                    naive.extend((0..len).map(|i| counter_byte(seed, i)));
                    pieces.push(Piece::Counter { seed, len });
                }
            }
        }
        let len = naive.len() as u64;
        (Blob { pieces, len }, naive)
    }

    #[test]
    fn read_range_equals_the_bounded_naive_slice_for_random_layouts() {
        let mut rng = Rng(7);
        for _ in 0..3000 {
            let (blob, naive) = random_blob(&mut rng);
            let total = naive.len() as u64;
            let (off, max_len) = match rng.below(6) {
                0 => (u64::MAX - rng.below(3), rng.below(20)),
                1 => (rng.below(total + 5), u64::MAX),
                _ => (rng.below(total + 5), rng.below(total + 5)),
            };
            let start = off.min(total);
            let end = start.saturating_add(max_len).min(total);
            let expected = &naive[start as usize..end as usize];
            let got = blob.read_range(off, max_len);
            assert_eq!(got, expected, "off={off} max_len={max_len} total={total}");
            assert!(got.len() as u64 <= max_len);
        }
    }

    #[test]
    fn read_range_saturates_instead_of_overflowing() {
        let blob = Blob::from_bytes(b"0123456789".to_vec());
        assert_eq!(blob.read_range(u64::MAX - 1, 10), Vec::<u8>::new());
        assert_eq!(blob.read_range(3, u64::MAX), b"3456789");
        assert_eq!(blob.read_range(10, 4), Vec::<u8>::new());
        assert_eq!(blob.read_range(2, 3), b"234");
        assert_eq!(blob.owned_bytes(), 10);
        let synthetic = Blob::fill(0xAA, 1 << 40);
        assert_eq!(synthetic.owned_bytes(), 0, "fill owns no bytes");
        assert_eq!(synthetic.read_range((1 << 40) - 2, 100), vec![0xAA, 0xAA]);
        assert_eq!(Blob::counter(9, 100).read_range(0, 100).len(), 100);
    }

    #[test]
    fn read_range_reads_files_and_refuses_directories_and_absences() {
        let fs = FakeFs::new();
        assert_eq!(
            fs.read_range("/etc/hostname", 0, 3).unwrap(),
            persona::hostname().as_bytes()[..3]
        );
        assert_eq!(
            fs.read_range("/etc/hostname", 1_000, 3),
            Ok(Vec::new()),
            "past the end is empty, not an error"
        );
        assert_eq!(fs.read_all("/etc", 16), Err(FsError::IsADirectory));
        assert_eq!(fs.read_all("/nonexistent", 16), Err(FsError::NoSuchFile));
        assert_eq!(
            fs.read_all("/nonexistent/deeper", 16),
            Err(FsError::NoSuchFile)
        );
        assert_eq!(
            fs.read_all("/etc/hostname/x", 16),
            Err(FsError::NotADirectory)
        );
    }

    #[test]
    fn the_usrmerge_symlinks_resolve_to_the_physical_paths() {
        let fs = FakeFs::new();
        assert_eq!(
            resolve_in(&fs, "/bin/busybox", true).unwrap(),
            "/usr/bin/busybox"
        );
        assert_eq!(resolve_in(&fs, "/var/run/.x", true).unwrap(), "/run/.x");
        assert_eq!(resolve_in(&fs, "/var/run/..", true).unwrap(), "/");
        assert_eq!(resolve_in(&fs, "/lib64", false).unwrap(), "/lib64");
        assert_eq!(resolve_in(&fs, "/lib64", true).unwrap(), "/usr/lib64");
        assert_eq!(
            fs.read_all("/bin/busybox", 64).unwrap(),
            fs.read_all("/usr/bin/busybox", 64).unwrap()
        );
        assert_eq!(
            fs.read_all("/etc/mtab", 8192).unwrap(),
            fs.read_all("/proc/self/mounts", 8192).unwrap()
        );
        assert!(fs.is_executable("/bin/busybox"));
        assert!(fs.is_dir("/var/run") && fs.is_dir("/bin") && fs.is_dir("/lib"));
        // Without the shell's generated layer there is no /proc/self/fd for the links to reach.
        assert_eq!(fs.read_all("/dev/stdin", 1), Err(FsError::NoSuchFile));
        assert!(!fs.file_exists("/dev/stdin"));
    }

    /// Every modeled binary is a regular executable node at its recorded path, with its recorded
    /// size, mode and header, reachable through the usrmerge link; `sh` is a link to dash. The
    /// phone has none of them.
    #[test]
    fn every_modeled_binary_is_a_node_with_its_recorded_size_mode_and_header() {
        let fs = FakeFs::new();
        for binary in binaries::BINARIES {
            let (blob, mode) = fs.content_and_mode(binary.path).unwrap();
            assert_eq!(blob.len(), binary.size, "{}", binary.path);
            assert_eq!(blob.owned_bytes(), 0, "{} is O(1)", binary.path);
            assert_eq!(mode, binary.mode, "{}", binary.path);
            assert!(fs.is_executable(binary.path), "{}", binary.path);
            assert_eq!(
                fs.read_range(binary.path, 0, 64).unwrap(),
                binary.header(),
                "{}",
                binary.path
            );
            let merged = binary.path.strip_prefix("/usr").unwrap();
            assert_eq!(resolve_in(&fs, merged, true).unwrap(), binary.path);
            let last = binary.size - 1;
            assert_eq!(fs.read_range(merged, last, 10).unwrap().len(), 1);
            assert_eq!(fs.read_range(merged, binary.size, 10), Ok(Vec::new()));
        }
        assert_eq!(resolve_in(&fs, "/bin/sh", true).unwrap(), "/usr/bin/dash");
        assert_eq!(
            resolve_in(&fs, "/usr/bin/sh", false).unwrap(),
            "/usr/bin/sh"
        );
        assert_eq!(
            fs.read_all("/bin/sh", 64).unwrap(),
            fs.read_all("/bin/dash", 64).unwrap()
        );
        let android = FakeFs::android();
        assert!(android.read_all("/usr/bin/busybox", 8).is_err());
    }

    /// Saving bytes that are exactly a modeled image (what `cat /proc/self/exe > FILE` does) keeps
    /// them as the image, so a 2 MiB copy costs the connection its path and node, not its bytes.
    #[test]
    fn writing_the_bytes_of_an_image_stores_the_image() {
        let (mut fs, budget) = budgeted(1_000, 10);
        let busybox = binaries::find("busybox").unwrap();
        let bytes = busybox.blob().read_range(0, u64::MAX);
        assert_eq!(fs.write_file("/tmp/.bb", &bytes), Ok(()));
        assert_eq!(budget.owned_bytes_used(), 8, "the path only");
        let (blob, mode) = fs.content_and_mode("/tmp/.bb").unwrap();
        assert_eq!(blob.as_elf(), Some(busybox.image()));
        assert_eq!(mode, MODE_FILE);
        assert_eq!(fs.read_all("/tmp/.bb", u64::MAX).unwrap(), bytes);
        // Anything else that large is content, and the budget refuses it.
        let mut other = bytes.clone();
        other[100] ^= 1;
        assert_eq!(
            fs.write_file("/tmp/.cc", &other),
            Err(FsError::FileTooLarge)
        );
    }

    #[test]
    fn a_symlink_cycle_gives_eloop_after_forty_hops() {
        let mut fs = FakeFs::new();
        fs.lock()
            .overlay
            .nodes
            .insert("/tmp/a".into(), Node::symlink("b"));
        fs.lock()
            .overlay
            .nodes
            .insert("/tmp/b".into(), Node::symlink("a"));
        assert_eq!(resolve_in(&fs, "/tmp/a", true), Err(FsError::TooManyLinks));
        assert_eq!(fs.read_all("/tmp/a", 1), Err(FsError::TooManyLinks));
        assert!(!fs.is_dir("/tmp/a") && !fs.file_exists("/tmp/a"));
        // A chain one link short of the cap still resolves; one over does not.
        for i in 0..40 {
            fs.lock()
                .overlay
                .nodes
                .insert(format!("/tmp/l{i}"), Node::symlink(&format!("l{}", i + 1)));
        }
        fs.lock()
            .overlay
            .nodes
            .insert("/tmp/l40".into(), Node::symlink("/etc/hostname"));
        assert_eq!(resolve_in(&fs, "/tmp/l1", true).unwrap(), "/etc/hostname");
        assert_eq!(resolve_in(&fs, "/tmp/l0", true), Err(FsError::TooManyLinks));
        // `rm` acts on the link itself, so it works on a cycle.
        assert_eq!(fs.remove_path("/tmp/a"), Ok(true));
        assert!(fs.lock().overlay.tombstones.contains("/tmp/a"));
    }

    #[test]
    fn mount_policy_follows_the_longest_matching_mount_point() {
        let ubuntu = FakeFs::new();
        for path in ["/", "/tmp/x", "/run/x", "/dev/null", "/etc/passwd"] {
            assert!(!ubuntu.snapshot.is_ro(path), "{path} is on a rw mount");
        }
        assert!(ubuntu.snapshot.is_noexec("/run"));
        assert!(ubuntu.snapshot.is_noexec("/run/lock/x"));
        assert!(ubuntu.snapshot.is_noexec("/dev/pts/0"));
        assert!(ubuntu.snapshot.is_noexec("/proc/version"));
        assert!(
            !ubuntu.snapshot.is_noexec("/run/user/0/x"),
            "the nested mount is exec-permitted although /run is not"
        );
        assert!(!ubuntu.snapshot.is_noexec("/tmp/x"));
        assert!(!ubuntu.snapshot.is_noexec("/dev/shm/x"));
        assert!(
            !ubuntu.snapshot.is_noexec("/runx"),
            "/runx is not under /run"
        );

        let android = FakeFs::android();
        for path in ["/system/bin/x", "/system", "/vendor/x", "/root/x", "/x"] {
            assert!(android.snapshot.is_ro(path), "{path} is read-only");
        }
        for path in [
            "/data/local/tmp/x",
            "/cache/x",
            "/sdcard/x",
            "/dev/null",
            "/systemx",
        ] {
            assert!(
                android.snapshot.is_ro(path) == (path == "/systemx"),
                "{path}"
            );
        }
        assert!(android.snapshot.is_noexec("/sdcard/x"));
        assert!(android.snapshot.is_noexec("/storage/emulated/0/x"));
        assert!(!android.snapshot.is_noexec("/data/local/tmp/x"));
    }

    #[test]
    fn stat_reports_kind_size_and_mount_policy_and_follows_links_on_request() {
        let fs = FakeFs::new();
        let hostname = fs.stat("/etc/hostname", true).unwrap();
        assert_eq!(hostname.kind, FileKind::Regular);
        assert_eq!(
            hostname.size,
            fs.read_all("/etc/hostname", READ_CAP).unwrap().len() as u64
        );
        assert!(!hostname.read_only && !hostname.no_exec);
        assert_eq!(fs.stat("/etc", true).unwrap().kind, FileKind::Directory);
        assert_eq!(
            fs.stat("/dev/null", true).unwrap().kind,
            FileKind::CharDevice
        );

        // `/var/run` is a link to `/run`: unfollowed it is the link, followed the directory on
        // its own mount.
        let link = fs.stat("/var/run", false).unwrap();
        assert_eq!(link.kind, FileKind::Symlink);
        assert_eq!(link.size, "/run".len() as u64);
        let run = fs.stat("/var/run", true).unwrap();
        assert_eq!(
            (run.kind, run.physical.as_str()),
            (FileKind::Directory, "/run")
        );
        assert!(run.no_exec && !run.read_only);
        assert_eq!(fs.stat("/bin/ls", true).unwrap().physical, "/usr/bin/ls");

        assert!(fs.stat("/no/such/path", true).is_none());
        assert!(fs.stat("/etc/hostname/child", true).is_none());

        let android = FakeFs::android();
        assert!(android.stat("/system/bin", true).unwrap().read_only);
        assert!(!android.stat("/data/local/tmp", true).unwrap().read_only);
        assert!(android.stat("/sdcard", true).unwrap().no_exec);
    }

    #[test]
    fn stat_sees_what_the_session_created_and_removed() {
        let mut fs = FakeFs::new();
        fs.write_file("/tmp/made", b"abc").unwrap();
        let made = fs.stat("/tmp/made", true).unwrap();
        assert_eq!(
            (made.kind, made.size, made.mode),
            (FileKind::Regular, 3, MODE_FILE)
        );
        fs.remove_path("/tmp/made").unwrap();
        assert!(fs.stat("/tmp/made", true).is_none());
        fs.remove_path("/etc/hostname").unwrap();
        assert!(fs.stat("/etc/hostname", true).is_none());
    }

    #[test]
    fn write_file_mode_stores_the_given_permission_bits_on_a_regular_file() {
        let mut fs = FakeFs::new();
        fs.write_file_mode("/tmp/run", b"x", 0o755).unwrap();
        fs.write_file_mode("/tmp/data", b"x", 0o644).unwrap();
        // A full st_mode (ADB) or stray high bits must not change the file type or leak in.
        fs.write_file_mode("/tmp/full", b"x", 0o100_750).unwrap();
        fs.write_file_mode("/tmp/high", b"x", 0o7_4000 | 0o600)
            .unwrap();
        assert!(fs.is_executable("/tmp/run"));
        assert!(!fs.is_executable("/tmp/data"));
        assert!(fs.is_executable("/tmp/full"));
        assert!(!fs.is_executable("/tmp/high"));
        assert_eq!(fs.stat("/tmp/run", true).unwrap().mode, 0o100_755);
        assert_eq!(fs.stat("/tmp/data", true).unwrap().mode, MODE_FILE);
        assert_eq!(fs.stat("/tmp/high", true).unwrap().mode, 0o100_600);
        // write_file keeps its 0644 default.
        fs.write_file("/tmp/plain", b"x").unwrap();
        assert!(!fs.is_executable("/tmp/plain"));
    }

    #[test]
    fn a_write_into_a_readonly_mount_is_refused_even_through_a_missing_parent() {
        let mut fs = FakeFs::android();
        assert_eq!(
            fs.write_file("/system/nodir/x", b"x"),
            Err(FsError::ReadOnly)
        );
        assert_eq!(fs.write_file("/vendor/x", b"x"), Err(FsError::ReadOnly));
        assert_eq!(fs.write_file("/root/x", b"x"), Err(FsError::ReadOnly));
        assert_eq!(
            fs.write_file("/data/nodir/x", b"x"),
            Err(FsError::NoSuchDirectory("/data/nodir".into()))
        );
    }

    #[test]
    fn devices_read_and_write_by_their_own_rules() {
        let mut fs = FakeFs::new();
        assert_eq!(fs.write_file("/dev/null", b"x"), Ok(()));
        assert_eq!(fs.read_all("/dev/null", 16), Ok(Vec::new()));
        assert!(
            !fs.lock().overlay.nodes.contains_key("/dev/null"),
            "a discarded write stores nothing"
        );
        assert_eq!(fs.read_all("/dev/zero", 4), Ok(vec![0, 0, 0, 0]));
        assert_eq!(fs.write_file("/dev/zero", b"x"), Ok(()));
        // No persona lists /dev/full, so the device is injected to exercise its rules.
        fs.lock()
            .overlay
            .nodes
            .insert("/dev/full".into(), Node::device(Device::Full));
        assert_eq!(fs.write_file("/dev/full", b"x"), Err(FsError::NoSpace));
        assert_eq!(fs.read_all("/dev/full", 2), Ok(vec![0, 0]));
        assert_eq!(fs.write_file("/dev/tty", b"x"), Ok(()));
        assert_eq!(fs.read_all("/dev/tty", 8), Ok(Vec::new()));
        let random = fs.read_all("/dev/urandom", 32).unwrap();
        assert_eq!(random.len(), 32);
        assert_ne!(random, vec![0; 32]);
        assert_eq!(fs.read_range("/dev/urandom", 8, 8).unwrap(), random[8..16]);
        assert_ne!(fs.read_all("/dev/random", 32).unwrap(), random);
        assert!(fs.file_exists("/dev/null") && !fs.is_dir("/dev/null"));
        assert_eq!(
            fs.read_all("/dev/zero", u64::MAX).unwrap().len() as u64,
            READ_CAP,
            "an unbounded read of an endless device is capped"
        );
        let mut android = FakeFs::android();
        assert_eq!(android.write_file("/dev/null", b"x"), Ok(()));
        assert_eq!(android.read_all("/dev/zero", 2), Ok(vec![0, 0]));
    }

    #[test]
    fn a_removed_baked_file_is_shadowed_by_its_tombstone_until_rewritten() {
        let mut fs = FakeFs::new();
        assert!(fs.file_exists("/etc/hostname"));
        assert_eq!(fs.remove_path("/etc/hostname"), Ok(true));
        assert!(!fs.file_exists("/etc/hostname"));
        assert_eq!(fs.read_all("/etc/hostname", 16), Err(FsError::NoSuchFile));
        assert!(
            !fs.list_dir("/etc")
                .unwrap()
                .contains(&"hostname".to_string())
        );
        assert_eq!(fs.remove_path("/etc/hostname"), Ok(false));
        assert_eq!(fs.write_file("/etc/hostname", b"new\n"), Ok(()));
        assert_eq!(fs.read_all("/etc/hostname", 16), Ok(b"new\n".to_vec()));
        assert_eq!(
            fs.list_dir("/etc")
                .unwrap()
                .iter()
                .filter(|name| *name == "hostname")
                .count(),
            1,
            "a rewritten baked name is listed once"
        );
        // A removed directory takes what was created under it along.
        assert_eq!(fs.make_dir("/tmp/a"), Ok(()));
        assert_eq!(fs.create_file("/tmp/a/f"), Ok(()));
        assert_eq!(fs.remove_path("/tmp/a"), Ok(true));
        assert_eq!(fs.make_dir("/tmp/a"), Ok(()));
        assert_eq!(fs.list_dir("/tmp/a"), Some(Vec::new()));
    }

    #[test]
    fn the_execute_bit_rides_the_node_mode() {
        let mut fs = FakeFs::new();
        assert!(
            !fs.mark_executable("/etc/hostname"),
            "baked files keep their modes"
        );
        assert!(fs.is_executable("/usr/bin/wget"));
        assert!(!fs.is_executable("/etc/hostname"));
        fs.create_file("/tmp/p").unwrap();
        assert!(!fs.is_executable("/tmp/p"));
        assert!(fs.mark_executable("/tmp/p"));
        assert!(fs.is_executable("/tmp/p"));
        // Truncating in place keeps the bit; a copy carries its source's mode.
        fs.write_file("/tmp/p", b"payload").unwrap();
        assert!(fs.is_executable("/tmp/p"));
        let (blob, mode) = fs.content_and_mode("/bin/busybox").unwrap();
        assert_eq!(mode, MODE_EXECUTABLE);
        fs.write_blob("/tmp/b", blob, mode).unwrap();
        assert!(fs.is_executable("/tmp/b"));
        let (blob, mode) = fs.content_and_mode("/etc/hostname").unwrap();
        fs.write_blob("/tmp/h", blob, mode).unwrap();
        assert!(!fs.is_executable("/tmp/h"));
        assert_eq!(
            fs.content_and_mode("/etc").err(),
            Some(FsError::IsADirectory)
        );
        assert_eq!(
            fs.content_and_mode("/nope").err(),
            Some(FsError::NoSuchFile)
        );
        // Nothing runs from a noexec mount, whatever its mode.
        fs.create_file("/run/x").unwrap();
        assert!(fs.mark_executable("/run/x"));
        assert!(!fs.is_executable("/run/x"));
        assert!(
            !fs.is_executable("/var/run/x"),
            "the same file through the link"
        );
        assert_eq!(fs.write_file("/tmp", b"x"), Err(FsError::IsADirectory));
    }

    fn budgeted(owned_bytes: u64, overlay_nodes: u64) -> (FakeFs, Arc<ConnectionBudget>) {
        let budget = ConnectionBudget::new(BudgetLimits {
            owned_bytes,
            overlay_nodes,
            ..BudgetLimits::standard()
        });
        (FakeFs::new().with_budget(budget.clone()), budget)
    }

    #[test]
    fn writes_charge_their_bytes_and_a_new_path_net_of_what_the_path_held() {
        let (mut fs, budget) = budgeted(100, 10);
        // The 6-byte path of a new node is charged with its content, once.
        assert_eq!(fs.write_file("/tmp/a", &[1; 60]), Ok(()));
        assert_eq!(budget.owned_bytes_used(), 66);
        // Overwriting swaps 60 for 90, so it needs 30 more, not 90, and no second path.
        assert_eq!(fs.write_file("/tmp/a", &[2; 90]), Ok(()));
        assert_eq!(budget.owned_bytes_used(), 96);
        assert_eq!(fs.write_file("/tmp/a", &[3; 10]), Ok(()));
        assert_eq!(budget.owned_bytes_used(), 16);
        // 79 bytes and a 6-byte path would bring the total to 101.
        assert_eq!(fs.write_file("/tmp/b", &[4; 79]), Err(FsError::NoSpace));
        assert_eq!(fs.write_file("/tmp/b", &[4; 78]), Ok(()));
        assert_eq!(budget.owned_bytes_used(), 100, "the cap itself fits");
        assert_eq!(fs.remove_path("/tmp/b"), Ok(true));
        assert_eq!(
            budget.owned_bytes_used(),
            22,
            "the tombstone keeps the path"
        );
        assert_eq!(fs.write_file("/tmp/c", &[4; 91]), Err(FsError::NoSpace));
        assert_eq!(
            fs.write_file("/tmp/c", &[4; 101]),
            Err(FsError::FileTooLarge)
        );
        assert!(!fs.file_exists("/tmp/c"), "a refused write inserts nothing");
        assert_eq!(budget.owned_bytes_used(), 22);
        assert_eq!(budget.overlay_nodes_used(), 2);
    }

    #[test]
    fn a_refused_node_gives_back_the_bytes_it_had_charged() {
        let (mut fs, budget) = budgeted(100, 1);
        assert_eq!(fs.write_file("/tmp/a", &[1; 10]), Ok(()));
        assert_eq!(fs.write_file("/tmp/b", &[1; 10]), Err(FsError::NoSpace));
        assert_eq!(
            budget.owned_bytes_used(),
            16,
            "the failed write left no charge behind (10 bytes and a 6-byte path)"
        );
        // Overwriting a file that already owns its slot never needs a second one.
        assert_eq!(fs.write_file("/tmp/a", &[1; 20]), Ok(()));
    }

    #[test]
    fn removing_returns_bytes_but_not_slots() {
        let (mut fs, budget) = budgeted(1_000, 10);
        fs.make_dir("/tmp/d").unwrap();
        fs.write_file("/tmp/d/a", &[1; 40]).unwrap();
        fs.write_file("/tmp/d/b", &[1; 40]).unwrap();
        fs.write_file("/tmp/c", &[1; 40]).unwrap();
        assert_eq!(
            (budget.owned_bytes_used(), budget.overlay_nodes_used()),
            (148, 4)
        );

        assert_eq!(fs.remove_path("/tmp/c"), Ok(true));
        assert_eq!(
            (budget.owned_bytes_used(), budget.overlay_nodes_used()),
            (108, 4)
        );
        // Removing a directory returns the content created under it; every node's path stays
        // charged with its slot.
        assert_eq!(fs.remove_path("/tmp/d"), Ok(true));
        assert_eq!(
            (budget.owned_bytes_used(), budget.overlay_nodes_used()),
            (28, 4)
        );
        // A removed path owns its slot, and its path charge, until something is created there
        // again.
        fs.make_dir("/tmp/d").unwrap();
        assert_eq!(
            (budget.owned_bytes_used(), budget.overlay_nodes_used()),
            (28, 4)
        );
        assert_eq!(fs.remove_path("/nonexistent"), Ok(false));
        assert_eq!(budget.overlay_nodes_used(), 4);
    }

    #[test]
    fn a_baked_path_needs_a_slot_to_be_overwritten_or_removed() {
        let (mut fs, budget) = budgeted(1_000, 10);
        fs.write_file("/etc/hostname", b"x\n").unwrap();
        assert_eq!(budget.overlay_nodes_used(), 1);
        fs.remove_path("/etc/passwd").unwrap();
        assert_eq!(budget.overlay_nodes_used(), 2);
    }

    #[test]
    fn names_over_the_limits_are_refused_by_every_writer() {
        let (mut fs, budget) = budgeted(1_000, 10);
        let long = format!("/tmp/{}", "a".repeat(256));
        assert_eq!(fs.write_file(&long, b"x"), Err(FsError::NameTooLong));
        assert_eq!(fs.create_file(&long), Err(FsError::NameTooLong));
        assert_eq!(fs.make_dir(&long), Err(FsError::NameTooLong));
        assert_eq!(
            fs.write_blob(&long, Blob::from_bytes(b"x".to_vec()), MODE_FILE),
            Err(FsError::NameTooLong)
        );
        assert_eq!(
            (budget.owned_bytes_used(), budget.overlay_nodes_used()),
            (0, 0)
        );
        assert_eq!(
            fs.write_file(&format!("/tmp/{}", "a".repeat(255)), b"x"),
            Ok(())
        );
    }

    #[test]
    fn synthetic_blobs_cost_no_content_but_do_cost_a_path_and_a_node() {
        let (mut fs, budget) = budgeted(10, 10);
        let huge = Blob::fill(0, 1 << 40);
        assert_eq!(fs.write_blob("/tmp/z", huge, MODE_FILE), Ok(()));
        assert_eq!(budget.owned_bytes_used(), 6, "the 6-byte path only");
        assert_eq!(budget.overlay_nodes_used(), 1);
        assert_eq!(fs.remove_path("/tmp/z"), Ok(true));
        assert_eq!(budget.owned_bytes_used(), 6);
    }

    #[test]
    fn two_filesystems_on_one_budget_draw_on_the_same_allowance() {
        let budget = ConnectionBudget::new(BudgetLimits {
            owned_bytes: 100,
            ..BudgetLimits::standard()
        });
        let mut a = FakeFs::new().with_budget(budget.clone());
        let mut b = FakeFs::android().with_budget(budget);
        assert_eq!(a.write_file("/tmp/a", &[1; 70]), Ok(()));
        // 76 used; the 17-byte path leaves room for 7 bytes of content.
        assert_eq!(
            b.write_file("/data/local/tmp/b", &[1; 8]),
            Err(FsError::NoSpace)
        );
        assert_eq!(b.write_file("/data/local/tmp/b", &[1; 7]), Ok(()));
    }

    #[test]
    fn shared_filesystems_see_each_others_files_dirs_modes_and_removals() {
        let base = FakeFs::new();
        let mut fs1 = base.share();
        let mut fs2 = base.share();

        assert_eq!(fs1.write_file("/tmp/from-one", b"alpha-bytes"), Ok(()));
        assert_eq!(
            fs2.read_all("/tmp/from-one", 64),
            Ok(b"alpha-bytes".to_vec())
        );
        assert_eq!(fs2.write_file("/tmp/from-two", b"beta"), Ok(()));
        assert_eq!(fs1.read_all("/tmp/from-two", 64), Ok(b"beta".to_vec()));
        assert_eq!(
            fs1.read_all("/tmp/from-one", 64),
            Ok(b"alpha-bytes".to_vec())
        );
        // The base handle is one more view of the same files.
        assert_eq!(base.read_all("/tmp/from-two", 64), Ok(b"beta".to_vec()));

        assert_eq!(fs1.make_dir("/tmp/dir-one"), Ok(()));
        assert!(fs2.is_dir("/tmp/dir-one"));
        assert_eq!(fs2.make_dir("/tmp/dir-one"), Err(FsError::Exists));
        assert!(
            fs2.list_dir("/tmp")
                .unwrap()
                .contains(&"dir-one".to_string())
        );

        assert!(!fs2.is_executable("/tmp/from-one"));
        assert!(fs1.mark_executable("/tmp/from-one"));
        assert!(fs2.is_executable("/tmp/from-one"));

        assert_eq!(fs1.create_symlink("/tmp/link-one", "/etc/hostname"), Ok(()));
        assert_eq!(
            fs2.link_target("/tmp/link-one").as_deref(),
            Some("/etc/hostname")
        );

        assert_eq!(
            fs1.change_attrs("/tmp/from-two", AttrChange::Add, ATTR_IMMUTABLE),
            Ok(ATTR_IMMUTABLE)
        );
        assert_eq!(fs2.attrs("/tmp/from-two"), Some(ATTR_IMMUTABLE));

        // A baked file removed through one channel is gone through the other.
        assert_eq!(fs1.remove_path("/etc/hostname"), Ok(true));
        assert_eq!(fs2.read_all("/etc/hostname", 64), Err(FsError::NoSuchFile));
        assert!(!fs2.file_exists("/etc/hostname"));
        assert!(
            !fs2.list_dir("/etc")
                .unwrap()
                .contains(&"hostname".to_string())
        );
        // So is a file the other channel created.
        assert_eq!(fs2.remove_path("/tmp/from-one"), Ok(true));
        assert_eq!(fs1.read_all("/tmp/from-one", 64), Err(FsError::NoSuchFile));
        assert_eq!(fs1.attrs("/tmp/from-one"), None);
    }

    #[test]
    fn shared_filesystems_keep_generated_nodes_per_instance() {
        let base = FakeFs::new();
        let mut fs1 = base.share();
        let fs2 = base.share();
        let proc_node = Node::regular(Blob::from_bytes(&b"pid-4242-only"[..]), MODE_FILE);
        fs1.set_generated(HashMap::from([
            (
                "/proc/4242".to_string(),
                Node::directory(vec!["cmdline".into()]),
            ),
            ("/proc/4242/cmdline".to_string(), proc_node),
        ]));
        assert!(fs1.is_dir("/proc/4242"));

        assert_eq!(
            fs1.read_all("/proc/4242/cmdline", 64),
            Ok(b"pid-4242-only".to_vec())
        );
        assert_eq!(
            fs2.read_all("/proc/4242/cmdline", 64),
            Err(FsError::NoSuchFile)
        );
        assert!(base.list_dir("/proc/4242").is_none());
        assert!(fs2.list_dir("/proc/4242").is_none());
        // A fresh share starts empty even when its source holds generated nodes.
        assert!(fs1.share().list_dir("/proc/4242").is_none());
    }

    #[test]
    fn shared_filesystems_charge_one_budget() {
        let base = FakeFs::new();
        let mut fs1 = base.share();
        let fs2 = base.share();
        assert!(Arc::ptr_eq(fs1.budget(), fs2.budget()));
        assert!(Arc::ptr_eq(base.budget(), fs2.budget()));
        let before = fs2.budget().owned_bytes_used();
        assert_eq!(fs1.write_file("/tmp/charged", &[7; 33]), Ok(()));
        // 33 content bytes plus the 12-byte path.
        assert_eq!(fs2.budget().owned_bytes_used(), before + 33 + 12);
        assert_eq!(fs2.budget().overlay_nodes_used(), 1);
    }

    #[test]
    fn a_standalone_filesystem_is_isolated_from_other_standalone_ones() {
        let mut a = FakeFs::new();
        let b = FakeFs::new();
        assert_eq!(a.write_file("/tmp/only-a", b"x"), Ok(()));
        assert_eq!(a.read_all("/tmp/only-a", 8), Ok(b"x".to_vec()));
        assert_eq!(b.read_all("/tmp/only-a", 8), Err(FsError::NoSuchFile));
        assert_eq!(a.remove_path("/etc/hostname"), Ok(true));
        assert!(b.file_exists("/etc/hostname"));
        assert!(!a.file_exists("/etc/hostname"));
    }

    #[test]
    fn a_filesystem_stays_send_for_the_connection_task() {
        fn assert_send<T: Send>() {}
        assert_send::<FakeFs>();
    }
}
