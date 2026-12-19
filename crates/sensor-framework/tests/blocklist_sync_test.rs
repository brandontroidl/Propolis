//! Runs `deploy/blocklist-sync.sh` against a scratch feed directory, a local git checkout and a
//! local bare "remote", and asserts what reaches the remote. The feed directory belongs to the
//! daemon, which parses every attacker byte, while the script runs from the operator's cron (root
//! on a box set up before the dedicated account existed), so each test plays a compromised daemon
//! planting something in that directory and checks that nothing it plants is published, opened
//! or written through. Real git, stat and perl run as shipped; only the swap, root and
//! missing-perl tests put a stand-in first on PATH.

use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const FORMATS: [&str; 11] = [
    "txt", "json", "csv", "cidr", "ipset", "nft", "pf", "alias", "rpz", "dnsbl", "stix",
];
/// The build hour every fixture file states.
const BUILD_TIME: &str = "2026-10-14T00:00:00Z";
/// The fixture's two listed addresses, one of each family, from the documentation ranges.
const V4: &str = "192.0.2.1";
const V6: &str = "2001:db8::7";

/// `feed.ext` as the publisher writes it for a feed listing [`V4`] and [`V6`]. The script reads
/// every file back and refuses anything else, so the fixture has to be the real thing. It is
/// written out here rather than produced by the feed crate, which this crate does not depend on;
/// `crates/feed/tests/sync_check_test.rs` is what holds the script to the publisher's real
/// output.
fn feed_file(feed: &str, ext: &str) -> String {
    let t = BUILD_TIME;
    let titled = format!("{}{}", feed[..1].to_uppercase(), &feed[1..]);
    match ext {
        "txt" => format!(
            "# Propolis blocklist - {titled} tier\n# Generated: {t}\n# Valid until: {t}\n\
             # Entries: 2\n{V4}\n{V6}\n"
        ),
        "json" => {
            let entry = |ip: &str| {
                format!(
                    r#"{{"ip":"{ip}","first_seen":"{t}","last_seen":"{t}","categories":1,"events":3,"signals":["port_scan"]}}"#
                )
            };
            format!(
                r#"{{"meta":{{"generator":"propolis","tier":"{feed}","generated":"{t}","valid_until":"{t}","count":2}},"entries":[{},{}]}}"#,
                entry(V4),
                entry(V6)
            )
        }
        "csv" => format!(
            "ip,first_seen,last_seen,categories,events,signals\n\
             {V4},{t},{t},1,3,port_scan\n{V6},{t},{t},1,3,port_scan\n"
        ),
        "cidr" => format!("{V4}/32\n{V6}/128\n"),
        "ipset" => {
            let family = |suffix: &str, family: &str, ip: &str| {
                let live = format!("propolis_{feed}_{suffix}");
                let params = format!("hash:ip family {family} hashsize 4096 maxelem 1048576");
                format!(
                    "create {live} {params}\ncreate {live}-new {params}\nflush {live}-new\n\
                     add {live}-new {ip}\nswap {live}-new {live}\ndestroy {live}-new\n"
                )
            };
            format!("{}{}", family("v4", "inet", V4), family("v6", "inet6", V6))
        }
        "nft" => format!(
            "table inet propolis {{\n\tset propolis_{feed}_v4 {{\n\t\ttype ipv4_addr\n\t}}\n\
             \tset propolis_{feed}_v6 {{\n\t\ttype ipv6_addr\n\t}}\n}}\n\
             flush set inet propolis propolis_{feed}_v4\n\
             flush set inet propolis propolis_{feed}_v6\n\
             add element inet propolis propolis_{feed}_v4 {{\n\t{V4}\n}}\n\
             add element inet propolis propolis_{feed}_v6 {{\n\t{V6}\n}}\n"
        ),
        "pf" => format!("# Propolis blocklist - {feed} tier\n# Generated: {t}\n{V4}\n{V6}\n"),
        "alias" => format!("{V4}\n{V6}\n"),
        "rpz" => format!(
            "; Propolis RPZ - {feed} tier\n; Generated: {t}\n$TTL 300\n\
             @ IN SOA localhost. hostmaster.localhost. 2026101400 3600 600 86400 300\n\
             @ IN NS localhost.\n32.1.2.0.192.rpz-ip CNAME .\n128.7.zz.db8.2001.rpz-ip CNAME .\n"
        ),
        "dnsbl" => {
            let v6 = format!("7{}.8.b.d.0.1.0.0.2", ".0".repeat(23));
            let txt = format!("IN TXT \"Listed by Propolis ({feed} tier)\"");
            format!(
                "; Propolis DNSBL - {feed} tier\n; Generated: {t}\n$TTL 300\n\
                 @ IN SOA localhost. hostmaster.localhost. 2026101400 3600 600 86400 300\n\
                 @ IN NS localhost.\n\
                 1.2.0.192 IN A 127.0.0.2\n1.2.0.192 {txt}\n\
                 {v6} IN A 127.0.0.2\n{v6} {txt}\n"
            )
        }
        "stix" => {
            let ts = format!("{}.000Z", t.trim_end_matches('Z'));
            let ident = "identity--fd5563d7-a0d7-54d7-8c56-55ca576f33d6";
            let first = "2026-01-01T00:00:00.000Z";
            let i4 = "indicator--c49add3c-8528-5179-ac5e-415fe48e6d18";
            let i6 = "indicator--ca1cace6-8be8-5b89-801f-bd9dcd44b82e";
            let indicator = |id: &str, kind: &str, ip: &str| {
                format!(
                    r#"{{"type":"indicator","spec_version":"2.1","id":"{id}","created_by_ref":"{ident}","created":"{ts}","modified":"{ts}","name":"{ip}","indicator_types":["malicious-activity"],"pattern":"[{kind}:value = '{ip}']","pattern_type":"stix","pattern_version":"2.1","valid_from":"{ts}","valid_until":"{ts}"}}"#
                )
            };
            format!(
                "{{\"type\":\"bundle\",\"id\":\"bundle--c49add3c-8528-5179-ac5e-415fe48e6d18\",\"objects\":[\n\
                 {{\"type\":\"identity\",\"spec_version\":\"2.1\",\"id\":\"{ident}\",\"created\":\"{first}\",\"modified\":\"{first}\",\"name\":\"Propolis\",\"identity_class\":\"system\"}},\n\
                 {{\"type\":\"grouping\",\"spec_version\":\"2.1\",\"id\":\"grouping--ca1cace6-8be8-5b89-801f-bd9dcd44b82e\",\"created_by_ref\":\"{ident}\",\"created\":\"{first}\",\"modified\":\"{ts}\",\"name\":\"Propolis {feed} tier\",\"context\":\"suspicious-activity\",\"object_refs\":[\"{i4}\",\"{i6}\"]}},\n\
                 {},\n{}\n]}}\n",
                indicator(i4, "ipv4-addr", V4),
                indicator(i6, "ipv6-addr", V6)
            )
        }
        other => panic!("no fixture content for .{other}"),
    }
}

/// `manifest.json` as the publisher writes it, for the two tiers and the given window labels.
fn manifest(windows: &[&str]) -> String {
    let t = BUILD_TIME;
    let sha = "0".repeat(64);
    let feed = format!(r#"{{"count":2,"sha256":"{sha}","valid_until":"{t}"}}"#);
    let windows: Vec<String> = windows
        .iter()
        .map(|label| {
            format!(r#"{{"label":"{label}","count":2,"sha256":"{sha}","valid_until":"{t}"}}"#)
        })
        .collect();
    format!(
        r#"{{"build_time":"{t}","tiers":{{"aggressive":{feed},"standard":{feed}}},"windows":[{}],"exclusions":{{"allowlist_count":0,"delist_count":0,"asn_allowlist_count":0,"asn_db_loaded":false}}}}"#,
        windows.join(",")
    )
}
const FEEDS: [&str; 3] = ["aggressive", "standard", "all-7d"];
const SECRET: &str = "FAKE-ROOT-ONLY-KEY-MATERIAL";
const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    /// A complete build in `feed/current`, a clone of an empty bare `origin.git` in `repo`, the
    /// status directory, and a 0600 file standing in for a key only root could read.
    fn new() -> Self {
        let fx = Fixture {
            dir: tempfile::tempdir().expect("scratch dir"),
        };
        std::fs::create_dir_all(fx.feed()).unwrap();
        for feed in FEEDS {
            fx.write_feed(feed);
        }
        std::fs::write(fx.feed().join("manifest.json"), manifest(&["7d"])).unwrap();
        std::fs::create_dir_all(fx.status()).unwrap();
        std::fs::set_permissions(fx.status(), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir_all(fx.root().join("secret")).unwrap();
        std::fs::write(fx.secret(), SECRET).unwrap();
        std::fs::set_permissions(fx.secret(), std::fs::Permissions::from_mode(0o600)).unwrap();

        fx.git(&["init", "-q", "--bare", "origin.git"], fx.root());
        fx.git(&["clone", "-q", "origin.git", "repo"], fx.root());
        fx.git(&["config", "user.name", "sync test"], &fx.repo());
        fx.git(
            &["config", "user.email", "sync@example.invalid"],
            &fx.repo(),
        );
        fx
    }

    /// Writes every format of `feed` into the build.
    fn write_feed(&self, feed: &str) {
        for ext in FORMATS {
            std::fs::write(
                self.feed().join(format!("{feed}.{ext}")),
                feed_file(feed, ext),
            )
            .unwrap();
        }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }
    fn feed(&self) -> PathBuf {
        self.root().join("feed/current")
    }
    fn repo(&self) -> PathBuf {
        self.root().join("repo")
    }
    fn status(&self) -> PathBuf {
        self.root().join("status")
    }
    fn secret(&self) -> PathBuf {
        self.root().join("secret/key")
    }

    /// git with no system or user configuration, so the owner's own settings (signing, hooks,
    /// default branch) cannot change what the test sees.
    fn git_command(&self, args: &[&str], cwd: &Path) -> Command {
        let mut command = Command::new("git");
        command
            .args(args)
            .current_dir(cwd)
            .env("HOME", self.root())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE");
        command
    }

    fn git(&self, args: &[&str], cwd: &Path) -> String {
        let out = self.git_command(args, cwd).output().expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Runs the script with a hard deadline: a script that opens a FIFO the daemon planted blocks
    /// forever, and a test that hung with it would hide the failure instead of reporting it.
    fn run(&self) -> Output {
        self.run_with(&[])
    }

    /// As `run`, with extra environment applied last (so it can override the fixture's paths).
    /// The script gets its own process group so the deadline kills whatever it spawned too:
    /// killing only bash leaves a blocked grandchild holding the output pipes open, and
    /// collecting the output would then wait on it forever instead of reporting the failure.
    fn run_with(&self, extra_env: &[(&str, &str)]) -> Output {
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/blocklist-sync.sh"
        );
        let mut command = Command::new("bash");
        command
            .process_group(0)
            .arg(script)
            .env("HOME", self.root())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("PROPOLIS_FEED_OUTPUT_DIR", self.feed())
            .env("PROPOLIS_BLOCKLIST_REPO", self.repo())
            .env("PROPOLIS_BLOCKLIST_STATUS_DIR", self.status())
            // The hand-off to the dedicated account is off unless a test turns it on, so a host
            // that has the account cannot change what the other tests exercise.
            .env("PROPOLIS_BLOCKLIST_USER", "")
            .env_remove("PROPOLIS_BLOCKLIST_DROPPED")
            .env_remove("PROPOLIS_BLOCKLIST_SSH_KEY")
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in extra_env {
            command.env(key, value);
        }
        let mut child = command.spawn().expect("bash runs");
        let group = child.id() as libc::pid_t;
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            if child.try_wait().unwrap().is_some() {
                return child.wait_with_output().unwrap();
            }
            if Instant::now() > deadline {
                // SAFETY: signals the process group this call created; no memory is touched.
                unsafe { libc::kill(-group, libc::SIGKILL) };
                let out = child.wait_with_output().unwrap();
                panic!(
                    "blocklist-sync.sh did not finish within 90 s (blocked on something it \
                     opened?): {}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Every path the remote holds, or empty when nothing was ever pushed.
    fn pushed_paths(&self) -> Vec<String> {
        let refs = self.git(&["for-each-ref", "--format=%(refname)"], &self.origin());
        let Some(head) = refs.lines().next() else {
            return Vec::new();
        };
        self.git(&["ls-tree", "-r", "--name-only", head], &self.origin())
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn pushed_file(&self, path: &str) -> String {
        let refs = self.git(&["for-each-ref", "--format=%(refname)"], &self.origin());
        let head = refs.lines().next().expect("something was pushed");
        self.git(&["show", &format!("{head}:{path}")], &self.origin())
    }

    fn origin(&self) -> PathBuf {
        self.root().join("origin.git")
    }

    /// Asserts the run was refused, nothing reached the remote, and the stand-in secret appears
    /// nowhere in the checkout either (a copy left for the next run to commit is the same leak).
    fn assert_refused_and_nothing_published(&self, out: &Output, why: &str) {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "{why}: the run must fail closed; stdout: {}\nstderr: {stderr}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            self.pushed_paths().is_empty(),
            "{why}: nothing may reach the remote: {:?}",
            self.pushed_paths()
        );
        assert!(
            !tree_contains(&self.repo(), SECRET.as_bytes()),
            "{why}: the secret's bytes were copied into the checkout"
        );
        assert!(
            !self.status().join("last-pushed").exists(),
            "{why}: a refused run must not record a push"
        );
    }
}

/// Whether any regular file under `dir`, outside `.git`, contains `needle`.
fn tree_contains(dir: &Path, needle: &[u8]) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries {
        let entry = entry.unwrap();
        let path = entry.path();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() && entry.file_name() != ".git" {
            if tree_contains(&path, needle) {
                return true;
            }
        } else if kind.is_file()
            && std::fs::read(&path)
                .unwrap()
                .windows(needle.len())
                .any(|w| w == needle)
        {
            return true;
        }
    }
    false
}

fn assert_ok(out: &Output) {
    assert!(
        out.status.success(),
        "blocklist-sync.sh failed: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_normal_build_is_published_in_the_split_layout_and_the_push_is_recorded() {
    let fx = Fixture::new();
    let out = fx.run();
    assert_ok(&out);

    let pushed = fx.pushed_paths();
    for feed in ["aggressive", "standard"] {
        for ext in FORMATS {
            let path = format!("tiers/{feed}.{ext}");
            assert!(pushed.contains(&path), "{path} missing: {pushed:?}");
        }
    }
    for ext in FORMATS {
        let path = format!("retention/all-7d.{ext}");
        assert!(pushed.contains(&path), "{path} missing: {pushed:?}");
    }
    assert!(pushed.contains(&"manifest.json".to_string()));
    for (path, feed, ext) in [
        ("tiers/aggressive.txt", "aggressive", "txt"),
        ("tiers/standard.nft", "standard", "nft"),
        ("retention/all-7d.json", "all-7d", "json"),
    ] {
        assert_eq!(
            fx.pushed_file(path),
            feed_file(feed, ext),
            "{path} is pushed byte for byte"
        );
    }
    let log = fx.git(&["log", "--format=%s"], &fx.origin());
    assert_eq!(log.trim(), "feed: 2026-10-14T00:00:00Z");

    // The push is recorded in the status directory, never beside the feed, where the daemon
    // could have planted a link for the cron to write through.
    let marker = fx.status().join("last-pushed");
    assert!(marker.is_file(), "the push marker is written");
    assert!(
        !fx.root().join("feed/.current.last_pushed").exists(),
        "nothing is written into the daemon's directory"
    );
    let staged: Vec<_> = std::fs::read_dir(fx.repo().join(".git"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("blocklist-sync"))
        .collect();
    assert!(staged.is_empty(), "the staging copy is removed: {staged:?}");

    // A second run with no new build commits nothing and still succeeds.
    assert_ok(&fx.run());
    let log = fx.git(&["log", "--format=%s"], &fx.origin());
    assert_eq!(log.lines().count(), 1, "{log}");
}

/// The audit's reproducer: a symlink under an expected name points at a file the daemon cannot
/// read. The cron followed it, so its contents were committed and pushed to the public remote.
#[test]
fn a_symlink_in_the_feed_is_refused() {
    let fx = Fixture::new();
    let planted = fx.feed().join("aggressive.txt");
    std::fs::remove_file(&planted).unwrap();
    std::os::unix::fs::symlink(fx.secret(), &planted).unwrap();
    let out = fx.run();
    fx.assert_refused_and_nothing_published(&out, "symlink");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("aggressive.txt"),
        "the refusal names the file: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A hard link carries no link of its own to refuse: it IS the target's inode under a second name.
/// The daemon can only make one to a file it could already read, unless protected_hardlinks is
/// off; then a hard link to a root-only file is root's file under a name the cron copies. The test
/// user owns the stand-in secret, which is what lets it make the link here.
#[test]
fn a_hard_link_in_the_feed_is_refused() {
    let fx = Fixture::new();
    let planted = fx.feed().join("standard.json");
    std::fs::remove_file(&planted).unwrap();
    std::fs::hard_link(fx.secret(), &planted).unwrap();
    let out = fx.run();
    fx.assert_refused_and_nothing_published(&out, "hard link");
}

/// A FIFO under an expected name: opening it for reading blocks until a writer appears, so a cron
/// that opens it hangs for good, and a fresh one piles up behind it every interval.
#[test]
fn a_fifo_in_the_feed_is_refused_without_being_opened() {
    let fx = Fixture::new();
    let planted = fx.feed().join("aggressive.nft");
    std::fs::remove_file(&planted).unwrap();
    let made = Command::new("mkfifo").arg(&planted).status().unwrap();
    assert!(made.success());
    let started = Instant::now();
    let out = fx.run();
    fx.assert_refused_and_nothing_published(&out, "fifo");
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "refused before opening it, not after a timeout"
    );
}

/// A name the publisher never writes, here the audit's `aggressive.leak` pointing at the secret,
/// and a plain regular file with a stray name: neither may be copied, and the build is refused
/// rather than published without them, since the directory is no longer only the publisher's.
#[test]
fn an_unexpected_name_in_the_feed_is_refused() {
    let fx = Fixture::new();
    std::os::unix::fs::symlink(fx.secret(), fx.feed().join("aggressive.leak")).unwrap();
    let out = fx.run();
    fx.assert_refused_and_nothing_published(&out, "unexpected symlinked name");

    let fx = Fixture::new();
    std::fs::write(fx.feed().join("notes.txt"), SECRET).unwrap();
    let out = fx.run();
    fx.assert_refused_and_nothing_published(&out, "unexpected regular name");
}

/// The feed directory itself swapped for a symlink to somewhere else that looks like a build.
#[test]
fn a_feed_directory_that_is_a_symlink_is_refused() {
    let fx = Fixture::new();
    let real = fx.root().join("feed/elsewhere");
    std::fs::rename(fx.feed(), &real).unwrap();
    std::os::unix::fs::symlink(&real, fx.feed()).unwrap();
    let out = fx.run();
    fx.assert_refused_and_nothing_published(&out, "symlinked feed directory");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("is a symbolic link or was replaced"),
        "{stderr}"
    );

    // A trailing slash makes stat resolve the link, which must not hide it.
    let slashed = format!("{}/", fx.feed().display());
    let out = fx.run_with(&[("PROPOLIS_FEED_OUTPUT_DIR", &slashed)]);
    fx.assert_refused_and_nothing_published(&out, "symlinked feed directory with a trailing slash");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("is a symbolic link or was replaced"),
        "{stderr}"
    );
}

/// Writes `feed/current/<n>h` retention files so the build carries `count` windows beyond the
/// fixture's own `all-7d`, and lists them in the manifest as the publisher does.
fn add_windows(fx: &Fixture, count: usize) {
    let mut labels = vec!["7d".to_string()];
    for n in 1..=count {
        fx.write_feed(&format!("all-{n}h"));
        labels.push(format!("{n}h"));
    }
    let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
    std::fs::write(fx.feed().join("manifest.json"), manifest(&labels)).unwrap();
}

/// The script holds the number of retention windows a run will copy to a fixed bound.
#[test]
fn more_retention_windows_than_the_bound_are_refused() {
    let fx = Fixture::new();
    add_windows(&fx, 15); // 15 + all-7d = 16, the bound
    assert_ok(&fx.run());

    let fx = Fixture::new();
    add_windows(&fx, 16); // 17
    let out = fx.run();
    fx.assert_refused_and_nothing_published(&out, "17 windows");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("retention windows"), "{stderr}");
}

/// The whole build is bounded too: nine files at the per-file cap are 288 MiB, past the 256 MiB
/// a run may copy, and the run stops with the repo untouched.
#[test]
fn a_build_over_the_total_bound_is_refused() {
    let fx = Fixture::new();
    for ext in FORMATS.iter().take(9) {
        let big = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(fx.feed().join(format!("all-7d.{ext}")))
            .unwrap();
        big.set_len(MAX_FILE_BYTES).unwrap();
    }
    let out = fx.run();
    fx.assert_refused_and_nothing_published(&out, "over the build bound");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("over 268435456 bytes"), "{stderr}");
}

/// A `stat` placed first on PATH that runs the real one and then, right after the script's first
/// look at `aggressive.txt` (its pre-open check), swaps that name for something else. That is the
/// check-to-open window, hit deterministically instead of by racing. `restore` puts the original
/// back on the script's second look, so only the open itself can refuse a link swapped in for
/// just that instant.
struct SwapShim {
    dir: PathBuf,
}

impl SwapShim {
    fn new(fx: &Fixture, mode: &str) -> Self {
        Self::with_link_target(fx, mode, &fx.secret())
    }

    /// As `new`, where the symlink modes point the planted link at `target`.
    fn with_link_target(fx: &Fixture, mode: &str, target: &Path) -> Self {
        let dir = fx.root().join("shim");
        std::fs::create_dir_all(&dir).unwrap();
        let real = ["/usr/bin/stat", "/bin/stat"]
            .into_iter()
            .find(|p| Path::new(p).exists())
            .expect("a stat binary");
        let shim = format!(
            r#"#!/bin/sh
last=""
for a in "$@"; do last="$a"; done
n=0
if [ "$last" = aggressive.txt ]; then
  n=$(cat "{count}" 2>/dev/null || echo 0)
  n=$((n + 1))
  echo "$n" >"{count}"
  if [ "$n" = 2 ] && {{ [ "{mode}" = symlink_restore ] || [ "{mode}" = hardlink_restore ] || [ "{mode}" = fifolink_restore ]; }}; then
    rm -f aggressive.txt
    mv "{orig}" aggressive.txt
  fi
fi
{real} "$@"
rc=$?
if [ "$n" = 1 ]; then
  mv aggressive.txt "{orig}"
  case "{mode}" in
    symlink|symlink_restore|fifolink_restore) ln -s "{target}" aggressive.txt ;;
    hardlink|hardlink_restore) ln "{secret}" aggressive.txt ;;
    fifo) mkfifo aggressive.txt ;;
  esac
fi
exit $rc
"#,
            count = dir.join("count").display(),
            orig = fx.root().join("orig-aggressive.txt").display(),
            target = target.display(),
            secret = fx.secret().display(),
            mode = mode,
            real = real,
        );
        let path = dir.join("stat");
        std::fs::write(&path, shim).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        SwapShim { dir }
    }

    fn path_env(&self) -> String {
        format!(
            "{}:{}",
            self.dir.display(),
            std::env::var("PATH").unwrap_or_default()
        )
    }
}

/// The stand-in secret resized to the target's length, so a size check alone cannot tell them apart.
fn resize_secret_to(fx: &Fixture, len: usize) {
    let mut bytes = SECRET.as_bytes().to_vec();
    bytes.resize(len, b'S');
    std::fs::write(fx.secret(), bytes).unwrap();
}

fn aggressive_len(fx: &Fixture) -> usize {
    std::fs::metadata(fx.feed().join("aggressive.txt"))
        .unwrap()
        .len() as usize
}

/// A name that passed its check and is a symlink to a same-size secret by the time it is opened.
#[test]
fn a_symlink_swapped_in_after_the_check_is_not_followed() {
    let fx = Fixture::new();
    resize_secret_to(&fx, aggressive_len(&fx));
    let shim = SwapShim::new(&fx, "symlink");
    let out = fx.run_with(&[("PATH", &shim.path_env())]);
    fx.assert_refused_and_nothing_published(&out, "symlink swapped after the check");
}

/// The link is there only while the script opens the file and gone again when it looks afterwards,
/// so the second look sees a clean file: the open must refuse the link itself (O_NOFOLLOW) or the
/// descriptor's inode must differ; `a_symlink_is_never_opened_through` pins the first.
#[test]
fn a_symlink_present_only_during_the_open_is_not_followed() {
    let fx = Fixture::new();
    resize_secret_to(&fx, aggressive_len(&fx));
    let shim = SwapShim::new(&fx, "symlink_restore");
    let out = fx.run_with(&[("PATH", &shim.path_env())]);
    fx.assert_refused_and_nothing_published(&out, "symlink present only during the open");
}

/// Detects a followed open, which refusing afterwards on the inode cannot: the link points at a
/// FIFO and an observer holds that FIFO's write side open-pending, so its open returns only if
/// something opens the FIFO for reading. A script that follows the link opens the target (waking
/// the observer, and as root that is how a device with open-time side effects gets touched)
/// before it refuses; one that opens with O_NOFOLLOW never does.
#[test]
fn a_symlink_is_never_opened_through() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let fx = Fixture::new();
    let target = fx.root().join("secret/observed.fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&target)
            .status()
            .unwrap()
            .success()
    );
    let opened = Arc::new(AtomicBool::new(false));
    let observer = {
        let (target, opened) = (target.clone(), opened.clone());
        std::thread::spawn(move || {
            // Blocks until a reader opens the FIFO.
            let _writer = std::fs::OpenOptions::new().write(true).open(&target);
            opened.store(true, Ordering::SeqCst);
        })
    };
    let shim = SwapShim::with_link_target(&fx, "fifolink_restore", &target);
    let out = fx.run_with(&[("PATH", &shim.path_env())]);
    let followed = opened.load(Ordering::SeqCst);
    // Release the observer if nothing did, so the join cannot hang the test.
    let _reader = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&target)
        .unwrap();
    observer.join().unwrap();
    fx.assert_refused_and_nothing_published(&out, "symlink to a FIFO present during the open");
    assert!(
        !followed,
        "the script opened the symlink's target; it must refuse the link at the open"
    );
}

/// A name swapped after its check for a hard link to a same-size secret is the same inode as the
/// secret, so reading it copies the secret; the opened descriptor's inode differs from the checked
/// one and the read never starts.
#[test]
fn a_hard_link_swapped_in_after_the_check_is_refused() {
    let fx = Fixture::new();
    resize_secret_to(&fx, aggressive_len(&fx));
    let shim = SwapShim::new(&fx, "hardlink");
    let out = fx.run_with(&[("PATH", &shim.path_env())]);
    fx.assert_refused_and_nothing_published(&out, "hard link swapped after the check");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("opened as the file that was checked"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The hard link is in place only across the open and the original is back before the script's
/// next look at the name, so a comparison of the name after the read sees nothing wrong: only
/// binding the read to the inode of the opened descriptor refuses it.
#[test]
fn a_hard_link_present_only_during_the_open_is_refused() {
    let fx = Fixture::new();
    resize_secret_to(&fx, aggressive_len(&fx));
    let shim = SwapShim::new(&fx, "hardlink_restore");
    let out = fx.run_with(&[("PATH", &shim.path_env())]);
    fx.assert_refused_and_nothing_published(&out, "hard link present only during the open");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("opened as the file that was checked"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A FIFO swapped in after the check must not block the run.
#[test]
fn a_fifo_swapped_in_after_the_check_does_not_block() {
    let fx = Fixture::new();
    let shim = SwapShim::new(&fx, "fifo");
    let started = Instant::now();
    let out = fx.run_with(&[("PATH", &shim.path_env())]);
    fx.assert_refused_and_nothing_published(&out, "fifo swapped after the check");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "refused promptly, not after the open's 10 s timeout"
    );
}

/// Run by root (a crontab from before the dedicated account) the script cannot write the marker as
/// itself in a directory another account owns, so it drops to that account for the write. The
/// test is not root, so `id` reports 0 and `setpriv` records its arguments and runs the command
/// as the test user; the real privilege drop was run separately under a user namespace.
#[test]
fn a_root_run_writes_the_marker_as_the_status_directorys_owner() {
    let fx = Fixture::new();
    let shim = fx.root().join("rootshim");
    std::fs::create_dir_all(&shim).unwrap();
    let id = shim.join("id");
    std::fs::write(
        &id,
        "#!/bin/sh\nif [ \"$1\" = -u ]; then echo 0; else exec /usr/bin/id \"$@\"; fi\n",
    )
    .unwrap();
    let setpriv = shim.join("setpriv");
    let log = fx.root().join("setpriv.log");
    // bash, not /bin/sh: the script hands the marker write to the child as an exported bash
    // function, which travels in an environment variable whose name no POSIX shell accepts. The
    // real setpriv is a binary and passes its environment through untouched; dash (Debian's and
    // Ubuntu's /bin/sh) drops such variables, so a /bin/sh stand-in lost the function and the
    // child failed with "write_marker_files: command not found".
    std::fs::write(
        &setpriv,
        format!(
            "#!/bin/bash\nprintf '%s\\n' \"$*\" >>\"{}\"\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n",
            log.display()
        ),
    )
    .unwrap();
    for p in [&id, &setpriv] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = format!(
        "{}:{}",
        shim.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = fx.run_with(&[("PATH", &path)]);
    assert_ok(&out);
    assert!(
        fx.status().join("last-pushed").is_file(),
        "the marker is written"
    );
    let recorded = std::fs::read_to_string(&log).expect("the write went through setpriv");
    let owner = std::fs::metadata(fx.status()).unwrap();
    use std::os::unix::fs::MetadataExt;
    assert!(
        recorded.contains(&format!("--reuid={}", owner.uid()))
            && recorded.contains(&format!("--regid={}", owner.gid()))
            && recorded.contains("--clear-groups"),
        "dropped to the directory's owner: {recorded}"
    );
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("could not update push marker"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A root run hands itself to the dedicated account before touching anything, with that account's
/// home as `HOME` (the push's known_hosts and keys live there), and runs once: the marker the
/// re-run carries stops a second hand-off. As in the test above, `id` reports 0 and `setpriv` is a
/// recording stand-in; the account is the test user's own so `getent` finds it.
#[test]
fn a_root_run_hands_itself_to_the_dedicated_account_once() {
    let fx = Fixture::new();
    let shim = fx.root().join("rootshim");
    std::fs::create_dir_all(&shim).unwrap();
    let id = shim.join("id");
    std::fs::write(
        &id,
        "#!/bin/sh\nif [ \"$1\" = -u ]; then echo 0; else exec /usr/bin/id \"$@\"; fi\n",
    )
    .unwrap();
    let setpriv = shim.join("setpriv");
    let log = fx.root().join("setpriv.log");
    std::fs::write(
        &setpriv,
        format!(
            "#!/bin/bash\nprintf '%s\\n' \"$*\" >>\"{}\"\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n",
            log.display()
        ),
    )
    .unwrap();
    for p in [&id, &setpriv] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = format!(
        "{}:{}",
        shim.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let account = String::from_utf8(
        Command::new("/usr/bin/id")
            .arg("-un")
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    let out = fx.run_with(&[("PATH", &path), ("PROPOLIS_BLOCKLIST_USER", &account)]);
    assert_ok(&out);
    let recorded = std::fs::read_to_string(&log).expect("the hand-off went through setpriv");
    assert_eq!(
        recorded
            .lines()
            .filter(|l| l.contains("--init-groups"))
            .count(),
        1,
        "handed off exactly once: {recorded}"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&format!("continuing as {account}")),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        fx.status().join("last-pushed").is_file(),
        "the re-run published and recorded the push"
    );
}

/// With the account missing (or the hand-off turned off) a root run keeps working as root and
/// says so, as before: the guard must not turn an old crontab into a silent no-op.
#[test]
fn a_root_run_without_the_dedicated_account_still_runs_with_the_warning() {
    let fx = Fixture::new();
    let shim = fx.root().join("rootshim");
    std::fs::create_dir_all(&shim).unwrap();
    let id = shim.join("id");
    std::fs::write(
        &id,
        "#!/bin/sh\nif [ \"$1\" = -u ]; then echo 0; else exec /usr/bin/id \"$@\"; fi\n",
    )
    .unwrap();
    std::fs::set_permissions(&id, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        shim.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = fx.run_with(&[
        ("PATH", &path),
        ("PROPOLIS_BLOCKLIST_USER", "no-such-account-propolis"),
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("continuing as"), "{stderr}");
    assert!(stderr.contains("WARNING running as root"), "{stderr}");
}

/// A file past the per-file cap is refused before it is read (sparse, so the test writes nothing).
#[test]
fn an_oversized_file_is_refused() {
    let fx = Fixture::new();
    let big = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(fx.feed().join("all-7d.json"))
        .unwrap();
    big.set_len(MAX_FILE_BYTES + 1).unwrap();
    drop(big);
    let out = fx.run();
    fx.assert_refused_and_nothing_published(&out, "oversized");

    // Exactly at the cap is accepted. The file has to be real content now that every file is
    // read back, so it is an alias list of exactly 32 MiB: 3,050,392 eleven-byte lines and ten
    // twelve-byte ones.
    let fx = Fixture::new();
    let mut list = "192.0.2.10\n".repeat(3_050_392);
    list.push_str(&"192.0.2.100\n".repeat(10));
    assert_eq!(list.len() as u64, MAX_FILE_BYTES);
    std::fs::write(fx.feed().join("all-7d.alias"), list).unwrap();
    assert_ok(&fx.run());
}

/// A build missing one of the formats the publisher always writes is malformed, not published.
#[test]
fn an_incomplete_build_is_refused() {
    let fx = Fixture::new();
    std::fs::remove_file(fx.feed().join("standard.rpz")).unwrap();
    let out = fx.run();
    fx.assert_refused_and_nothing_published(&out, "incomplete");
}

/// The old marker location sat in the daemon's directory, so a link planted there made the cron
/// truncate and chmod any file. Planting one now changes nothing: the marker is not written there.
#[test]
fn a_link_planted_at_the_old_marker_path_is_never_written_through() {
    let fx = Fixture::new();
    let victim = fx.root().join("secret/victim");
    std::fs::write(&victim, "IMPORTANT ORIGINAL CONTENT").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&victim, fx.root().join("feed/.current.last_pushed")).unwrap();
    let dangling = fx.root().join("secret/created-by-cron");
    std::os::unix::fs::symlink(&dangling, fx.root().join("feed/.elsewhere.last_pushed")).unwrap();

    assert_ok(&fx.run());
    assert_eq!(
        std::fs::read_to_string(&victim).unwrap(),
        "IMPORTANT ORIGINAL CONTENT"
    );
    assert_eq!(
        std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!dangling.exists());
    assert!(fx.status().join("last-pushed").is_file());
}

/// A status directory other accounts can write is somewhere the marker could be redirected, so
/// the marker is skipped with a warning; the push itself still succeeds and is reported.
#[test]
fn a_status_directory_others_can_write_gets_no_marker() {
    let fx = Fixture::new();
    std::fs::set_permissions(fx.status(), std::fs::Permissions::from_mode(0o777)).unwrap();
    let out = fx.run();
    assert_ok(&out);
    assert!(!fx.pushed_paths().is_empty(), "the push itself happened");
    assert!(!fx.status().join("last-pushed").exists());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("push marker"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The script's format list must be exactly what the publisher writes per feed: a format added to
/// the publisher and not here would make every build "unexpected" and stop the sync; one listed
/// here and dropped there would make every build "incomplete".
#[test]
fn the_format_list_matches_the_publisher() {
    let publisher = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../feed/src/publisher.rs"
    ))
    .unwrap();
    let mut written: Vec<String> = publisher
        .lines()
        .filter_map(|l| {
            l.trim()
                .strip_prefix("&staging.join(format!(\"{name}.")
                .or_else(|| {
                    l.trim()
                        .strip_prefix("write_file_synced(&staging.join(format!(\"{name}.")
                })
        })
        .map(|rest| rest.split('"').next().unwrap().to_string())
        .collect();
    written.sort();
    written.dedup();
    let mut ours: Vec<String> = FORMATS.iter().map(|s| s.to_string()).collect();
    ours.sort();
    assert_eq!(written, ours, "the publisher's formats changed");

    let script = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/blocklist-sync.sh"
    ))
    .unwrap();
    let line = script
        .lines()
        .find(|l| l.starts_with("FORMATS=("))
        .expect("blocklist-sync.sh has a FORMATS=(...) line");
    let mut listed: Vec<String> = line
        .trim_start_matches("FORMATS=(")
        .trim_end_matches(')')
        .split_whitespace()
        .map(str::to_string)
        .collect();
    listed.sort();
    assert_eq!(listed, ours, "blocklist-sync.sh's FORMATS drifted");
}

/// The cron runs a root-owned copy under /usr/local/lib/propolis, not the checkout, so an install
/// or upgrade that does not put it there leaves the box with no copy, or the previous script. Both
/// scripts write system paths and cannot be executed from a test, so this is the static half.
/// `install.sh` runs its commands through `run` (which honours --dry-run); `upgrade.sh` does not.
#[test]
fn install_and_upgrade_put_the_root_owned_copy_of_the_script_and_its_readme_in_place() {
    for (script, prefix) in [("install.sh", "run "), ("upgrade.sh", "")] {
        let text = std::fs::read_to_string(format!(
            "{}/../../deploy/{script}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let mut wanted = vec![format!(
            "{prefix}install -d -o root -g root -m 0755 /usr/local/lib/propolis"
        )];
        for (src, mode) in [
            ("blocklist-sync.sh", "0755"),
            ("blocklist-README.md", "0644"),
        ] {
            wanted.push(format!(
                "{prefix}install -o root -g root -m {mode} \"$SCRIPT_DIR/{src}\" /usr/local/lib/propolis/{src}"
            ));
        }
        for line in wanted {
            assert!(
                text.lines().any(|l| l.trim() == line),
                "deploy/{script} does not run: {line}"
            );
        }
    }
}

// The copy runs through perl. On a host without it (Fedora's git-core does not pull it in) every
// file fails, and the log must say perl is missing, not report an inode swap that sends the
// operator looking for an attack.
#[test]
fn a_host_without_perl_is_told_so_and_publishes_nothing() {
    let fx = Fixture::new();
    let shim = fx.root().join("noperl");
    std::fs::create_dir_all(&shim).unwrap();
    let perl = shim.join("perl");
    std::fs::write(&perl, "#!/bin/sh\nexit 127\n").unwrap();
    std::fs::set_permissions(&perl, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        shim.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = fx.run_with(&[("PATH", &path)]);
    fx.assert_refused_and_nothing_published(&out, "perl missing");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("perl is not installed"), "{stderr}");
    assert!(
        !stderr.contains("could not be opened as the file that was checked"),
        "a missing perl must not read as an inode swap: {stderr}"
    );
}

/// The published tree is the build, no more. Moving the new files over the old ones left every
/// file the build no longer had in the public repository for good: a retention window the
/// operator removed, a format the publisher dropped. Each stayed at its last contents, still
/// fetched by consumers with nothing to say it had stopped changing.
#[test]
fn files_the_build_no_longer_has_are_removed_from_the_published_tree() {
    let fx = Fixture::new();
    add_windows(&fx, 1); // all-7d and all-1h
    assert_ok(&fx.run());
    assert!(
        fx.pushed_paths()
            .contains(&"retention/all-1h.txt".to_string())
    );

    // What an earlier version left behind: a format that is no longer written, and an old window.
    // And two things that are the operator's, not the feed's.
    let repo = fx.repo();
    std::fs::write(repo.join("tiers/aggressive.hosts"), "0.0.0.0 stale\n").unwrap();
    std::fs::write(repo.join("retention/all-30d.txt"), "192.0.2.9\n").unwrap();
    std::fs::write(repo.join("LICENSE"), "the operator's own file\n").unwrap();
    std::fs::create_dir_all(repo.join(".github")).unwrap();
    std::fs::write(repo.join(".github/FUNDING.yml"), "github: someone\n").unwrap();
    fx.git(&["add", "-A"], &repo);
    fx.git(
        &["commit", "-q", "-m", "state from an earlier version"],
        &repo,
    );
    fx.git(&["push", "-q", "origin", "HEAD"], &repo);
    assert!(
        fx.pushed_paths()
            .contains(&"tiers/aggressive.hosts".to_string())
    );

    // The operator drops the one-hour window. The next build has only all-7d.
    for ext in FORMATS {
        std::fs::remove_file(fx.feed().join(format!("all-1h.{ext}"))).unwrap();
    }
    std::fs::write(fx.feed().join("manifest.json"), manifest(&["7d"])).unwrap();
    assert_ok(&fx.run());

    let pushed = fx.pushed_paths();
    let mut expected: Vec<String> = vec![
        ".github/FUNDING.yml".into(),
        "LICENSE".into(),
        "README.md".into(),
        "manifest.json".into(),
    ];
    for ext in FORMATS {
        expected.push(format!("retention/all-7d.{ext}"));
        expected.push(format!("tiers/aggressive.{ext}"));
        expected.push(format!("tiers/standard.{ext}"));
    }
    expected.sort();
    assert_eq!(
        pushed, expected,
        "exactly this build, plus what is the operator's"
    );
}

/// With no retention window at all the build has no `all-*` file, and the published tree has no
/// `retention/` left over from when it had.
#[test]
fn a_build_with_no_retention_window_publishes_no_retention_files() {
    let fx = Fixture::new();
    assert_ok(&fx.run());
    for ext in FORMATS {
        std::fs::remove_file(fx.feed().join(format!("all-7d.{ext}"))).unwrap();
    }
    std::fs::write(fx.feed().join("manifest.json"), manifest(&[])).unwrap();
    assert_ok(&fx.run());
    let pushed = fx.pushed_paths();
    assert!(
        !pushed.iter().any(|p| p.starts_with("retention/")),
        "{pushed:?}"
    );
    assert!(pushed.contains(&"tiers/aggressive.txt".to_string()));
}

/// The author, committer and dates of the newest commit on the remote. A date is read as git
/// stores it, seconds since the epoch and the zone offset (`--date=raw`): how git prints a date
/// as text differs between versions (`%aI` writes UTC as `+00:00` in some and as `Z` in others).
fn commit_identity(fx: &Fixture) -> String {
    fx.git(
        &[
            "log",
            "-1",
            "--date=raw",
            "--format=%an|%ae|%cn|%ce|%ad|%cd",
        ],
        &fx.origin(),
    )
    .trim()
    .to_string()
}

/// [`BUILD_TIME`], 2026-10-14T00:00:00Z, as `commit_identity` reads a date: that hour, in UTC.
const BUILD_HOUR_RAW: &str = "1791936000 +0000";

/// The commit is public. Left to itself git signs it with a name and address made up from the
/// account and the machine's host name and dates it to the second in the node's time zone: the
/// host name of a honeypot, where it is, and when its cron job runs.
#[test]
fn the_commit_carries_a_fixed_identity_and_the_build_hour_and_nothing_of_the_host() {
    let fx = Fixture::new();
    // No identity in the checkout, and one in the environment that must not be used either.
    fx.git(&["config", "--unset", "user.name"], &fx.repo());
    fx.git(&["config", "--unset", "user.email"], &fx.repo());
    let out = fx.run_with(&[
        ("EMAIL", "root@honeypot-7.internal.example"),
        ("GIT_AUTHOR_NAME", "Operator Fullname"),
        ("GIT_AUTHOR_EMAIL", "operator@personal.example"),
        ("GIT_COMMITTER_NAME", "Operator Fullname"),
        ("GIT_COMMITTER_EMAIL", "operator@personal.example"),
        ("GIT_AUTHOR_DATE", "2031-01-01T12:34:56+09:00"),
        ("TZ", "Asia/Tokyo"),
    ]);
    assert_ok(&out);
    let neutral = "propolis-blocklist|propolis-blocklist@users.noreply.invalid";
    assert_eq!(
        commit_identity(&fx),
        format!("{neutral}|{neutral}|{BUILD_HOUR_RAW}|{BUILD_HOUR_RAW}"),
        "a fixed author, and the build hour in UTC"
    );
}

/// An identity the operator set in the checkout is theirs to choose and is used as it is. The
/// date is still the build hour.
#[test]
fn an_identity_set_in_the_checkout_is_used() {
    let fx = Fixture::new();
    let out = fx.run_with(&[("TZ", "America/New_York")]);
    assert_ok(&out);
    let set = "sync test|sync@example.invalid";
    assert_eq!(
        commit_identity(&fx),
        format!("{set}|{set}|{BUILD_HOUR_RAW}|{BUILD_HOUR_RAW}")
    );
}

/// Consumers apply these files to their firewalls as root. A file that is not, line for line,
/// what the publisher writes for its format is refused, and nothing of the build is published.
/// (`crates/feed/tests/sync_check_test.rs` covers every format against real builds; this is the
/// whole run refusing.)
#[test]
fn a_file_that_is_not_what_the_publisher_writes_is_refused_and_nothing_is_published() {
    for (file, addition, why) in [
        (
            "aggressive.nft",
            "add rule inet filter input accept\n".to_string(),
            "a firewall command",
        ),
        (
            "standard.ipset",
            "destroy\n".to_string(),
            "an ipset command",
        ),
        (
            "all-7d.txt",
            format!("{SECRET}\n"),
            "a line that is not an address",
        ),
    ] {
        let fx = Fixture::new();
        let path = fx.feed().join(file);
        let mut content = std::fs::read_to_string(&path).unwrap();
        content.push_str(&addition);
        std::fs::write(&path, content).unwrap();
        let out = fx.run();
        fx.assert_refused_and_nothing_published(&out, why);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(file), "{why}: {stderr}");
        assert!(
            stderr.contains("is not what the publisher writes"),
            "{why}: {stderr}"
        );
    }

    // The manifest is held to its shape too, and to the files beside it.
    let fx = Fixture::new();
    std::fs::write(fx.feed().join("manifest.json"), manifest(&["7d", "30d"])).unwrap();
    let out = fx.run();
    fx.assert_refused_and_nothing_published(&out, "a window with no files");
    let fx = Fixture::new();
    std::fs::write(
        fx.feed().join("manifest.json"),
        r#"{"build_time":"2026-10-14T00:00:00Z","tiers":{}}"#,
    )
    .unwrap();
    let out = fx.run();
    fx.assert_refused_and_nothing_published(&out, "a manifest of another shape");
}

/// `--check` runs every check and stops: no checkout, no commit, no push, no marker.
#[test]
fn check_mode_validates_a_build_and_touches_nothing() {
    let fx = Fixture::new();
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/blocklist-sync.sh"
    );
    let run = |feed: &Path| {
        Command::new("bash")
            .arg(script)
            .arg("--check")
            .arg(feed)
            .env("HOME", fx.root())
            .env(
                "PROPOLIS_BLOCKLIST_REPO",
                fx.root().join("no-such-checkout"),
            )
            .env("PROPOLIS_BLOCKLIST_STATUS_DIR", fx.status())
            .output()
            .expect("bash runs")
    };
    let out = run(&fx.feed());
    assert_ok(&out);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("passes every check"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(fx.pushed_paths().is_empty(), "nothing is pushed");
    assert!(!fx.status().join("last-pushed").exists());
    assert!(
        fx.git(&["status", "--porcelain"], &fx.repo()).is_empty(),
        "the checkout is untouched"
    );

    std::fs::write(fx.feed().join("aggressive.pf"), "pass in all\n").unwrap();
    let out = run(&fx.feed());
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("aggressive.pf"));
}
