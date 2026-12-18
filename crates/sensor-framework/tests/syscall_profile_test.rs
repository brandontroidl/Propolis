//! Runs `deploy/syscall-profile.sh` on strace output of both shapes and asserts the drop-in it
//! prints: the union of every trace, the always-included floor, a reset of the unit's own lists,
//! the EPERM canary default against `--kill`, and a refusal of input that is not a trace or a unit
//! name that is not one.

use std::path::{Path, PathBuf};
use std::process::Command;

const SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../deploy/syscall-profile.sh"
);

const SUMMARY: &str = "\
% time     seconds  usecs/call     calls    errors syscall
------ ----------- ----------- --------- --------- ----------------
 60.00    0.000300          10        30           read
 30.00    0.000150          10        15         2 openat
 10.00    0.000050          10         5           accept4
------ ----------- ----------- --------- --------- ----------------
100.00    0.000500                    50         2 total
";

const RAW: &str = "\
1202  execve(\"/usr/local/bin/sensor-ssh\", [\"sensor-ssh\"], 0x7ffd /* 12 vars */) = 0
1202  epoll_wait(3, [], 1024, 100) = 0
[pid  1203] futex(0x7f00, FUTEX_WAKE_PRIVATE, 1) = 1
1202  +++ exited with 0 +++
";

struct Dir(PathBuf);
impl Dir {
    fn new(tag: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("syscall-profile-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
    fn file(&self, name: &str, body: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, body).unwrap();
        p
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str], files: &[&Path]) -> (i32, String, String) {
    let out = Command::new("bash")
        .arg(SCRIPT)
        .args(args)
        .args(files)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn names(out: &str) -> Vec<String> {
    out.lines().map(str::to_string).collect()
}

#[test]
fn the_list_is_the_union_of_every_trace_and_the_floor() {
    let d = Dir::new("union");
    let summary = d.file("summary.txt", SUMMARY);
    let raw = d.file("raw.txt", RAW);
    let (code, out, err) = run(
        &["--list", "sensor-ssh.service"],
        &[summary.as_path(), raw.as_path()],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        names(&out),
        [
            "accept4",
            "epoll_wait",
            "execve",
            "exit",
            "exit_group",
            "futex",
            "openat",
            "read",
            "restart_syscall",
            "rt_sigreturn"
        ]
    );
    // The summary's own `total` row and the raw log's `+++ exited` line are not syscalls.
    assert!(!out.contains("total") && !out.contains("exited"));
}

#[test]
fn the_summary_and_the_raw_log_of_one_run_agree() {
    let d = Dir::new("shapes");
    let summary = d.file(
        "s.txt",
        "% time seconds usecs/call calls errors syscall\n------ ---- ---- ---- ---- ----\n 50.00 0.1 1 3 epoll_wait\n 50.00 0.1 1 2 futex\n",
    );
    let raw = d.file(
        "r.txt",
        "7 epoll_wait(3, [], 8, 0) = 0\n7 futex(0x1, FUTEX_WAKE, 1) = 0\n",
    );
    let a = run(&["--list", "x.service"], &[summary.as_path()]);
    let b = run(&["--list", "x.service"], &[raw.as_path()]);
    assert_eq!((a.0, b.0), (0, 0));
    assert_eq!(a.1, b.1);
}

#[test]
fn the_drop_in_resets_the_unit_lists_and_defaults_to_the_canary_action() {
    let d = Dir::new("dropin");
    let summary = d.file("summary.txt", SUMMARY);
    let (code, out, err) = run(&["sensor-ssh.service"], &[summary.as_path()]);
    assert_eq!(code, 0, "{err}");
    let lines: Vec<&str> = out.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(lines[0], "[Service]");
    // The empty assignment comes first, so the unit file's own allowlist and denylist are dropped
    // instead of being combined with this one.
    assert_eq!(lines[1], "SystemCallFilter=");
    assert!(
        lines[2].starts_with("SystemCallFilter=accept4 "),
        "{}",
        lines[2]
    );
    assert!(lines.contains(&"SystemCallArchitectures=native"));
    assert!(lines.contains(&"SystemCallErrorNumber=EPERM"));

    let (code, out, _) = run(&["--kill", "sensor-ssh.service"], &[summary.as_path()]);
    assert_eq!(code, 0);
    assert!(!out.contains("SystemCallErrorNumber"));
}

#[test]
fn anything_that_is_not_a_trace_or_a_service_name_is_refused() {
    let d = Dir::new("refuse");
    let junk = d.file("junk.txt", "hello\nthis is not a trace\n");
    let (code, out, err) = run(&["x.service"], &[junk.as_path()]);
    assert_eq!(code, 65, "{err}");
    assert!(out.is_empty());

    let summary = d.file("summary.txt", SUMMARY);
    for bad in ["x", "x.timer", "x;touch-pwned.service", "$(id).service"] {
        let (code, out, _) = run(&[bad], &[summary.as_path()]);
        assert_eq!(code, 64, "{bad}");
        assert!(out.is_empty(), "{bad}");
    }
    let (code, _, _) = run(&["x.service"], &[d.0.join("missing.txt").as_path()]);
    assert_eq!(code, 64);
}

#[test]
fn a_hostile_trace_line_reaches_the_output_only_as_a_name() {
    let d = Dir::new("hostile");
    let trace = d.file(
        "t.txt",
        "1 read(0, \"\", 1) = 0\n1 Evil$(touch /tmp/x)(1) = 0\n 50.00 0.1 1 3 ExecStart=/bin/sh\n",
    );
    let (code, out, err) = run(&["--list", "x.service"], &[trace.as_path()]);
    assert_eq!(code, 0, "{err}");
    assert!(names(&out).contains(&"read".to_string()));
    assert!(
        !out.contains('$') && !out.contains('=') && !out.contains('/'),
        "{out}"
    );
}
