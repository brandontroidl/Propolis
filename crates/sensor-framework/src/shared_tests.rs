use super::*;

fn ip(n: u8) -> IpAddr {
    IpAddr::from([203, 0, 113, n])
}

/// A directory with every sensor's in it, as `deploy/provision.sh` leaves it.
fn dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (sensor, _) in SENSORS {
        std::fs::create_dir(dir.path().join(sensor)).unwrap();
    }
    dir
}

fn visit(path: &str) -> Visit {
    Visit {
        request: format!("GET {path} HTTP/1.1"),
        status: 200,
        size: 5,
        referer: "-".to_string(),
        agent: "curl/8.5.0".to_string(),
    }
}

#[test]
fn a_sensor_reads_what_another_left_for_the_same_address() {
    let dir = dir();
    let cred = Share::open(dir.path(), "cred").unwrap();
    let ssh = Share::open(dir.path(), "ssh").unwrap();
    cred.put(MYSQL, ip(1), &"first", 1_000);
    cred.put(MYSQL, ip(1), &"second", 2_000);
    ssh.put(MYSQL, ip(1), &"third", 3_000);
    let texts = |s: &Share, reader| -> Vec<String> {
        s.lines(MYSQL, reader, 4_000)
            .into_iter()
            .map(|(_, json)| json)
            .collect()
    };
    let all = ["\"first\"", "\"second\"", "\"third\""];
    assert_eq!(texts(&ssh, ip(1)), all);
    assert_eq!(texts(&cred, ip(1)), all);
    assert!(texts(&ssh, ip(2)).is_empty());
    // Six hours on it is forgotten.
    assert!(ssh.lines(MYSQL, ip(1), 3_000 + kept_ms()).is_empty());
    // It outlives the process that wrote it.
    drop(cred);
    let cred = Share::open(dir.path(), "cred").unwrap();
    assert_eq!(texts(&cred, ip(1)), all);
}

#[test]
fn a_file_is_believed_only_for_the_kinds_its_sensor_has() {
    let dir = dir();
    let http = Share::open(dir.path(), "http").unwrap();
    http.put(MYSQL, ip(1), &"forged", 1_000);
    http.put(VISIT, ip(1), &visit("/login"), 1_000);
    assert!(http.lines(MYSQL, ip(1), 2_000).is_empty());
    assert_eq!(http.visits(ip(1), 2_000), [(1_000, visit("/login"))]);
    // Nor for a visit that would forge a second line of the log.
    let mut forged = visit("/");
    forged.agent = "x\"\n10.8.0.7 - - ".to_string();
    http.put(VISIT, ip(1), &forged, 1_500);
    assert_eq!(http.visits(ip(1), 2_000).len(), 1);
}

#[test]
fn a_hostile_file_reads_as_nothing_and_never_blocks() {
    let dir = dir();
    let ssh = Share::open(dir.path(), "ssh").unwrap();
    let path = dir.path().join("cred").join(FILE_NAME);
    let count = || ssh.lines(MYSQL, ip(1), 10_000).len();
    let good = "203.0.113.1 9000 mysql 1\n";

    std::fs::write(&path, good).unwrap();
    assert_eq!(count(), 1);
    // Lines that are not lines, one from the future, one not finished.
    let bad = "\n \nx y z\n203.0.113.1 9000 mysql\n203.0.113.1 99999 mysql 1\n\u{0}\u{ff}\n203.0.113.1 9000 mysql 1";
    std::fs::write(&path, bad).unwrap();
    assert_eq!(count(), 0);
    // Too large, however good.
    std::fs::write(&path, good.repeat(30_000)).unwrap();
    assert_eq!(count(), 0);
    // A link to a file that would do.
    let real = dir.path().join("real");
    std::fs::write(&real, good).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&real, &path).unwrap();
    assert_eq!(count(), 0);
    // A pipe with nobody at the other end.
    std::fs::remove_file(&path).unwrap();
    let name = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    // SAFETY: `name` is a NUL-terminated path that outlives the call.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert_eq!(count(), 0);
}

#[test]
fn the_file_stays_under_its_cap_and_keeps_the_newest() {
    let dir = dir();
    let cred = Share::open(dir.path(), "cred").unwrap();
    let path = dir.path().join("cred").join(FILE_NAME);
    let state = "x".repeat(20_000);
    for n in 0..60 {
        // The rate is another test's.
        cred.writer.lock().unwrap().allowance = BURST;
        cred.put(
            MYSQL,
            ip(n % 30),
            &format!("{n}{state}"),
            1_000 + i64::from(n),
        );
        assert!(std::fs::metadata(&path).unwrap().len() <= MAX_FILE);
    }
    let newest = |n| cred.lines(MYSQL, ip(n), 2_000).pop().map(|(at, _)| at);
    assert_eq!(newest(29), Some(1_059));
    assert_eq!(newest(28), Some(1_058));
    // A state too large for one line is not shared.
    cred.put(MYSQL, ip(29), &"x".repeat(MAX_LINE), 1_900);
    assert_eq!(newest(29), Some(1_059));
}

#[test]
fn a_flood_of_changes_is_written_no_faster_than_the_rate() {
    let dir = dir();
    let cred = Share::open(dir.path(), "cred").unwrap();
    let started = Instant::now();
    let state = "x".repeat(4_000);
    for n in 0..500 {
        cred.put(MYSQL, ip(1), &state, n);
    }
    let written = std::fs::metadata(dir.path().join("cred").join(FILE_NAME))
        .unwrap()
        .len();
    let most = BURST + RATE * (started.elapsed().as_secs() as usize + 1);
    assert!(written as usize <= most, "{written}");
}

#[test]
fn text_is_escaped_as_nginx_escapes_it() {
    assert_eq!(log_text("a\"b\\\u{e9}\n", 100), r"a\x22b\x5C\xC3\xA9\x0A");
    assert_eq!(log_text("", 100), "-");
    assert_eq!(log_text("ab\"", 4), "ab");
}
