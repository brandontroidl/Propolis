//! The canary files in the fake shell. Its own binary: the key is process-wide.

use sensor_framework::canary::{self, Canaries, Place};
use sensor_framework::fakefs::FakeFs;
use sensor_framework::shell::{EmitContext, FakeShell};

const KEY: &str = "0123456789abcdef0123456789abcdef";

fn shell(source: &str) -> FakeShell {
    let ctx = EmitContext {
        source_ip: source.parse().unwrap(),
        wan_ip: None,
        authenticated: true,
        protocol_label: "ssh".to_string(),
        session_id: None,
    };
    FakeShell::new(
        FakeFs::new().with_canaries(source.parse().unwrap()).share(),
        ctx,
    )
}

fn run(shell: &mut FakeShell, line: &str) -> String {
    shell.handle_input(line).0.to_string()
}

#[test]
fn an_intruder_finds_files_that_agree_with_each_other_and_can_be_removed() {
    canary::install(Canaries::new(KEY).unwrap());
    let c = Canaries::new(KEY).unwrap();
    let mut sh = shell("203.0.113.5");

    let listing = run(&mut sh, "ls -la /root");
    for name in [".bash_history", ".my.cnf", ".bashrc", ".ssh"] {
        assert_eq!(listing.matches(name).count(), 1, "{listing}");
    }
    assert!(listing.contains("-rw-------  1 root root"), "{listing}");

    let history = run(&mut sh, "cat ~/.bash_history");
    let hit = c.find(&history).unwrap();
    assert_eq!(hit.place, Place::ShellHistory);
    assert_eq!(hit.read_by, "203.0.113.5");
    // `history` starts with the same lines, then what was typed.
    let shown = run(&mut sh, "history");
    let first = history.lines().next().unwrap();
    assert!(shown.starts_with(&format!("    1  {first}\n")), "{shown}");
    assert!(shown.contains("cat ~/.bash_history"), "{shown}");

    let grepped = run(&mut sh, "grep password /root/.my.cnf");
    assert_eq!(c.find(&grepped).unwrap().place, Place::MysqlConfig);

    // Another source is shown another password.
    let other = run(&mut shell("198.51.100.7"), "cat /root/.my.cnf");
    assert_eq!(c.find(&other).unwrap().read_by, "198.51.100.7");

    assert_eq!(run(&mut sh, "rm /root/.my.cnf"), "");
    assert!(run(&mut sh, "cat /root/.my.cnf").contains("No such file"));
}
