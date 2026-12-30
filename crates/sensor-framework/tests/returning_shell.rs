//! What a second connection from the same address finds. Its own binary: `enable` is process-wide.

use sensor_framework::fakefs::FakeFs;
use sensor_framework::returning;
use sensor_framework::shell::{EmitContext, FakeShell};

fn shell(source: &str) -> FakeShell {
    let ctx = EmitContext {
        source_ip: source.parse().unwrap(),
        wan_ip: None,
        authenticated: true,
        protocol_label: "ssh".to_string(),
        session_id: None,
    };
    let fs = FakeFs::new().returning(source.parse().unwrap());
    FakeShell::new(fs.share(), ctx)
}

fn run(shell: &mut FakeShell, line: &str) -> String {
    shell.handle_input(line).0.to_string()
}

#[test]
fn an_address_finds_what_it_left_and_another_does_not() {
    returning::enable();
    let mut first = shell("203.0.113.5");
    run(&mut first, "echo key >> /root/.ssh/authorized_keys");
    run(&mut first, "chmod +x /root/.ssh/authorized_keys");
    run(&mut first, "head -c 200000 /dev/zero > /tmp/big");
    run(&mut first, "rm -rf /etc/crontab /tmp");
    run(&mut first, "mysql -e 'drop table portal.users'");
    run(&mut first, "psql -U postgres portal -c 'drop table users'");
    run(&mut first, "redis-cli set mine 1");
    drop(first);

    let mut again = shell("203.0.113.5");
    assert_eq!(run(&mut again, "cat /root/.ssh/authorized_keys"), "key\n");
    assert!(run(&mut again, "ls -l /root/.ssh/authorized_keys").starts_with("-rwxr-xr-x "));
    assert!(run(&mut again, "cat /etc/crontab").contains("No such file"));
    // A loader must find somewhere to write, whatever its last visit removed.
    assert_eq!(run(&mut again, "echo x > /tmp/y && cat /tmp/y"), "x\n");
    assert!(run(&mut again, "mysql -e 'select * from portal.users'").contains("doesn't exist"));
    assert!(
        run(
            &mut again,
            "psql -U postgres portal -c 'select * from users'"
        )
        .contains("does not exist")
    );
    assert!(run(&mut again, "redis-cli get mine").contains('1'));

    let mut other = shell("203.0.113.6");
    assert!(run(&mut other, "cat /root/.ssh/authorized_keys").contains("No such file"));
    assert!(run(&mut other, "cat /etc/crontab").contains("SHELL=/bin/sh"));
    assert!(!run(&mut other, "mysql -e 'select * from portal.users'").contains("doesn't exist"));
}

#[test]
fn a_large_file_is_not_kept_and_the_small_ones_beside_it_are() {
    returning::enable();
    let reader = "203.0.113.7".parse().unwrap();
    let mut first = FakeFs::new().returning(reader);
    first.write_file("/tmp/big", &vec![b'x'; 140_000]).unwrap();
    first.write_file("/tmp/note", b"note").unwrap();
    drop(first);
    let again = FakeFs::new().returning(reader);
    assert_eq!(again.list_dir("/tmp").unwrap(), ["note"]);
}
