//! `su` and what the account it changes to may do.

use crate::fakefs::FakeFs;
use crate::shell::{EmitContext, FakeShell};

fn shell() -> FakeShell {
    FakeShell::new(
        FakeFs::new(),
        EmitContext {
            source_ip: "203.0.113.78".parse().unwrap(),
            wan_ip: None,
            authenticated: true,
            protocol_label: "ssh".to_string(),
            session_id: None,
        },
    )
}

fn out(sh: &mut FakeShell, line: &str) -> String {
    let (result, _) = sh.handle_input(line);
    String::from_utf8_lossy(result.bytes()).into_owned()
}

#[test]
fn su_changes_every_answer_about_who_is_asking() {
    let mut sh = shell();
    out(&mut sh, "su - postgres");
    assert_eq!(
        out(&mut sh, "id"),
        "uid=115(postgres) gid=119(postgres) groups=119(postgres),118(ssl-cert)\n"
    );
    assert_eq!(
        out(&mut sh, "whoami; pwd; echo $USER $HOME $UID"),
        "postgres\n/var/lib/postgresql\npostgres /var/lib/postgresql 115\n"
    );
    assert!(sh.prompt().ends_with("$ "), "{}", sh.prompt());
    assert_eq!(
        out(&mut sh, "psql -Atc 'select current_user'"),
        "postgres\n"
    );
    out(&mut sh, "exit");
    assert_eq!(
        out(&mut sh, "id"),
        "uid=0(root) gid=0(root) groups=0(root)\n"
    );
    assert!(sh.prompt().ends_with("# "), "{}", sh.prompt());
}

#[test]
fn an_account_is_held_to_the_files_permissions() {
    let mut sh = shell();
    out(&mut sh, "su postgres");
    for (line, refusal) in [
        ("cat /etc/shadow", "cat: /etc/shadow: Permission denied\n"),
        (
            "ls /root",
            "ls: cannot open directory '/root': Permission denied\n",
        ),
        ("cd /root", "bash: cd: /root: Permission denied\n"),
        (
            "echo x > /etc/cron.d/x",
            "bash: /etc/cron.d/x: Permission denied\n",
        ),
        (
            "rm /etc/passwd",
            "rm: cannot remove '/etc/passwd': Permission denied\n",
        ),
        (
            "mkdir /opt/x",
            "mkdir: cannot create directory '/opt/x': Permission denied\n",
        ),
        (
            "chmod 777 /etc/passwd",
            "chmod: changing permissions of '/etc/passwd': Operation not permitted\n",
        ),
        (
            "systemctl stop nginx",
            "Failed to stop nginx.service: Interactive authentication required.\n\
             See system logs and 'systemctl status nginx.service' for details.\n",
        ),
    ] {
        assert_eq!(out(&mut sh, line), refusal, "{line}");
    }
    // What it makes is its own, and root's again after `exit`.
    assert!(out(&mut sh, "echo x > /tmp/n; ls -l /tmp/n").contains(" postgres postgres "),);
    out(&mut sh, "exit");
    assert_eq!(
        out(&mut sh, "echo x > /etc/cron.d/x; cat /etc/cron.d/x"),
        "x\n"
    );
    out(&mut sh, "su nobody -s /bin/bash");
    assert_eq!(
        out(&mut sh, "rm -f /tmp/n"),
        "rm: cannot remove '/tmp/n': Operation not permitted\n"
    );
}

#[test]
fn a_command_of_su_runs_as_the_account_and_comes_back() {
    let mut sh = shell();
    assert_eq!(
        out(
            &mut sh,
            "su www-data -s /bin/bash -c 'id -un; cat /etc/shadow'; id -un"
        ),
        "www-data\ncat: /etc/shadow: Permission denied\nroot\n"
    );
    assert_eq!(
        out(&mut sh, "su nobody"),
        "This account is currently not available.\n"
    );
    assert!(out(&mut sh, "su ghost").starts_with("su: user ghost does not exist"));
}

#[test]
fn an_account_other_than_root_is_asked_for_a_password() {
    let mut sh = shell();
    out(&mut sh, "su postgres");
    out(&mut sh, "su");
    assert_eq!(sh.prompt(), "Password: ");
    let (result, events) = sh.handle_input("not-a-planted-password");
    assert!(result.bytes().is_empty());
    // A password is never recorded.
    let recorded = serde_json::to_string(&events).unwrap();
    assert!(!recorded.contains("not-a-planted"), "{recorded}");
    assert_eq!(out(&mut sh, "id -u"), "0\n");
}

#[test]
fn an_account_keeps_its_own_crontab() {
    let mut sh = shell();
    out(&mut sh, "su www-data -s /bin/bash");
    out(&mut sh, "echo '* * * * * /tmp/x' | crontab -");
    assert_eq!(out(&mut sh, "crontab -l"), "* * * * * /tmp/x\n");
    assert_eq!(
        out(&mut sh, "crontab -u root -l"),
        "must be privileged to use -u\n"
    );
    out(&mut sh, "exit");
    assert_eq!(out(&mut sh, "crontab -l"), "no crontab for root\n");
    assert!(out(&mut sh, "ls -l /var/spool/cron/crontabs/www-data").contains(" www-data crontab "));
}
