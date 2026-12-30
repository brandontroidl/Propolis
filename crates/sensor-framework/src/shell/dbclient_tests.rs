//! The made-up portal as someone inside the fake shell finds it: every view of the host names the
//! same servers, and the database clients answer with the data the sensors serve.

use crate::canary::Canaries;
use crate::fakefs::FakeFs;
use crate::shell::{EmitContext, FakeShell};

const READER: &str = "203.0.113.77";

fn shell() -> FakeShell {
    let _ = crate::canary::active();
    FakeShell::new(
        FakeFs::new(),
        EmitContext {
            source_ip: READER.parse().unwrap(),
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
fn every_view_of_the_host_shows_the_portals_servers() {
    let mut sh = shell();
    let ps = out(&mut sh, "ps aux");
    let ss = out(&mut sh, "ss -tlnp");
    for (comm, title, user, unit, ports) in [
        (
            "nginx",
            "nginx: master process",
            "root",
            "nginx",
            &["0.0.0.0:80", "[::]:80"][..],
        ),
        (
            "mysqld",
            "/usr/sbin/mysqld",
            "mysql",
            "mysql",
            &["[::]:3306"],
        ),
        (
            "redis-server",
            "/usr/bin/redis-server 0.0.0.0:6379",
            "redis",
            "redis-server",
            &["0.0.0.0:6379", "[::]:6379"],
        ),
        (
            "php-fpm8.1",
            "php-fpm: master process",
            "root",
            "php8.1-fpm",
            &[],
        ),
    ] {
        let row = ps
            .lines()
            .find(|l| l.contains(title))
            .unwrap_or_else(|| panic!("{ps}"));
        assert!(row.starts_with(user), "{row}");
        let pid = row.split_whitespace().nth(1).unwrap();
        for port in ports {
            let socket = ss
                .lines()
                .find(|l| l.contains(&format!("{port} ")))
                .unwrap_or_else(|| panic!("{port}\n{ss}"));
            assert!(
                socket.contains(&format!("(\"{comm}\",pid={pid},")),
                "{socket}"
            );
        }
        let status = out(&mut sh, &format!("systemctl status {unit}"));
        assert!(status.contains("active (running)"), "{status}");
        assert!(
            status.contains(&format!("Main PID: {pid} ({comm})")),
            "{status}"
        );
        assert_eq!(
            out(&mut sh, &format!("systemctl is-enabled {unit}")),
            "enabled\n"
        );
        assert!(out(&mut sh, "cat /etc/passwd").contains(&format!("{user}:x:")));
    }
    // nginx's worker is in every view too.
    assert!(ps.contains("nginx: worker process"));
    assert!(out(&mut sh, "systemctl status nginx").contains("nginx: worker process"));
    // The versions are the ones the sensors' banners give.
    for (package, version) in [
        ("nginx", "1.18.0-"),
        ("mysql-community-server", crate::decoy_sql::VERSION),
        ("redis-server", "6:7.2.4-"),
    ] {
        let found = crate::packages::find(package).unwrap();
        assert!(found.version.starts_with(version), "{}", found.version);
    }
}

#[test]
fn the_site_and_its_configuration_can_be_walked() {
    let mut sh = shell();
    let mut dirs = vec![
        "/var/www",
        "/etc/nginx",
        "/etc/php",
        "/etc/mysql",
        "/etc/redis",
    ]
    .into_iter()
    .map(String::from)
    .collect::<Vec<_>>();
    let mut files = 0;
    while let Some(dir) = dirs.pop() {
        for name in sh.fs.list_dir(&dir).unwrap_or_else(|| panic!("{dir}")) {
            let path = format!("{dir}/{name}");
            if sh.fs.is_dir(&path) {
                dirs.push(path);
            } else {
                assert!(sh.fs.file_exists(&path), "{path} is listed and missing");
                files += 1;
            }
        }
    }
    assert!(files > 15, "{files}");
    assert!(out(&mut sh, "ls /var").contains("www"));
    assert!(out(&mut sh, "ls /home").contains("deploy"));
    assert!(out(&mut sh, "cat /etc/nginx/sites-enabled/portal").contains("root /var/www/portal;"));
    assert!(out(&mut sh, "ls -l /var/www/portal/index.php").contains("deploy www-data"));
}

#[test]
fn the_planted_files_are_what_the_web_server_shows_the_same_reader() {
    let canaries = Canaries::new("a-test-key-that-is-long-enough-0123456789").unwrap();
    let reader = READER.parse().unwrap();
    let files = canaries.shell_files(reader);
    assert_eq!(files["/var/www/portal/.env"], canaries.web_env(reader));
    assert_eq!(
        files["/var/www/portal/.git/config"],
        canaries.web_git(reader)
    );
}

#[test]
fn mysql_runs_a_script_from_the_command_line_or_a_pipe() {
    let mut sh = shell();
    let boxed = out(&mut sh, "mysql -uroot -e 'show databases'");
    assert!(
        boxed.starts_with("+--------------------+\n| Database           |\n"),
        "{boxed}"
    );
    assert!(boxed.contains("| portal             |\n"), "{boxed}");
    assert_eq!(
        out(&mut sh, "echo 'show tables; select 1' | mysql portal | cat"),
        "Tables_in_portal\norders\nsettings\nusers\n1\n1\n"
    );
    assert_eq!(out(&mut sh, "mysql -N -e 'select 7' | cat"), "7\n");
    assert!(out(&mut sh, "mysql -e 'selec 1'").starts_with("ERROR 1064 (42000) at line 1: "));
    assert!(out(&mut sh, "mysql nosuch -e 'select 1'").starts_with("ERROR 1049 (42000): "));
    assert!(out(&mut sh, "mysql -h 198.51.100.9").starts_with("ERROR 2003 (HY000): "));
    let dump = out(&mut sh, "mysqldump portal users");
    assert!(dump.contains("CREATE TABLE `users`") && !dump.contains("CREATE TABLE `orders`"));
}

#[test]
fn mysql_holds_the_terminal_until_it_is_left() {
    let mut sh = shell();
    assert!(out(&mut sh, "mysql -uroot").starts_with("Welcome to the MySQL monitor."));
    assert_eq!(sh.prompt(), "mysql> ");
    assert_eq!(out(&mut sh, "use portal"), "Database changed\n");
    assert_eq!(out(&mut sh, "select 'a;b'"), "");
    assert_eq!(sh.prompt(), "    -> ");
    let (result, events) = sh.handle_input(";");
    let text = String::from_utf8_lossy(result.bytes()).into_owned();
    assert!(
        text.contains("| a;b |\n") && text.contains("1 row in set"),
        "{text}"
    );
    assert_eq!(events.len(), 1, "each line is one command event");
    assert_eq!(events[0].metadata["command"], ";");
    assert_eq!(events[0].metadata["classification"], "supported");
    assert_eq!(
        out(&mut sh, "drop database portal;"),
        "Query OK, 3 rows affected (0.01 sec)\n\n"
    );
    // What is typed at the prompt never reaches the shell, or its history.
    assert!(out(&mut sh, "id;").starts_with("ERROR 1064"));
    assert_eq!(out(&mut sh, "exit"), "Bye\n");
    assert!(sh.prompt().starts_with("root@"));
    let history = out(&mut sh, "history");
    assert!(
        history.contains("mysql -uroot") && !history.contains("portal"),
        "{history}"
    );
}

#[test]
fn a_password_typed_at_the_prompt_leaves_no_trace() {
    let mut sh = shell();
    assert_eq!(out(&mut sh, "mysql -u root -p"), "");
    assert_eq!(sh.prompt(), "Enter password: ");
    assert!(sh.hides_input());
    let (step, events) = sh.start_line("my-own-secret-9");
    assert!(events.is_empty(), "{events:?}");
    assert!(format!("{step:?}").len() > 100);
    assert!(!sh.hides_input());
    assert_eq!(sh.prompt(), "mysql> ");
    out(&mut sh, "exit");
    assert!(!out(&mut sh, "history").contains("my-own-secret-9"));
    assert!(!format!("{:?}", sh.last_trace()).contains("my-own-secret-9"));
}

#[test]
fn redis_cli_answers_one_command_or_holds_the_terminal() {
    let mut sh = shell();
    assert_eq!(out(&mut sh, "redis-cli ping"), "PONG\n");
    let dbsize = out(&mut sh, "redis-cli dbsize");
    assert!(dbsize.starts_with("(integer) "), "{dbsize}");
    assert!(out(&mut sh, "redis-cli keys '*' | cat").starts_with("portal_cache:settings\n"));
    assert_eq!(out(&mut sh, "redis-cli"), "");
    assert_eq!(sh.prompt(), "127.0.0.1:6379> ");
    assert_eq!(out(&mut sh, "set a b"), "OK\n");
    assert_eq!(out(&mut sh, "get a"), "\"b\"\n");
    assert_eq!(
        out(&mut sh, "config get dir"),
        "1) \"dir\"\n2) \"/var/lib/redis\"\n"
    );
    assert_eq!(out(&mut sh, "flushall"), "OK\n");
    assert_eq!(out(&mut sh, "keys *"), "(empty array)\n");
    assert_eq!(out(&mut sh, "quit"), "");
    assert!(sh.prompt().starts_with("root@"));
}

#[test]
fn a_client_in_a_script_or_an_exec_request_never_takes_the_terminal() {
    let mut sh = shell();
    out(&mut sh, "echo 'show databases' > /tmp/q; mysql < /tmp/q");
    assert!(sh.prompt().starts_with("root@"));
    out(&mut sh, "mysql | cat");
    assert!(sh.prompt().starts_with("root@"));
}
