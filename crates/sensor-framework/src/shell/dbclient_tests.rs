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
            "postgres",
            "/usr/lib/postgresql/14/bin/postgres",
            "postgres",
            "postgresql@14-main",
            &["0.0.0.0:5432", "[::]:5432"],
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
        ("postgresql-14", "14.13-0ubuntu0.22.04.1"),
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

#[test]
fn psql_runs_commands_or_holds_the_terminal() {
    let mut sh = shell();
    // The socket trusts any role that exists; root is not one.
    assert!(out(&mut sh, "psql").contains("FATAL:  role \"root\" does not exist"));
    assert!(out(&mut sh, "psql -h 198.51.100.9 -U postgres").contains("Connection timed out"));
    assert_eq!(out(&mut sh, "psql -U postgres -tAc 'select 1+1'"), "2\n");
    assert_eq!(
        out(
            &mut sh,
            "su - postgres -c \"psql -c 'select current_user'\""
        ),
        " current_user \n--------------\n postgres\n(1 row)\n\n"
    );
    assert_eq!(
        out(
            &mut sh,
            "psql -U postgres portal -c 'select nope from users'"
        ),
        "ERROR:  column \"nope\" does not exist\nLINE 1: select nope from users\n               ^\n"
    );
    assert!(out(&mut sh, "psql -U postgres portal").starts_with("psql (14.13 "));
    assert_eq!(sh.prompt(), "portal=# ");
    assert!(out(&mut sh, "\\dt").contains(" public | users    | table | postgres\n(3 rows)\n"));
    assert!(out(&mut sh, "\\d users").contains(" last_login_at | timestamp without time zone |"));
    assert_eq!(out(&mut sh, "begin;"), "BEGIN\n");
    assert_eq!(sh.prompt(), "portal=*# ");
    assert_eq!(out(&mut sh, "select"), "");
    assert_eq!(sh.prompt(), "portal-*# ");
    let (result, events) = sh.handle_input("count(*) from users;");
    assert!(String::from_utf8_lossy(result.bytes()).contains("\n    12\n(1 row)\n"));
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].metadata["classification"], "supported");
    // The way out of a client into a shell.
    assert_eq!(out(&mut sh, "\\! whoami"), "root\n");
    assert_eq!(sh.prompt(), "portal=*# ");
    assert_eq!(out(&mut sh, "\\q"), "");
    assert!(sh.prompt().starts_with("root@"));

    // Over TCP it asks for a password, which leaves no trace.
    assert_eq!(out(&mut sh, "psql -h localhost -U deploy portal"), "");
    assert_eq!(sh.prompt(), "Password for user deploy: ");
    assert!(sh.hides_input());
    let (_, events) = sh.start_line("my-own-secret-9");
    assert!(events.is_empty(), "{events:?}");
    assert_eq!(sh.prompt(), "portal=# ");
    out(&mut sh, "\\q");
    assert!(!out(&mut sh, "history").contains("my-own-secret-9"));
}

#[test]
fn what_one_client_changes_the_next_one_finds() {
    let mut sh = shell();
    out(&mut sh, "mysql -e 'drop table orders' portal");
    assert_eq!(
        out(&mut sh, "mysql -Ne 'show tables' portal | cat"),
        "settings\nusers\n"
    );
    assert!(!out(&mut sh, "mysqldump portal").contains("`orders`"));
    out(&mut sh, "redis-cli");
    out(&mut sh, "set note hello");
    out(&mut sh, "exit");
    assert_eq!(out(&mut sh, "redis-cli get note"), "\"hello\"\n");
    out(&mut sh, "psql -U postgres portal");
    out(
        &mut sh,
        "create table note(t text); insert into note values ('pay');",
    );
    out(&mut sh, "\\q");
    assert_eq!(
        out(&mut sh, "psql -U postgres portal -tAc 'select t from note'"),
        "pay\n"
    );
    // Another session finds the servers as they were.
    assert!(out(&mut shell(), "mysqldump portal").contains("`orders`"));
}

#[test]
fn the_servers_files_and_logs_are_live() {
    let mut sh = shell();
    let listing = out(&mut sh, "ls -l /var/lib/mysql /var/lib/mysql/portal");
    for line in [
        " 12582912 ",
        " ibdata1",
        " 98304 ",
        " users.ibd",
        " users.frm",
    ] {
        assert!(listing.contains(line), "{line}\n{listing}");
    }
    let rows = sh
        .fs
        .read_all("/var/lib/mysql/portal/users.ibd", 98_304)
        .unwrap();
    assert!(String::from_utf8_lossy(&rows).contains("admin@portal.internal"));

    // Every line is dated between the server's start and now, in order.
    let now = chrono::Utc::now();
    for path in ["/var/log/nginx/access.log.1", "/var/log/nginx/access.log"] {
        let text = out(&mut sh, &format!("cat {path}"));
        let mut last = None;
        for line in text.lines() {
            assert!(
                line.starts_with("10.8.0."),
                "only the persona's network: {line}"
            );
            let date = line.split(['[', ']']).nth(1).unwrap();
            let at = chrono::DateTime::parse_from_str(date, "%d/%b/%Y:%H:%M:%S %z").unwrap();
            assert!(at <= now, "{line}");
            assert!(last.is_none_or(|l| l <= at), "{line}");
            last = Some(at);
        }
    }
    assert!(!out(&mut sh, "cat /var/log/nginx/access.log.1").is_empty());
    let pid = out(&mut sh, "pidof redis-server");
    assert!(
        out(&mut sh, "cat /var/log/redis/redis-server.log").contains(&format!("{}:M ", pid.trim()))
    );
    // The files are the session's to change.
    assert_eq!(
        out(
            &mut sh,
            "echo > /var/log/nginx/access.log; cat /var/log/nginx/access.log"
        ),
        "\n"
    );
    out(&mut sh, "rm -f /var/lib/mysql/ibdata1");
    assert!(!out(&mut sh, "ls /var/lib/mysql").contains("ibdata1"));
}
#[test]
fn pg_dump_writes_the_database_psql_shows() {
    let mut sh = shell();
    let whole = out(&mut sh, "pg_dump -U postgres portal");
    assert!(
        whole.starts_with(
            "--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version 14.13"
        ),
        "{whole}"
    );
    assert!(
        whole.contains("CREATE TABLE public.users (\n    id integer NOT NULL,\n"),
        "{whole}"
    );
    assert!(whole.ends_with("-- PostgreSQL database dump complete\n--\n\n"));
    let copied = whole
        .split("COPY public.users ")
        .nth(1)
        .and_then(|rest| rest.split("\n\\.\n").next())
        .unwrap();
    assert_eq!(copied.lines().count(), 13, "a header and twelve rows");

    let schema = out(&mut sh, "pg_dump -s -t users -U postgres portal");
    assert_eq!(schema.matches("CREATE TABLE").count(), 1);
    assert!(!schema.contains("COPY "));
    // To a file, and of what the session has changed.
    out(&mut sh, "psql -U postgres portal -c 'drop table orders'");
    assert_eq!(
        out(
            &mut sh,
            "pg_dump -U postgres -f /tmp/p.sql portal; grep -c '^COPY' /tmp/p.sql"
        ),
        "2\n"
    );
    assert!(out(&mut sh, "pg_dump portal").contains("role \"root\" does not exist"));
    let all = out(&mut sh, "pg_dumpall -U postgres");
    assert!(all.contains("ALTER ROLE postgres WITH SUPERUSER"));
    assert!(all.contains("\\connect portal"));
}

#[test]
fn a_rolled_back_drop_did_not_happen() {
    let mut sh = shell();
    let count = out(
        &mut sh,
        "psql -U postgres portal -Atc 'begin; drop table users; rollback; select count(*) from users'",
    );
    assert!(count.ends_with("\n12\n"), "{count}");
}
