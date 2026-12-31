//! Two sensors are two processes, so this starts itself again to be the other one.

use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

use sensor_framework::fakefs::FakeFs;
use sensor_framework::returning;
use sensor_framework::shared::{self, Visit};
use sensor_framework::shell::{EmitContext, FakeShell};
use sensor_framework::{decoy_pg, decoy_sql};

const DIR: &str = "TEST_SHARED_DIR";
const SENSOR: &str = "TEST_SHARED_SENSOR";

fn visitor() -> IpAddr {
    "203.0.113.5".parse().unwrap()
}

/// The part of the other sensor; nothing unless this process was started to play it.
#[test]
fn the_other_sensor() {
    let (Ok(dir), Ok(sensor)) = (std::env::var(DIR), std::env::var(SENSOR)) else {
        return;
    };
    returning::enable_shared(Path::new(&dir), &sensor);
    match sensor.as_str() {
        "cred" => {
            let mut mysql = decoy_sql::Session::new(visitor(), "root", 40);
            mysql.run("drop table portal.users");
            returning::keep_mysql(visitor(), &mysql);
            let mut pg = decoy_pg::Session::new(visitor(), "postgres", "portal", 1);
            for sql in [
                "drop table orders",
                "create table readme (note text, contact_password text)",
                "insert into readme values ('pay up', 'typed-by-a-visitor')",
            ] {
                pg.run(sql);
            }
            returning::keep_postgres(visitor(), &pg);
            // Its own copy is whole, and is not displaced by what it shared of it.
            let mut again = returning::left_postgres(visitor())
                .unwrap()
                .reconnected("postgres", "portal");
            let whole = format!("{:?}", again.run("select contact_password from readme"));
            assert!(whole.contains("typed-by-a-visitor"), "{whole}");
        }
        "redis" => {
            let keys = [
                ("mine".to_string(), "1".to_string()),
                (
                    "admin_password".to_string(),
                    "typed-by-a-visitor".to_string(),
                ),
            ];
            returning::share_redis(visitor(), &keys, shared::now());
        }
        "http" => {
            let visit = Visit {
                request: "GET /admin?id=1 HTTP/1.1".to_string(),
                status: 302,
                size: 0,
                referer: "-".to_string(),
                agent: "curl/8.5.0".to_string(),
            };
            shared::visited(visitor(), &visit);
        }
        other => panic!("{other}"),
    }
}

fn play(sensor: &str, dir: &Path) {
    let played = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "the_other_sensor"])
        .env(DIR, dir)
        .env(SENSOR, sensor)
        .output()
        .unwrap();
    assert!(played.status.success(), "{played:?}");
}

fn run(shell: &mut FakeShell, line: &str) -> String {
    shell.handle_input(line).0.to_string()
}

fn shell(source: &str) -> FakeShell {
    let ctx = EmitContext {
        source_ip: source.parse().unwrap(),
        wan_ip: None,
        authenticated: true,
        protocol_label: "ssh".to_string(),
        session_id: None,
    };
    FakeShell::new(FakeFs::new(), ctx)
}

#[test]
fn the_shell_shows_what_its_visitor_did_through_the_other_sensors() {
    if std::env::var(DIR).is_ok() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for sensor in ["cred", "http", "redis", "ssh"] {
        std::fs::create_dir(dir.path().join(sensor)).unwrap();
    }
    returning::enable_shared(dir.path(), "ssh");
    let log = "grep 203.0.113.5 /var/log/nginx/access.log /var/log/nginx/access.log.1";
    // The shell is open before the visits, and shows them all the same.
    let mut sh = shell("203.0.113.5");
    assert_eq!(run(&mut sh, log), "");
    for sensor in ["cred", "redis", "http"] {
        play(sensor, dir.path());
    }
    assert!(run(&mut sh, "mysql -e 'select * from portal.users'").contains("doesn't exist"));
    let orders = run(&mut sh, "psql -U postgres portal -c 'select * from orders'");
    assert!(orders.contains("does not exist"), "{orders}");
    let note = run(
        &mut sh,
        "psql -U postgres portal -Atc 'select note from readme'",
    );
    assert_eq!(note, "pay up\n");
    assert!(run(&mut sh, "redis-cli get mine").contains('1'));
    let line = run(&mut sh, log);
    assert!(
        line.contains("\"GET /admin?id=1 HTTP/1.1\" 302 0 \"-\" \"curl/8.5.0\""),
        "{line}"
    );

    // Nobody else sees any of it.
    let mut other = shell("203.0.113.6");
    assert!(!run(&mut other, "mysql -e 'select * from portal.users'").contains("doesn't exist"));
    assert_eq!(run(&mut other, log), "");

    // No value a visitor gave a password's name was written.
    for sensor in ["cred", "redis"] {
        let text = std::fs::read_to_string(dir.path().join(sensor).join("state")).unwrap();
        assert!(text.contains("password"), "{text}");
        assert!(!text.contains("typed-by-a-visitor"), "{text}");
    }
}
