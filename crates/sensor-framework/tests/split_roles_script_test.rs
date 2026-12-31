//! deploy/split-db-roles.sh up to the point where it would change something: which hosts it refuses,
//! and that a run without `--apply` changes nothing. `id`, `runuser` and `systemctl` are stubs and
//! PostgreSQL's answers are canned, so no root and no database are needed. The change itself is
//! `propolis migrate`, which crates/propolis tests against a real server.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

const SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../deploy/split-db-roles.sh"
);

/// What PostgreSQL says to the daemon's role (`propolis pg-exec`) and to the superuser
/// (`runuser`), by what the question holds. `started` is when each one's server started.
fn answers(started: &str, superuser: &str, dir: &str) -> String {
    format!(
        r#"#!/usr/bin/env bash
# usage: propolis migrate
q="${{*: -1}}"
case "$q" in
    *current_user*) echo 'propolis|propolis|{started}' ;;
    *pg_postmaster_start_time*) echo 'monday' ;;
    *rolsuper*) echo '{superuser}' ;;
    *hba_file\'\)*) echo '{dir}/pg_hba.conf|{dir}/pg_ident.conf|/run/pg|5432|170002' ;;
    *error*) echo 0 ;;
    *relowner*) echo propolis ;;
    *pg_size_pretty*) echo '9 MB' ;;
    *) echo "unexpected: $*" >&2; exit 1 ;;
esac
"#
    )
}

struct Host {
    dir: tempfile::TempDir,
}

impl Host {
    fn new(started: &str, superuser: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for made in ["stub", "etc/propolis", "usr/local/bin", "usr/local/sbin"] {
            std::fs::create_dir_all(root.join(made)).unwrap();
        }
        let said = answers(started, superuser, root.to_str().unwrap());
        let changed = format!("#!/bin/sh\necho \"$0 $*\" >> {}/changed\n", root.display());
        for (name, text) in [
            ("usr/local/bin/propolis", said.as_str()),
            ("stub/runuser", &said),
            ("stub/id", "#!/bin/sh\necho 0\n"),
            ("stub/systemctl", &changed),
            ("usr/local/sbin/propolis-backup", &changed),
            ("usr/local/sbin/propolis-migrate", &changed),
        ] {
            std::fs::write(root.join(name), text).unwrap();
            std::fs::set_permissions(root.join(name), PermissionsExt::from_mode(0o755)).unwrap();
        }
        let host = Self { dir };
        host.write("pg_hba.conf", "local all all peer\n");
        host.write("pg_ident.conf", "");
        host.write(
            "etc/propolis/propolis.env",
            "DATABASE_URL=postgres://propolis:s3cret-pw@localhost/propolis\n",
        );
        host
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.root().join(name), text).unwrap();
    }

    /// The exit code and everything printed.
    fn run(&self, args: &[&str]) -> (Option<i32>, String) {
        let path = format!(
            "{}:{}",
            self.root().join("stub").display(),
            std::env::var("PATH").unwrap()
        );
        let out = Command::new("bash")
            .arg(SCRIPT)
            .args(args)
            .env("PATH", path)
            .env("PROPOLIS_SPLIT_ROOT", self.root())
            .output()
            .unwrap();
        let text = [out.stdout, out.stderr].concat();
        (
            out.status.code(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    }

    fn unchanged(&self) -> bool {
        let read = |name: &str| std::fs::read_to_string(self.root().join(name)).unwrap();
        read("pg_hba.conf") == "local all all peer\n"
            && read("pg_ident.conf").is_empty()
            && !self.root().join("changed").exists()
            && !self.root().join("etc/propolis/migrate.env").exists()
    }
}

/// One test, so that no other thread holds a stub open for writing when it is run (ETXTBSY).
#[test]
fn it_refuses_what_it_cannot_split_and_changes_nothing_without_apply() {
    let host = Host::new("monday", "f");
    let (code, said) = host.run(&[]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("This host can be split."), "{said}");
    assert!(
        said.contains("local   propolis   propolis_owner   peer map=propolis-owner"),
        "{said}"
    );
    assert!(said.contains("Nothing was changed."), "{said}");
    assert!(!said.contains("s3cret-pw"), "{said}");
    assert!(host.unchanged());

    // Refused even when told to go ahead.
    let elsewhere = Host::new("tuesday", "f");
    let superuser = Host::new("monday", "t");
    let collector = Host::new("monday", "f");
    collector.write("etc/propolis/role", "collector\n");
    for (host, why) in [
        (&elsewhere, "another PostgreSQL server"),
        (&superuser, "is a superuser"),
        (&collector, "is a collector"),
    ] {
        let (code, said) = host.run(&["--apply"]);
        assert_eq!(code, Some(1), "{said}");
        assert!(said.contains(why), "{said}");
        assert!(host.unchanged(), "{why}");
    }

    assert_eq!(host.run(&["--now"]).0, Some(2));
}
