//! `deploy/collector-bundle.sh` and `deploy/collector-join.sh` against a scratch root, with stand-ins
//! for `systemctl`, `ss` and `ip`. Here because the bundle script runs this crate's binary.

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const DEPLOY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy");

struct Host {
    dir: tempfile::TempDir,
}

impl Host {
    /// A host at `addr`. Its `systemctl` says yes to everything, except that only `enabled` sensors
    /// are enabled, and starting the shipper records an acknowledged batch.
    fn new(role: &str, addr: &str, enabled: &str) -> Self {
        let host = Host {
            dir: tempfile::tempdir().unwrap(),
        };
        for d in ["bin", "root", "usr/local/bin", "etc/propolis/certs"] {
            std::fs::create_dir_all(host.path(d)).unwrap();
        }
        let state = host.path("var/lib/propolis/shipper/state");
        std::fs::create_dir_all(&state).unwrap();
        host.write("etc/propolis/role", role);
        host.script(
            "bin/ip",
            &format!(
                "case \"$*\" in *route*) echo '192.0.2.1 via 10.9.9.9 src {addr} uid 0';; \
                 *) echo '2: eth0 inet {addr}/24 scope global eth0';; esac"
            ),
        );
        host.script(
            "bin/systemctl",
            &format!(
                "echo \"$*\" >> {log}\ncase \"$1\" in is-enabled) case ' {enabled} ' in \
                 *\" $(echo \"$3\" | sed 's/sensor-//; s/.service//') \"*) exit 0;; *) exit 1;; esac;; esac\n\
                 if [ \"$*\" = 'restart shipper.service' ]; then for f in {certs}/*.key; do \
                 id=$(basename \"$f\" .key); n=$(sed 's/[^0-9]//g' {state}/$id.json 2>/dev/null); \
                 echo \"{{\\\"last_seq\\\":$((${{n:-0}} + 1))}}\" > {state}/$id.json; done; fi\nexit 0",
                log = host.path("systemctl.log").display(),
                certs = host.path("etc/propolis/certs").display(),
                state = state.display(),
            ),
        );
        host.script("bin/ss", "");
        for b in ["shipper", "sensor-ssh", "sensor-dns"] {
            host.script(&format!("usr/local/bin/{b}"), "");
        }
        host
    }

    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }

    fn write(&self, p: &str, text: &str) {
        std::fs::write(self.path(p), text).unwrap();
    }

    fn read(&self, p: &str) -> String {
        std::fs::read_to_string(self.path(p)).unwrap_or_default()
    }

    fn script(&self, p: &str, body: &str) {
        self.write(p, &format!("#!/bin/bash\n{body}\n"));
        std::fs::set_permissions(self.path(p), std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn run(&self, script: &str, args: &[&str]) -> (bool, String) {
        let Output {
            status,
            stdout,
            stderr,
        } = Command::new(Path::new(DEPLOY).join(script))
            .args(args)
            .env("PROPOLIS_ROOT", self.dir.path())
            .env("PROVISION_CERTS_BIN", env!("CARGO_BIN_EXE_provision-certs"))
            .env("JOIN_WAIT_SECS", "1")
            .env(
                "PATH",
                format!("{}:{}", self.path("bin").display(), env!("PATH")),
            )
            .output()
            .unwrap();
        let text =
            String::from_utf8_lossy(&stdout).into_owned() + &String::from_utf8_lossy(&stderr);
        (status.success(), text)
    }
}

fn control_plane() -> Host {
    let host = Host::new("control-plane", "203.0.113.10", "ssh dns");
    host.write(
        "etc/propolis/ssh.env",
        "# mine\nPROPOLIS_SSH_BIND=0.0.0.0:22\nPROPOLIS_SSH_WAN_MAP=203.0.113.10=203.0.113.10\nPROPOLIS_HOSTNAME=mine\n",
    );
    host.write(
        "etc/propolis/dns.env",
        "PROPOLIS_DNS_BIND=203.0.113.10:53\n",
    );
    host.write("etc/propolis/canary.env", "PROPOLIS_CANARY_KEY=k\n");
    host
}

#[test]
fn a_bundle_made_on_one_host_turns_another_into_its_collector() {
    let gateway = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = gateway.local_addr().unwrap().to_string();
    let cp = control_plane();
    let (ok, out) = cp.run("collector-bundle.sh", &["--gateway", &at, "dallas"]);
    assert!(ok, "{out}");
    let (ok, out) = cp.run("collector-bundle.sh", &["--gateway", &at, "miami"]);
    assert!(ok && !out.contains("new CA"), "{out}");
    let tar = cp.path("root/propolis-certs/dallas.tar");
    assert_eq!(
        std::fs::metadata(&tar).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let tar = tar.to_str().unwrap();

    let site = Host::new("collector", "198.51.100.20", "");
    // The host's own SSH server, on the port the ssh sensor needs: refused, and nothing written.
    site.script(
        "bin/ss",
        r#"echo 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
           echo 'udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=2,fd=3))'"#,
    );
    let (ok, out) = site.run("collector-join.sh", &[tar]);
    assert!(
        !ok && out.contains("sensor-ssh needs tcp port 22, held by sshd"),
        "{out}"
    );
    // The stub resolver is on another address than the DNS sensor's, so it is no clash.
    assert!(!out.contains("port 53"), "{out}");
    assert_eq!(site.read("etc/propolis/shipper.env"), "");

    site.script("bin/ss", "");
    let (ok, out) = site.run("collector-join.sh", &["--check", tar]);
    assert!(ok, "{out}");
    assert_eq!(site.read("etc/propolis/shipper.env"), "");
    let (ok, out) = site.run("collector-join.sh", &[tar]);
    assert!(ok && out.contains("dallas has joined"), "{out}");

    let ssh = site.read("etc/propolis/ssh.env");
    assert!(
        ssh.contains("PROPOLIS_SSH_WAN_MAP=198.51.100.20=198.51.100.20\n"),
        "{ssh}"
    );
    assert!(
        ssh.contains("PROPOLIS_COLLECTOR_ID=dallas\n") && !ssh.contains("mine"),
        "{ssh}"
    );
    let all = ssh + &site.read("etc/propolis/dns.env") + &site.read("etc/propolis/shipper.env");
    assert!(
        all.contains("PROPOLIS_DNS_BIND=198.51.100.20:53\n"),
        "{all}"
    );
    assert!(!all.contains("203.0.113.10") && !all.contains('@'), "{all}");
    assert_eq!(
        site.read("etc/propolis/canary.env"),
        "PROPOLIS_CANARY_KEY=k\n"
    );
    let key = site.path("etc/propolis/certs/dallas.key");
    assert_eq!(
        std::fs::metadata(key).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Another site's bundle on the same host.
    let miami = cp.path("root/propolis-certs/miami.tar");
    let (ok, out) = site.run("collector-join.sh", &[miami.to_str().unwrap()]);
    assert!(!ok && out.contains("already collector 'dallas'"), "{out}");

    // A second run must see a new acknowledgement, not the first one.
    let (ok, out) = site.run("collector-join.sh", &[tar]);
    assert!(ok, "{out}");
    site.script("bin/systemctl", "exit 0");
    let (ok, out) = site.run("collector-join.sh", &[tar]);
    assert!(!ok && out.contains("no batch was acknowledged"), "{out}");

    // With the gateway gone.
    drop(gateway);
    let (ok, out) = site.run("collector-join.sh", &["--check", tar]);
    assert!(!ok && out.contains("nothing answers"), "{out}");
}

#[test]
fn a_bundle_is_refused_before_anything_is_issued() {
    let cp = control_plane();
    for (args, why) in [
        (
            vec!["--gateway", "gw.example:9443", "dallas"],
            "literal IPv4",
        ),
        (
            vec!["--gateway", "203.0.113.10:443", "dallas"],
            "literal IPv4",
        ),
        (vec!["--gateway", "203.0.113.10:9443", "ssh"], "uses itself"),
        (vec!["--gateway", "203.0.113.10:9443", "../x"], "lowercase"),
        (
            vec![
                "--gateway",
                "203.0.113.10:9443",
                "--sensors",
                "ftp",
                "dallas",
            ],
            "missing or empty",
        ),
    ] {
        let (ok, out) = cp.run("collector-bundle.sh", &args);
        assert!(!ok && out.contains(why), "{args:?}: {out}");
    }
    cp.write(
        "etc/propolis/dns.env",
        "PROPOLIS_DNS_BIND=203.0.113.10:53\nDATABASE_URL=postgres://x\n",
    );
    let (ok, out) = cp.run(
        "collector-bundle.sh",
        &["--gateway", "203.0.113.10:9443", "dallas"],
    );
    assert!(!ok && out.contains("central secret"), "{out}");
    assert!(!cp.path("root/propolis-certs").exists());
}

#[test]
fn a_host_that_is_not_a_plain_collector_cannot_join() {
    let gateway = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = gateway.local_addr().unwrap().to_string();
    let cp = control_plane();
    assert!(
        cp.run("collector-bundle.sh", &["--gateway", &at, "dallas"])
            .0
    );
    let tar = cp.path("root/propolis-certs/dallas.tar");
    let tar = tar.to_str().unwrap();

    let single = Host::new("single", "198.51.100.20", "");
    assert!(
        single
            .run("collector-join.sh", &[tar])
            .1
            .contains("not set up as a collector")
    );

    let nat = Host::new("collector", "10.0.0.5", "");
    assert!(
        nat.run("collector-join.sh", &[tar])
            .1
            .contains("--public-ip")
    );
    let (ok, out) = nat.run("collector-join.sh", &["--public-ip", "198.51.100.9", tar]);
    assert!(ok, "{out}");
    assert!(
        nat.read("etc/propolis/ssh.env")
            .contains("WAN_MAP=10.0.0.5=198.51.100.9\n")
    );

    let daemon = Host::new("collector", "198.51.100.20", "");
    daemon.write("etc/propolis/propolis.env", "DATABASE_URL=x\n");
    assert!(
        daemon
            .run("collector-join.sh", &[tar])
            .1
            .contains("no database credential")
    );

    let other = Host::new("collector", "198.51.100.20", "");
    other.write("not-a-bundle", "x");
    let evil = other.path("evil.tar");
    assert!(
        Command::new("tar")
            .arg("-C")
            .arg(other.dir.path())
            .arg("-cf")
            .arg(&evil)
            .args(["--transform", "s,^,../,", "not-a-bundle"])
            .status()
            .unwrap()
            .success()
    );
    let (ok, out) = other.run("collector-join.sh", &[evil.to_str().unwrap()]);
    assert!(!ok && out.contains("not a collector bundle"), "{out}");
}
