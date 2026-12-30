//! A script that asks what machine this is gets one answer, whichever way it asks.

use crate::fakefs::FakeFs;
use crate::persona;
use crate::shell::{EmitContext, FakeShell};

fn shell() -> FakeShell {
    FakeShell::new(
        FakeFs::new(),
        EmitContext {
            source_ip: "203.0.113.79".parse().unwrap(),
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
fn the_files_a_fingerprint_reads_are_there() {
    let mut sh = shell();
    for path in [
        "/proc/sys/kernel/osrelease",
        "/proc/sys/kernel/hostname",
        "/proc/sys/kernel/random/boot_id",
        "/proc/sys/kernel/random/uuid",
        "/proc/cmdline",
        "/proc/modules",
        "/proc/partitions",
        "/proc/stat",
        "/proc/1/cgroup",
        "/proc/self/cgroup",
        "/proc/self/comm",
        "/sys/class/dmi/id/product_name",
        "/sys/class/net/eth0/address",
        "/etc/debian_version",
        "/etc/machine-id",
        "/etc/issue",
        "/etc/ssh/sshd_config",
        "/var/log/auth.log",
        "/var/log/syslog",
    ] {
        let text = out(&mut sh, &format!("cat {path}"));
        assert!(
            !text.is_empty() && !text.contains("No such file"),
            "{path}: {text}"
        );
    }
}

#[test]
fn the_ways_to_ask_agree() {
    let mut sh = shell();
    let release = format!("{}\n", persona::KERNEL_RELEASE);
    for ask in [
        "uname -r",
        "cat /proc/sys/kernel/osrelease",
        "sysctl -n kernel.osrelease",
    ] {
        assert_eq!(out(&mut sh, ask), release, "{ask}");
    }
    assert_eq!(
        out(&mut sh, "hostname"),
        out(&mut sh, "cat /proc/sys/kernel/hostname")
    );
    assert!(
        out(&mut sh, "ip link show eth0")
            .contains(out(&mut sh, "cat /sys/class/net/eth0/address").trim_end())
    );
    let model = out(&mut sh, "grep -m1 'model name' /proc/cpuinfo");
    let model = model.split_once(": ").unwrap().1;
    assert!(out(&mut sh, "lscpu").contains(model));
    assert_eq!(out(&mut sh, "systemd-detect-virt"), "xen\n");
    assert_eq!(out(&mut sh, "cat /sys/hypervisor/type"), "xen\n");
    assert_eq!(out(&mut sh, "lsb_release -cs"), "jammy\n");
    let machine = out(&mut sh, "cat /etc/machine-id");
    assert_eq!(machine.len(), 33);
    assert!(out(&mut sh, "hostnamectl").contains(machine.trim_end()));
    // The machine's own id is not what is shown.
    assert_ne!(
        std::fs::read_to_string("/etc/machine-id").unwrap_or_default(),
        machine
    );
    // Read twice, a random one differs and a fixed one does not.
    let read = "cat /proc/sys/kernel/random/boot_id";
    assert_eq!(out(&mut sh, read), out(&mut sh, read));
    let read = "cat /proc/sys/kernel/random/uuid";
    assert_ne!(out(&mut sh, read), out(&mut sh, read));
}

#[test]
fn sysctl_writes_what_it_then_reads() {
    let mut sh = shell();
    // What a miner sets before it starts.
    assert_eq!(
        out(&mut sh, "sysctl -w vm.nr_hugepages=128"),
        "vm.nr_hugepages = 128\n"
    );
    assert_eq!(out(&mut sh, "cat /proc/sys/vm/nr_hugepages"), "128\n");
    assert_eq!(
        out(&mut sh, "sysctl no.such"),
        "sysctl: cannot stat /proc/sys/no/such: No such file or directory\n"
    );
    out(&mut sh, "su nobody -s /bin/bash");
    assert_eq!(
        out(&mut sh, "sysctl -w vm.swappiness=1"),
        "sysctl: permission denied on key \"vm.swappiness\"\n"
    );
}

#[test]
fn the_login_is_in_the_logs_it_would_be_in() {
    let mut sh = shell();
    let auth = out(&mut sh, "cat /var/log/auth.log");
    assert!(
        auth.contains("Accepted password for root from 203.0.113.79 port "),
        "{auth}"
    );
    let last = out(&mut sh, "last");
    assert!(
        last.starts_with("root     pts/0        203.0.113.79 "),
        "{last}"
    );
    assert!(
        last.contains("still logged in\nreboot   system boot  5.15.0-91-generi "),
        "{last}"
    );
}
