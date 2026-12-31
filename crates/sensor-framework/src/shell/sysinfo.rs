//! What the machine says it is: `lscpu`, `lsblk`, `lsmod`, `sysctl`, `lsb_release`, `hostnamectl`
//! and `systemd-detect-virt`. Each reads the file the real program reads (`crate::host_files`,
//! `/proc/cpuinfo`), so no two of them disagree. Layouts are from knowledge of the 22.04 versions,
//! not captured [unverified].

use super::registry::Registry;
use super::{CommandResult, FakeShell, HandlerId, ShellFlavor};

/// Bytes read of any one of those files.
const FILE_MAX: u64 = 16 * 1024;

pub(super) fn register(r: &mut Registry) {
    let ubuntu = |shell: &FakeShell, _: &[&str]| shell.flavor == ShellFlavor::Bash;
    r.register_if("lscpu", ubuntu, HandlerId::Lscpu, FakeShell::cmd_lscpu);
    r.register_if("lsblk", ubuntu, HandlerId::Lsblk, FakeShell::cmd_lsblk);
    r.register_if("last", ubuntu, HandlerId::Last, FakeShell::cmd_last);
    r.register_if("lsmod", ubuntu, HandlerId::Lsmod, FakeShell::cmd_lsmod);
    r.register_if("sysctl", ubuntu, HandlerId::Sysctl, FakeShell::cmd_sysctl);
    r.register_if(
        "lsb_release",
        ubuntu,
        HandlerId::LsbRelease,
        FakeShell::cmd_lsb_release,
    );
    r.register_if(
        "hostnamectl",
        ubuntu,
        HandlerId::Hostnamectl,
        FakeShell::cmd_hostnamectl,
    );
    r.register_if(
        "systemd-detect-virt",
        ubuntu,
        HandlerId::DetectVirt,
        FakeShell::cmd_detect_virt,
    );
}

/// Where the programs above are, and `chown` and `chgrp`.
pub(super) const BINARIES: [(&str, u64); 10] = [
    ("/usr/bin/chown", 72_752),
    ("/usr/bin/chgrp", 68_656),
    ("/usr/bin/last", 47_504),
    ("/usr/bin/lscpu", 97_712),
    ("/usr/bin/lsblk", 142_800),
    ("/usr/bin/kmod", 174_424),
    ("/usr/sbin/sysctl", 27_056),
    ("/usr/bin/lsb_release", 3_661),
    ("/usr/bin/hostnamectl", 27_056),
    ("/usr/bin/systemd-detect-virt", 14_640),
];

impl FakeShell {
    fn host_text(&mut self, path: &str) -> String {
        String::from_utf8_lossy(&self.config_bytes(path, FILE_MAX)).into_owned()
    }

    fn cmd_lscpu(&mut self, _parts: &[&str]) -> CommandResult {
        let info = self.host_text("/proc/cpuinfo");
        let field = |name: &str| {
            info.lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(key, _)| key.trim() == name)
                .map_or("", |(_, value)| value.trim())
        };
        let cpus = info.lines().filter(|l| l.starts_with("processor")).count();
        let online = match cpus.saturating_sub(1) {
            0 => "0".to_string(),
            last => format!("0-{last}"),
        };
        let l3 = field("cache size")
            .trim_end_matches(" KB")
            .parse()
            .unwrap_or(0u64)
            / 1024;
        let rows = [
            ("Architecture:", crate::persona::ARCH.to_string()),
            ("  CPU op-mode(s):", "32-bit, 64-bit".to_string()),
            ("  Address sizes:", field("address sizes").to_string()),
            ("  Byte Order:", "Little Endian".to_string()),
            ("CPU(s):", cpus.to_string()),
            ("  On-line CPU(s) list:", online.clone()),
            ("Vendor ID:", field("vendor_id").to_string()),
            ("  Model name:", field("model name").to_string()),
            ("    CPU family:", field("cpu family").to_string()),
            ("    Model:", field("model").to_string()),
            ("    Thread(s) per core:", "1".to_string()),
            ("    Core(s) per socket:", field("cpu cores").to_string()),
            ("    Socket(s):", "1".to_string()),
            ("    Stepping:", field("stepping").to_string()),
            ("    BogoMIPS:", field("bogomips").to_string()),
            ("    Flags:", field("flags").to_string()),
            ("Virtualization features:", String::new()),
            ("  Hypervisor vendor:", "Xen".to_string()),
            ("  Virtualization type:", "full".to_string()),
            ("Caches (sum of all):", String::new()),
            ("  L1d:", "32 KiB (1 instance)".to_string()),
            ("  L1i:", "32 KiB (1 instance)".to_string()),
            ("  L2:", "256 KiB (1 instance)".to_string()),
            ("  L3:", format!("{l3} MiB (1 instance)")),
            ("NUMA:", String::new()),
            ("  NUMA node(s):", "1".to_string()),
            ("  NUMA node0 CPU(s):", online),
        ];
        let mut out = String::new();
        for (name, value) in rows {
            out.push_str(&format!("{name:<25}{value}\n"));
        }
        CommandResult::stdout(out)
    }

    /// The one disk of `/proc/partitions`, with the mount points of `/proc/mounts`.
    fn cmd_lsblk(&mut self, _parts: &[&str]) -> CommandResult {
        CommandResult::stdout(
            "NAME     MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\n\
             xvda     202:0    0   20G  0 disk \n\
             \u{251c}\u{2500}xvda1  202:1    0 19.9G  0 part /\n\
             \u{251c}\u{2500}xvda14 202:14   0    4M  0 part \n\
             \u{2514}\u{2500}xvda15 202:15   0  106M  0 part /boot/efi\n",
        )
    }

    /// `last`: this login and the boot, which is as far back as the file goes.
    fn cmd_last(&mut self, _parts: &[&str]) -> CommandResult {
        let boot = self.boot_time();
        let row = |user: &str, line: &str, host: &str, at: chrono::DateTime<chrono::Utc>, end| {
            let host: String = host.chars().take(16).collect();
            format!(
                "{user:<8} {line:<12} {host:<16} {}   still {end}\n",
                at.format("%a %b %e %H:%M")
            )
        };
        let mut out = String::new();
        if let Some((line, at, host)) = self.utmp_entry() {
            out.push_str(&row("root", line, &host, at, "logged in"));
        }
        let release = crate::persona::KERNEL_RELEASE;
        out.push_str(&row("reboot", "system boot", release, boot, "running"));
        out.push_str(&format!(
            "\nwtmp begins {}\n",
            boot.format("%a %b %e %H:%M:%S %Y")
        ));
        CommandResult::stdout(out)
    }

    fn cmd_lsmod(&mut self, _parts: &[&str]) -> CommandResult {
        let modules = self.host_text("/proc/modules");
        let mut out = String::from("Module                  Size  Used by\n");
        for line in modules.lines() {
            let mut words = line.split(' ');
            let mut next = || words.next().unwrap_or("");
            let (name, size, used, by) = (next(), next(), next(), next());
            let by = by.trim_end_matches(',').trim_start_matches('-');
            let row = format!("{name:<19} {size:>8}  {used} {by}");
            out.push_str(row.trim_end());
            out.push('\n');
        }
        CommandResult::stdout(out)
    }

    /// `sysctl [-n] [-w] NAME[=VALUE]...`, `-a` and `-p`, on the files under `/proc/sys`.
    fn cmd_sysctl(&mut self, parts: &[&str]) -> CommandResult {
        let args = parts.get(1..).unwrap_or(&[]);
        let has = |flag: char| {
            args.iter()
                .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(flag))
        };
        let (bare, quiet) = (has('n'), has('q'));
        if has('p') || args.contains(&"--system") {
            // Every setting in the shipped files is commented out.
            return CommandResult::silent(0);
        }
        let mut names: Vec<String> = Vec::new();
        if has('a') || has('A') {
            let mut dirs = vec!["/proc/sys".to_string()];
            while let Some(dir) = dirs.pop() {
                for name in self.fs.list_dir(&dir).unwrap_or_default() {
                    let path = format!("{dir}/{name}");
                    if self.fs.is_dir(&path) {
                        dirs.push(path);
                    } else if name != "drop_caches" {
                        let key = path.trim_start_matches("/proc/sys/").replace('/', ".");
                        names.push(key);
                    }
                }
            }
            names.sort_unstable();
        }
        names.extend(
            args.iter()
                .filter(|a| !a.starts_with('-'))
                .map(|a| (*a).to_string()),
        );
        let mut result = CommandResult::silent(0);
        for name in names {
            let (key, value) = match name.split_once('=') {
                Some((key, value)) => (key.trim(), Some(value.trim())),
                None => (name.as_str(), None),
            };
            let file = format!("/proc/sys/{}", key.replace('.', "/"));
            let path = self.resolve_logical(&file);
            let refusal =
                |status, why: &str| CommandResult::stderr(status, format!("sysctl: {why}\n"));
            let one = if self.fs.stat(&path, true).is_none() {
                refusal(
                    255,
                    &format!("cannot stat {file}: No such file or directory"),
                )
            } else {
                let written = match value {
                    Some(value) => self
                        .traced_write_file(&path, format!("{value}\n").as_bytes())
                        .is_ok(),
                    None => true,
                };
                if written {
                    let text = self.host_text(&path);
                    let text = text.trim_end();
                    match (quiet, bare) {
                        (true, _) => CommandResult::silent(0),
                        (_, true) => CommandResult::stdout(format!("{text}\n")),
                        _ => CommandResult::stdout(format!("{key} = {text}\n")),
                    }
                } else {
                    refusal(255, &format!("permission denied on key \"{key}\""))
                }
            };
            result.status = result.status.max(one.status);
            if !self.append_paid(&mut result, one) {
                return super::texttools::stopped();
            }
        }
        result
    }

    /// `lsb_release [-idrcas]`.
    fn cmd_lsb_release(&mut self, parts: &[&str]) -> CommandResult {
        let flags: String = parts
            .iter()
            .skip(1)
            .flat_map(|a| {
                match *a {
                    "--all" => "a",
                    "--id" => "i",
                    "--description" => "d",
                    "--release" => "r",
                    "--codename" => "c",
                    "--short" => "s",
                    other => other.trim_start_matches('-'),
                }
                .chars()
            })
            .collect();
        let short = flags.contains('s');
        let file = self.host_text("/etc/lsb-release");
        let field = |name: &str| {
            file.lines()
                .filter_map(|l| l.split_once('='))
                .find(|(key, _)| *key == name)
                .map_or("n/a", |(_, value)| value.trim_matches('"'))
        };
        let mut out = String::new();
        for (flag, label, name) in [
            ('i', "Distributor ID", "DISTRIB_ID"),
            ('d', "Description", "DISTRIB_DESCRIPTION"),
            ('r', "Release", "DISTRIB_RELEASE"),
            ('c', "Codename", "DISTRIB_CODENAME"),
        ] {
            if !flags.contains(flag) && !flags.contains('a') {
                continue;
            }
            match short {
                true => out.push_str(&format!("{}\n", field(name))),
                false => out.push_str(&format!("{label}:\t{}\n", field(name))),
            }
        }
        let mut result = CommandResult::silent(0);
        if flags.contains('a') || flags.trim_matches('s').is_empty() {
            result = CommandResult::stderr(0, "No LSB modules are available.\n");
        }
        result.append(CommandResult::stdout(out));
        result
    }

    fn cmd_hostnamectl(&mut self, parts: &[&str]) -> CommandResult {
        if let Some(verb) = parts
            .get(1)
            .filter(|a| !a.starts_with('-') && **a != "status")
        {
            // `set-hostname` succeeds without a word.
            return match *verb {
                "set-hostname" | "hostname" => CommandResult::silent(0),
                verb => CommandResult::stderr(1, format!("Unknown command verb {verb}.\n")),
            };
        }
        let machine = self.host_text("/etc/machine-id");
        let boot = self
            .host_text("/proc/sys/kernel/random/boot_id")
            .replace('-', "");
        CommandResult::stdout(format!(
            " Static hostname: {}\n       Icon name: computer-vm\n         Chassis: vm\n      Machine ID: {}\n         Boot ID: {}\n  Virtualization: xen\nOperating System: {}\n          Kernel: Linux {}\n    Architecture: x86-64\n Hardware Vendor: Xen\n  Hardware Model: HVM domU\n",
            self.hostname,
            machine.trim_end(),
            boot.trim_end(),
            crate::persona::OS_PRETTY,
            crate::persona::KERNEL_RELEASE,
        ))
    }

    /// No container (`-c`), a Xen guest otherwise.
    fn cmd_detect_virt(&mut self, parts: &[&str]) -> CommandResult {
        let container = parts.iter().any(|a| matches!(*a, "-c" | "--container"));
        let quiet = parts.iter().any(|a| matches!(*a, "-q" | "--quiet"));
        let mut result = match quiet {
            true => CommandResult::silent(0),
            false => CommandResult::stdout(if container { "none\n" } else { "xen\n" }),
        };
        result.status = u8::from(container);
        result
    }
}
