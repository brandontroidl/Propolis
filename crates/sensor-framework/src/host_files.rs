//! The ordinary files a script reads to decide what it has landed on: `/proc/sys`, the DMI strings,
//! `/etc/debian_version` and the rest of a stock Ubuntu 22.04 `/etc`. All of them describe the host
//! the persona is: an EC2 instance under Xen, one vCPU, its disk on `xvda`.
//!
//! Composed from knowledge of the release and of such instances, not captured [unverified]; long
//! package files are cut to the lines that matter.

use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use crate::persona;
use crate::portal_files::Entry;

const ROOT: (u32, u32) = (0, 0);

/// `len` lowercase hex digits (at most 64) for one of the host's identifiers: the same on every
/// read, in every sensor and after a restart, and different on every machine Propolis runs on, so
/// that two sites cannot be matched by them. They are a digest of the machine's own id, which
/// they do not reveal.
fn hex(purpose: &str, len: usize) -> String {
    let digits: String = digest(purpose).iter().map(|b| format!("{b:02x}")).collect();
    digits.chars().take(len).collect()
}

fn digest(purpose: &str) -> [u8; 32] {
    static MACHINE: OnceLock<String> = OnceLock::new();
    let machine = MACHINE.get_or_init(|| {
        std::fs::read_to_string("/etc/machine-id").unwrap_or_else(|_| persona::hostname())
    });
    let mut h = Sha256::new();
    h.update("propolis shell identifiers");
    h.update(machine.trim());
    h.update([0]);
    h.update(purpose);
    h.finalize().into()
}

/// `hex` digits as a version 4 UUID.
pub(crate) fn uuid(hex: &str) -> String {
    let part = |from: usize, to: usize| hex.get(from..to).unwrap_or("0");
    format!(
        "{}-{}-4{}-a{}-{}",
        part(0, 8),
        part(8, 12),
        part(13, 16),
        part(17, 20),
        part(20, 32)
    )
}

/// `/etc/ssh`'s host key pair, as `(path, text, permissions)`, in OpenSSH's own formats. `public` is
/// the key blob the SSH port presents. The private file is well formed and holds a secret made up
/// here that goes with no public key: the sensor's own is never put where a shell can read it.
pub(crate) fn ssh_host_key(public: Option<&[u8]>) -> [(&'static str, String, u32); 2] {
    fn string(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    const TYPE: &[u8] = b"ssh-ed25519";
    let public = public.map_or_else(
        || {
            let mut blob = Vec::new();
            string(&mut blob, TYPE);
            string(&mut blob, &digest("host-key-public"));
            blob
        },
        <[u8]>::to_vec,
    );
    let key = public.last_chunk::<32>().copied().unwrap_or_default();
    let comment = format!("root@{}", persona::hostname());
    let check = digest("host-key-check");
    // The private section: a check number twice, the key, its comment, and padding to 8 bytes.
    let mut section = Vec::new();
    for _ in 0..2 {
        section.extend(check.iter().take(4));
    }
    string(&mut section, TYPE);
    string(&mut section, &key);
    string(&mut section, &[digest("host-key-secret"), key].concat());
    string(&mut section, comment.as_bytes());
    section.extend((1..=7u8).take((8 - section.len() % 8) % 8));
    let mut file = b"openssh-key-v1\0".to_vec();
    for word in [&b"none"[..], b"none", b""] {
        string(&mut file, word);
    }
    file.extend_from_slice(&1u32.to_be_bytes());
    string(&mut file, &public);
    string(&mut file, &section);
    let label = |end| format!("-----{end} OPENSSH PRIVATE KEY-----\n");
    let mut text = label("BEGIN");
    for line in crate::canary::base64(&file).as_bytes().chunks(70) {
        text.extend(line.iter().map(|b| char::from(*b)));
        text.push('\n');
    }
    text.push_str(&label("END"));
    let public = crate::canary::base64(&public);
    [
        ("/etc/ssh/ssh_host_ed25519_key", text, 0o600),
        (
            "/etc/ssh/ssh_host_ed25519_key.pub",
            format!("ssh-ed25519 {public} {comment}\n"),
            0o644,
        ),
    ]
}

/// The files whose text is made: the persona's names, and the identifiers.
pub(crate) fn made() -> Vec<(&'static str, String, u32)> {
    let version = persona::KERNEL_BUILD;
    vec![
        (
            "/proc/sys/kernel/osrelease",
            format!("{}\n", persona::KERNEL_RELEASE),
            0o444,
        ),
        ("/proc/sys/kernel/version", format!("{version}\n"), 0o444),
        (
            "/proc/sys/kernel/hostname",
            format!("{}\n", persona::hostname()),
            0o644,
        ),
        (
            "/proc/sys/kernel/random/boot_id",
            format!("{}\n", uuid(&hex("boot-id", 32))),
            0o444,
        ),
        (
            "/proc/cmdline",
            format!(
                "BOOT_IMAGE=/boot/vmlinuz-{} root=PARTUUID={} ro console=tty1 console=ttyS0 nvme_core.io_timeout=4294967295 panic=-1\n",
                persona::KERNEL_RELEASE,
                uuid(&hex("partuuid", 32))
            ),
            0o444,
        ),
        (
            "/etc/machine-id",
            format!("{}\n", hex("machine-id", 32)),
            0o444,
        ),
        (
            "/sys/devices/virtual/dmi/id/product_uuid",
            format!("ec2{}\n", uuid(&hex("instance", 32)).get(3..).unwrap_or("")),
            0o400,
        ),
        (
            "/sys/hypervisor/uuid",
            format!("ec2{}\n", uuid(&hex("instance", 32)).get(3..).unwrap_or("")),
            0o444,
        ),
        (
            "/etc/lsb-release",
            format!(
                "DISTRIB_ID={}\nDISTRIB_RELEASE={}\nDISTRIB_CODENAME=jammy\nDISTRIB_DESCRIPTION=\"{}\"\n",
                persona::OS_NAME,
                persona::OS_VERSION_ID,
                persona::OS_PRETTY
            ),
            0o644,
        ),
        (
            "/etc/issue",
            format!("{} \\n \\l\n\n", persona::OS_PRETTY),
            0o644,
        ),
        ("/etc/issue.net", format!("{}\n", persona::OS_PRETTY), 0o644),
    ]
}

/// `(path, target)`.
pub(crate) const LINKS: &[(&str, &str)] = &[
    ("/sys/class/dmi/id", "../../devices/virtual/dmi/id"),
    ("/sys/class/net/eth0", "../../devices/vif-0/net/eth0"),
    ("/sys/class/net/lo", "../../devices/virtual/net/lo"),
    ("/sys/block/xvda", "../devices/vbd-768/block/xvda"),
    ("/etc/localtime", "/usr/share/zoneinfo/Etc/UTC"),
    ("/proc/self/net", "../net"),
];

pub(crate) const FILES: &[Entry] = &[
    ("/proc/sys/", "", 0o555, ROOT),
    ("/proc/sys/kernel/ostype", "Linux\n", 0o444, ROOT),
    ("/proc/sys/kernel/domainname", "(none)\n", 0o644, ROOT),
    ("/proc/sys/kernel/pid_max", "4194304\n", 0o644, ROOT),
    ("/proc/sys/kernel/threads-max", "31217\n", 0o644, ROOT),
    ("/proc/sys/kernel/randomize_va_space", "2\n", 0o644, ROOT),
    ("/proc/sys/kernel/dmesg_restrict", "1\n", 0o644, ROOT),
    ("/proc/sys/kernel/kptr_restrict", "1\n", 0o644, ROOT),
    ("/proc/sys/kernel/panic", "-1\n", 0o644, ROOT),
    ("/proc/sys/kernel/core_pattern", "core\n", 0o644, ROOT),
    ("/proc/sys/kernel/modules_disabled", "0\n", 0o644, ROOT),
    ("/proc/sys/kernel/nmi_watchdog", "0\n", 0o644, ROOT),
    (
        "/proc/sys/kernel/unprivileged_bpf_disabled",
        "2\n",
        0o644,
        ROOT,
    ),
    (
        "/proc/sys/kernel/random/entropy_avail",
        "256\n",
        0o444,
        ROOT,
    ),
    ("/proc/sys/kernel/random/poolsize", "256\n", 0o444, ROOT),
    ("/proc/sys/kernel/yama/ptrace_scope", "1\n", 0o644, ROOT),
    ("/proc/sys/vm/drop_caches", "0\n", 0o200, ROOT),
    ("/proc/sys/vm/nr_hugepages", "0\n", 0o644, ROOT),
    ("/proc/sys/vm/overcommit_memory", "0\n", 0o644, ROOT),
    ("/proc/sys/vm/swappiness", "60\n", 0o644, ROOT),
    ("/proc/sys/vm/max_map_count", "65530\n", 0o644, ROOT),
    (
        "/proc/sys/fs/file-max",
        "9223372036854775807\n",
        0o644,
        ROOT,
    ),
    ("/proc/sys/fs/nr_open", "1048576\n", 0o644, ROOT),
    ("/proc/sys/net/core/somaxconn", "4096\n", 0o644, ROOT),
    ("/proc/sys/net/ipv4/ip_forward", "0\n", 0o644, ROOT),
    ("/proc/sys/net/ipv4/tcp_syncookies", "1\n", 0o644, ROOT),
    (
        "/proc/sys/net/ipv4/icmp_echo_ignore_all",
        "0\n",
        0o644,
        ROOT,
    ),
    (
        "/proc/sys/net/ipv4/ip_local_port_range",
        "32768\t60999\n",
        0o644,
        ROOT,
    ),
    (
        "/proc/sys/net/ipv6/conf/all/disable_ipv6",
        "0\n",
        0o644,
        ROOT,
    ),
    ("/proc/filesystems", FILESYSTEMS, 0o444, ROOT),
    ("/proc/modules", MODULES, 0o444, ROOT),
    ("/proc/partitions", PARTITIONS, 0o444, ROOT),
    (
        "/proc/swaps",
        "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
        0o444,
        ROOT,
    ),
    ("/proc/devices", DEVICES, 0o444, ROOT),
    (
        "/sys/devices/virtual/dmi/id/sys_vendor",
        "Xen\n",
        0o444,
        ROOT,
    ),
    (
        "/sys/devices/virtual/dmi/id/product_name",
        "HVM domU\n",
        0o444,
        ROOT,
    ),
    (
        "/sys/devices/virtual/dmi/id/product_version",
        "4.11.amazon\n",
        0o444,
        ROOT,
    ),
    (
        "/sys/devices/virtual/dmi/id/bios_vendor",
        "Xen\n",
        0o444,
        ROOT,
    ),
    (
        "/sys/devices/virtual/dmi/id/bios_version",
        "4.11.amazon\n",
        0o444,
        ROOT,
    ),
    (
        "/sys/devices/virtual/dmi/id/bios_date",
        "08/24/2006\n",
        0o444,
        ROOT,
    ),
    (
        "/sys/devices/virtual/dmi/id/chassis_vendor",
        "Xen\n",
        0o444,
        ROOT,
    ),
    (
        "/sys/devices/virtual/dmi/id/chassis_type",
        "1\n",
        0o444,
        ROOT,
    ),
    ("/sys/hypervisor/type", "xen\n", 0o444, ROOT),
    ("/sys/hypervisor/version/major", "4\n", 0o444, ROOT),
    ("/sys/hypervisor/version/minor", "11\n", 0o444, ROOT),
    ("/sys/hypervisor/version/extra", ".amazon\n", 0o444, ROOT),
    (
        "/sys/devices/vif-0/net/eth0/address",
        "06:4b:9c:1e:a2:7d\n",
        0o444,
        ROOT,
    ),
    ("/sys/devices/vif-0/net/eth0/mtu", "1500\n", 0o644, ROOT),
    ("/sys/devices/vif-0/net/eth0/operstate", "up\n", 0o444, ROOT),
    (
        "/sys/devices/virtual/net/lo/address",
        "00:00:00:00:00:00\n",
        0o444,
        ROOT,
    ),
    ("/sys/devices/virtual/net/lo/mtu", "65536\n", 0o644, ROOT),
    (
        "/sys/devices/virtual/net/lo/operstate",
        "unknown\n",
        0o444,
        ROOT,
    ),
    (
        "/sys/devices/vbd-768/block/xvda/size",
        "41943040\n",
        0o444,
        ROOT,
    ),
    (
        "/sys/devices/vbd-768/block/xvda/removable",
        "0\n",
        0o444,
        ROOT,
    ),
    ("/etc/debian_version", "bookworm/sid\n", 0o644, ROOT),
    ("/etc/timezone", "Etc/UTC\n", 0o644, ROOT),
    (
        "/etc/environment",
        "PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin\"\n",
        0o644,
        ROOT,
    ),
    (
        "/etc/fstab",
        "LABEL=cloudimg-rootfs\t/\t ext4\tdiscard,errors=remount-ro\t0 1\nLABEL=UEFI\t/boot/efi\tvfat\tumask=0077\t0 1\n",
        0o644,
        ROOT,
    ),
    (
        "/etc/shells",
        "# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n/usr/bin/sh\n/bin/dash\n/usr/bin/dash\n/usr/bin/tmux\n/usr/bin/screen\n",
        0o644,
        ROOT,
    ),
    ("/etc/profile", PROFILE, 0o644, ROOT),
    ("/etc/profile.d/", "", 0o755, ROOT),
    ("/etc/bash.bashrc", BASHRC, 0o644, ROOT),
    ("/etc/sudoers", SUDOERS, 0o440, ROOT),
    (
        "/etc/sudoers.d/90-cloud-init-users",
        "# Created by cloud-init v. 23.4.4-0ubuntu0~22.04.1\n\n# User rules for ubuntu\nubuntu ALL=(ALL) NOPASSWD:ALL\n",
        0o440,
        ROOT,
    ),
    ("/etc/login.defs", LOGIN_DEFS, 0o644, ROOT),
    (
        "/etc/ld.so.conf",
        "include /etc/ld.so.conf.d/*.conf\n\n",
        0o644,
        ROOT,
    ),
    (
        "/etc/ld.so.conf.d/x86_64-linux-gnu.conf",
        "# Multiarch support\n/usr/local/lib/x86_64-linux-gnu\n/lib/x86_64-linux-gnu\n/usr/lib/x86_64-linux-gnu\n",
        0o644,
        ROOT,
    ),
    ("/etc/nsswitch.conf", NSSWITCH, 0o644, ROOT),
    (
        "/etc/host.conf",
        "# The \"order\" line is only used by old versions of the C library.\norder hosts,bind\nmulti on\n",
        0o644,
        ROOT,
    ),
    (
        "/etc/modules",
        "# /etc/modules: kernel modules to load at boot time.\n#\n# This file contains the names of kernel modules that should be loaded\n# at boot time, one per line. Lines beginning with \"#\" are ignored.\n\n",
        0o644,
        ROOT,
    ),
    ("/etc/sysctl.conf", SYSCTL, 0o644, ROOT),
    ("/etc/sysctl.d/", "", 0o755, ROOT),
    ("/etc/init.d/", "", 0o755, ROOT),
    ("/etc/apt/apt.conf.d/", "", 0o755, ROOT),
    ("/etc/apt/sources.list", SOURCES, 0o644, ROOT),
    ("/etc/ssh/sshd_config", SSHD_CONFIG, 0o644, ROOT),
    ("/etc/ssh/ssh_config", SSH_CONFIG, 0o644, ROOT),
    ("/etc/ssh/sshd_config.d/", "", 0o755, ROOT),
    ("/etc/ssh/ssh_config.d/", "", 0o755, ROOT),
    ("/etc/pam.d/sshd", PAM_SSHD, 0o644, ROOT),
];

const FILESYSTEMS: &str = "nodev\tsysfs\nnodev\ttmpfs\nnodev\tbdev\nnodev\tproc\nnodev\tcgroup\nnodev\tcgroup2\nnodev\tcpuset\nnodev\tdevtmpfs\nnodev\tconfigfs\nnodev\tdebugfs\nnodev\ttracefs\nnodev\tsecurityfs\nnodev\tsockfs\nnodev\tbpf\nnodev\tpipefs\nnodev\tramfs\nnodev\thugetlbfs\nnodev\tdevpts\n\text3\n\text2\n\text4\n\tsquashfs\n\tvfat\nnodev\tecryptfs\n\tfuseblk\nnodev\tfuse\nnodev\tfusectl\nnodev\tmqueue\nnodev\tpstore\n\tbtrfs\nnodev\tautofs\n";

const MODULES: &str = "nls_iso8859_1 16384 1 - Live 0xffffffffc0a3e000
dm_multipath 40960 0 - Live 0xffffffffc0a2f000
scsi_dh_rdac 20480 0 - Live 0xffffffffc0a26000
scsi_dh_emc 16384 0 - Live 0xffffffffc0a1e000
scsi_dh_alua 20480 0 - Live 0xffffffffc0a14000
input_leds 16384 0 - Live 0xffffffffc09f4000
serio_raw 20480 0 - Live 0xffffffffc09ea000
sch_fq_codel 20480 2 - Live 0xffffffffc09d8000
msr 16384 0 - Live 0xffffffffc09cf000
efi_pstore 16384 0 - Live 0xffffffffc09c7000
ip_tables 32768 0 - Live 0xffffffffc09b9000
x_tables 53248 1 ip_tables, Live 0xffffffffc09a6000
autofs4 49152 2 - Live 0xffffffffc0995000
crct10dif_pclmul 16384 1 - Live 0xffffffffc0581000
crc32_pclmul 16384 0 - Live 0xffffffffc0579000
ghash_clmulni_intel 16384 0 - Live 0xffffffffc0571000
aesni_intel 376832 0 - Live 0xffffffffc0510000
crypto_simd 16384 1 aesni_intel, Live 0xffffffffc0505000
cryptd 24576 2 ghash_clmulni_intel,crypto_simd, Live 0xffffffffc04fa000
psmouse 176128 0 - Live 0xffffffffc04c8000
floppy 118784 0 - Live 0xffffffffc04a4000
";

/// The 20 GiB disk `df` and `/proc/mounts` describe.
const PARTITIONS: &str = "major minor  #blocks  name

 202        0   20971520 xvda
 202        1   20857839 xvda1
 202       14       4096 xvda14
 202       15     108544 xvda15
";

const DEVICES: &str = "Character devices:
  1 mem
  4 /dev/vc/0
  4 tty
  4 ttyS
  5 /dev/tty
  5 /dev/console
  5 /dev/ptmx
  7 vcs
 10 misc
 13 input
 29 fb
128 ptm
136 pts
180 usb
189 usb_device
204 ttyMAX
229 hvc

Block devices:
  2 fd
  7 loop
  8 sd
  9 md
 65 sd
202 xvd
253 device-mapper
254 mdp
259 blkext
";

const PROFILE: &str = r#"# /etc/profile: system-wide .profile file for the Bourne shell (sh(1))
# and Bourne compatible shells (bash(1), ksh(1), ash(1), ...).

if [ "${PS1-}" ]; then
  if [ "${BASH-}" ] && [ "$BASH" != "/bin/sh" ]; then
    # The file bash.bashrc already sets the default PS1.
    # PS1='\h:\w\$ '
    if [ -f /etc/bash.bashrc ]; then
      . /etc/bash.bashrc
    fi
  else
    if [ "$(id -u)" -eq 0 ]; then
      PS1='# '
    else
      PS1='$ '
    fi
  fi
fi

if [ -d /etc/profile.d ]; then
  for i in /etc/profile.d/*.sh; do
    if [ -r $i ]; then
      . $i
    fi
  done
  unset i
fi
"#;

const BASHRC: &str = r#"# System-wide .bashrc file for interactive bash(1) shells.

# To enable the settings / commands in this file for login shells as well,
# this file has to be sourced in /etc/profile.

# If not running interactively, don't do anything
[ -z "$PS1" ] && return

# check the window size after each command and, if necessary,
# update the values of LINES and COLUMNS.
shopt -s checkwinsize

# set variable identifying the chroot you work in (used in the prompt below)
if [ -z "${debian_chroot:-}" ] && [ -r /etc/debian_chroot ]; then
    debian_chroot=$(cat /etc/debian_chroot)
fi
"#;

const SUDOERS: &str = "#
# This file MUST be edited with the 'visudo' command as root.
#
Defaults\tenv_reset
Defaults\tmail_badpass
Defaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin\"
Defaults\tuse_pty

# User privilege specification
root\tALL=(ALL:ALL) ALL

# Members of the admin group may gain root privileges
%admin ALL=(ALL) ALL

# Allow members of group sudo to execute any command
%sudo\tALL=(ALL:ALL) ALL

# See sudoers(5) for more information on \"@include\" directives:

@includedir /etc/sudoers.d
";

const LOGIN_DEFS: &str = "MAIL_DIR        /var/mail
FAILLOG_ENAB\t\tyes
LOG_UNKFAIL_ENAB\tno
LOG_OK_LOGINS\t\tno
SYSLOG_SU_ENAB\t\tyes
SYSLOG_SG_ENAB\t\tyes
FTMP_FILE\t/var/log/btmp
SU_NAME\t\tsu
HUSHLOGIN_FILE\t.hushlogin
ENV_SUPATH\tPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV_PATH\tPATH=/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games
TTYGROUP\ttty
TTYPERM\t\t0600
UMASK\t\t022
PASS_MAX_DAYS\t99999
PASS_MIN_DAYS\t0
PASS_WARN_AGE\t7
UID_MIN\t\t\t 1000
UID_MAX\t\t\t60000
GID_MIN\t\t\t 1000
GID_MAX\t\t\t60000
LOGIN_RETRIES\t\t5
LOGIN_TIMEOUT\t\t60
CHFN_RESTRICT\t\trwh
DEFAULT_HOME\tyes
USERGROUPS_ENAB yes
ENCRYPT_METHOD SHA512
";

const NSSWITCH: &str = "# /etc/nsswitch.conf
#
# Example configuration of GNU Name Service Switch functionality.

passwd:         files systemd
group:          files systemd
shadow:         files
gshadow:        files

hosts:          files dns
networks:       files

protocols:      db files
services:       db files
ethers:         db files
rpc:            db files

netgroup:       nis
";

const SYSCTL: &str = "#
# /etc/sysctl.conf - Configuration file for setting system variables
# See /etc/sysctl.d/ for additional system variables.
# See sysctl.conf (5) for information.
#

#kernel.domainname = example.com

# Uncomment the next line to enable packet forwarding for IPv4
#net.ipv4.ip_forward=1
";

const SOURCES: &str = "deb http://us-east-1.ec2.archive.ubuntu.com/ubuntu/ jammy main restricted
deb http://us-east-1.ec2.archive.ubuntu.com/ubuntu/ jammy-updates main restricted
deb http://us-east-1.ec2.archive.ubuntu.com/ubuntu/ jammy universe
deb http://us-east-1.ec2.archive.ubuntu.com/ubuntu/ jammy-updates universe
deb http://us-east-1.ec2.archive.ubuntu.com/ubuntu/ jammy multiverse
deb http://us-east-1.ec2.archive.ubuntu.com/ubuntu/ jammy-updates multiverse
deb http://security.ubuntu.com/ubuntu jammy-security main restricted
deb http://security.ubuntu.com/ubuntu jammy-security universe
deb http://security.ubuntu.com/ubuntu jammy-security multiverse
";

/// Root logs in with a password here, so the file says that it may.
const SSHD_CONFIG: &str = "
# This is the sshd server system-wide configuration file.  See
# sshd_config(5) for more information.

Include /etc/ssh/sshd_config.d/*.conf

#Port 22
#AddressFamily any
#ListenAddress 0.0.0.0
#ListenAddress ::

HostKey /etc/ssh/ssh_host_ed25519_key

#LogLevel INFO

#LoginGraceTime 2m
PermitRootLogin yes
#StrictModes yes
#MaxAuthTries 6

#PubkeyAuthentication yes
#AuthorizedKeysFile\t.ssh/authorized_keys .ssh/authorized_keys2

PasswordAuthentication yes
#PermitEmptyPasswords no

KbdInteractiveAuthentication no

UsePAM yes

X11Forwarding yes
PrintMotd no

# Allow client to pass locale environment variables
AcceptEnv LANG LC_*

# override default of no subsystems
Subsystem\tsftp\t/usr/lib/openssh/sftp-server
";

const SSH_CONFIG: &str = "
# This is the ssh client system-wide configuration file.  See
# ssh_config(5) for more information.

Include /etc/ssh/ssh_config.d/*.conf

Host *
    SendEnv LANG LC_*
    HashKnownHosts yes
    GSSAPIAuthentication yes
";

const PAM_SSHD: &str = "# PAM configuration for the Secure Shell service

@include common-auth
account    required     pam_nologin.so
@include common-account
session    required     pam_loginuid.so
session    optional     pam_keyinit.so force revoke
@include common-session
session    optional     pam_motd.so  motd=/run/motd.dynamic
session    optional     pam_motd.so noupdate
session    required     pam_limits.so
session    required     pam_env.so
@include common-password
";
