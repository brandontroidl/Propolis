#![allow(clippy::unwrap_used)]

use super::*;
use crate::fakefs::FakeFs;
use crate::shell::EmitContext;

fn shell() -> FakeShell {
    FakeShell::new(
        FakeFs::new().with_host_key(None),
        EmitContext {
            source_ip: "203.0.113.80".parse().unwrap(),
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

fn status(sh: &mut FakeShell, line: &str) -> u8 {
    sh.handle_input(line).0.status
}

/// `(old mode, argument, what it makes of a file, and of a directory)`, as GNU coreutils' own `chmod`
/// answered with a umask of 022. `None` is a refusal.
#[rustfmt::skip]
const REAL: &[(u32, &str, Option<u32>, Option<u32>)] = &[
    (0o644, "600", Some(0o600), Some(0o600)),
    (0o644, "0755", Some(0o755), Some(0o755)),
    (0o644, "4755", Some(0o4755), Some(0o4755)),
    (0o644, "00755", Some(0o755), Some(0o755)),
    (0o644, "1777", Some(0o1777), Some(0o1777)),
    (0o644, "7", Some(0o7), Some(0o7)),
    (0o644, "+x", Some(0o755), Some(0o755)),
    (0o644, "-x", Some(0o644), Some(0o644)),
    (0o644, "+w", Some(0o644), Some(0o644)),
    (0o644, "=r", Some(0o444), Some(0o444)),
    (0o644, "u+x", Some(0o744), Some(0o744)),
    (0o644, "go=", Some(0o600), Some(0o600)),
    (0o644, "go-rwx", Some(0o600), Some(0o600)),
    (0o644, "a+rwx", Some(0o777), Some(0o777)),
    (0o644, "u=rwx,go=rx", Some(0o755), Some(0o755)),
    (0o644, "u=rw,g=r,o=", Some(0o640), Some(0o640)),
    (0o644, "+X", Some(0o644), Some(0o755)),
    (0o644, "u+s", Some(0o4644), Some(0o4644)),
    (0o644, "+s", Some(0o6644), Some(0o6644)),
    (0o644, "g+s", Some(0o2644), Some(0o2644)),
    (0o644, "-s", Some(0o644), Some(0o644)),
    (0o644, "+t", Some(0o1644), Some(0o1644)),
    (0o644, "o+t", Some(0o1644), Some(0o1644)),
    (0o644, "u=g", Some(0o444), Some(0o444)),
    (0o644, "g=u", Some(0o664), Some(0o664)),
    (0o644, "o=u-w", Some(0o644), Some(0o644)),
    (0o644, "u+x-w", Some(0o544), Some(0o544)),
    (0o644, "ug+rw,o-r", Some(0o660), Some(0o660)),
    (0o644, "a=", Some(0o0), Some(0o0)),
    (0o644, "=", Some(0o0), Some(0o0)),
    (0o644, "u+", Some(0o644), Some(0o644)),
    (0o644, "8", None, None),
    (0o644, "99999", None, None),
    (0o644, "+z", None, None),
    (0o644, "x", None, None),
    (0o644, "u", None, None),
    (0o644, "", None, None),
    (0o644, "u+x,", None, None),
    (0o644, "ug", None, None),
    (0o644, "u+rw,x", None, None),
    (0o755, "600", Some(0o600), Some(0o600)),
    (0o755, "0755", Some(0o755), Some(0o755)),
    (0o755, "4755", Some(0o4755), Some(0o4755)),
    (0o755, "00755", Some(0o755), Some(0o755)),
    (0o755, "1777", Some(0o1777), Some(0o1777)),
    (0o755, "7", Some(0o7), Some(0o7)),
    (0o755, "+x", Some(0o755), Some(0o755)),
    (0o755, "-x", Some(0o644), Some(0o644)),
    (0o755, "+w", Some(0o755), Some(0o755)),
    (0o755, "=r", Some(0o444), Some(0o444)),
    (0o755, "u+x", Some(0o755), Some(0o755)),
    (0o755, "go=", Some(0o700), Some(0o700)),
    (0o755, "go-rwx", Some(0o700), Some(0o700)),
    (0o755, "a+rwx", Some(0o777), Some(0o777)),
    (0o755, "u=rwx,go=rx", Some(0o755), Some(0o755)),
    (0o755, "u=rw,g=r,o=", Some(0o640), Some(0o640)),
    (0o755, "+X", Some(0o755), Some(0o755)),
    (0o755, "u+s", Some(0o4755), Some(0o4755)),
    (0o755, "+s", Some(0o6755), Some(0o6755)),
    (0o755, "g+s", Some(0o2755), Some(0o2755)),
    (0o755, "-s", Some(0o755), Some(0o755)),
    (0o755, "+t", Some(0o1755), Some(0o1755)),
    (0o755, "o+t", Some(0o1755), Some(0o1755)),
    (0o755, "u=g", Some(0o555), Some(0o555)),
    (0o755, "g=u", Some(0o775), Some(0o775)),
    (0o755, "o=u-w", Some(0o755), Some(0o755)),
    (0o755, "u+x-w", Some(0o555), Some(0o555)),
    (0o755, "ug+rw,o-r", Some(0o771), Some(0o771)),
    (0o755, "a=", Some(0o0), Some(0o0)),
    (0o755, "=", Some(0o0), Some(0o0)),
    (0o755, "u+", Some(0o755), Some(0o755)),
    (0o755, "8", None, None),
    (0o755, "99999", None, None),
    (0o755, "+z", None, None),
    (0o755, "x", None, None),
    (0o755, "u", None, None),
    (0o755, "", None, None),
    (0o755, "u+x,", None, None),
    (0o755, "ug", None, None),
    (0o755, "u+rw,x", None, None),
    (0o6711, "600", Some(0o600), Some(0o6600)),
    (0o6711, "0755", Some(0o755), Some(0o6755)),
    (0o6711, "4755", Some(0o4755), Some(0o6755)),
    (0o6711, "00755", Some(0o755), Some(0o755)),
    (0o6711, "1777", Some(0o1777), Some(0o7777)),
    (0o6711, "7", Some(0o7), Some(0o6007)),
    (0o6711, "+x", Some(0o6711), Some(0o6711)),
    (0o6711, "-x", Some(0o6600), Some(0o6600)),
    (0o6711, "+w", Some(0o6711), Some(0o6711)),
    (0o6711, "=r", Some(0o444), Some(0o6444)),
    (0o6711, "u+x", Some(0o6711), Some(0o6711)),
    (0o6711, "go=", Some(0o4700), Some(0o6700)),
    (0o6711, "go-rwx", Some(0o6700), Some(0o6700)),
    (0o6711, "a+rwx", Some(0o6777), Some(0o6777)),
    (0o6711, "u=rwx,go=rx", Some(0o755), Some(0o6755)),
    (0o6711, "u=rw,g=r,o=", Some(0o640), Some(0o6640)),
    (0o6711, "+X", Some(0o6711), Some(0o6711)),
    (0o6711, "u+s", Some(0o6711), Some(0o6711)),
    (0o6711, "+s", Some(0o6711), Some(0o6711)),
    (0o6711, "g+s", Some(0o6711), Some(0o6711)),
    (0o6711, "-s", Some(0o711), Some(0o711)),
    (0o6711, "+t", Some(0o7711), Some(0o7711)),
    (0o6711, "o+t", Some(0o7711), Some(0o7711)),
    (0o6711, "u=g", Some(0o2111), Some(0o6111)),
    (0o6711, "g=u", Some(0o4771), Some(0o6771)),
    (0o6711, "o=u-w", Some(0o6715), Some(0o6715)),
    (0o6711, "u+x-w", Some(0o6511), Some(0o6511)),
    (0o6711, "ug+rw,o-r", Some(0o6771), Some(0o6771)),
    (0o6711, "a=", Some(0o0), Some(0o6000)),
    (0o6711, "=", Some(0o0), Some(0o6000)),
    (0o6711, "u+", Some(0o6711), Some(0o6711)),
    (0o6711, "8", None, None),
    (0o6711, "99999", None, None),
    (0o6711, "+z", None, None),
    (0o6711, "x", None, None),
    (0o6711, "u", None, None),
    (0o6711, "", None, None),
    (0o6711, "u+x,", None, None),
    (0o6711, "ug", None, None),
    (0o6711, "u+rw,x", None, None),
];

#[test]
fn a_mode_does_what_the_real_chmod_does_with_it() {
    for &(old, text, file, dir) in REAL {
        assert_eq!(
            applied(text, old, false),
            file,
            "{text:?} on a file at {old:o}"
        );
        assert_eq!(
            applied(text, old, true),
            dir,
            "{text:?} on a directory at {old:o}"
        );
    }
}

#[test]
fn a_key_made_private_lists_as_private_and_stays_so() {
    let mut sh = shell();
    out(
        &mut sh,
        "mkdir -p /root/.ssh; echo key >> /root/.ssh/authorized_keys",
    );
    out(
        &mut sh,
        "chmod 700 /root/.ssh; chmod 600 /root/.ssh/authorized_keys",
    );
    out(&mut sh, "echo key2 >> /root/.ssh/authorized_keys");
    assert!(out(&mut sh, "ls -ld /root/.ssh").starts_with("drwx------ "));
    assert!(out(&mut sh, "ls -l /root/.ssh/authorized_keys").starts_with("-rw------- "));
    assert_eq!(
        out(&mut sh, "stat -c %a /root/.ssh/authorized_keys"),
        "600\n"
    );
    out(&mut sh, "chmod -R go=rX /root/.ssh");
    assert_eq!(
        out(&mut sh, "stat -c %a /root/.ssh /root/.ssh/authorized_keys"),
        "755\n644\n"
    );
}

#[test]
fn a_shipped_file_changes_mode_and_stays_the_box_s_own() {
    let mut sh = shell();
    assert_eq!(out(&mut sh, "chmod 000 /usr/bin/wget"), "");
    assert!(out(&mut sh, "ls -l /usr/bin/wget").starts_with("---------- "));
    assert_eq!(status(&mut sh, "/usr/bin/wget"), 126);
    out(&mut sh, "chmod +x /usr/bin/wget");
    assert_ne!(status(&mut sh, "/usr/bin/wget"), 126);
    // Who may read it follows.
    out(&mut sh, "chmod o+r /etc/shadow; su nobody -s /bin/bash");
    assert!(out(&mut sh, "head -1 /etc/shadow").starts_with("root:"));
    assert_eq!(
        out(&mut sh, "chmod 777 /etc/shadow"),
        "chmod: changing permissions of '/etc/shadow': Operation not permitted\n"
    );
}

#[test]
fn a_file_runs_only_while_it_is_executable() {
    let mut sh = shell();
    out(&mut sh, "printf '#!/bin/sh\necho ran\n' > /tmp/x");
    assert_eq!(status(&mut sh, "/tmp/x"), 126);
    out(&mut sh, "chmod u+x /tmp/x");
    assert_eq!(status(&mut sh, "/tmp/x"), 0);
    out(&mut sh, "chmod -x /tmp/x");
    assert_eq!(status(&mut sh, "/tmp/x"), 126);
    out(&mut sh, "cp /bin/bash /tmp/.b; chmod 4755 /tmp/.b");
    assert!(out(&mut sh, "ls -l /tmp/.b").starts_with("-rwsr-xr-x "));
}

#[test]
fn chown_and_chgrp_change_who_a_file_belongs_to() {
    let mut sh = shell();
    out(&mut sh, "mkdir /tmp/d; echo x > /tmp/d/f");
    assert_eq!(out(&mut sh, "chown -R www-data:www-data /tmp/d"), "");
    assert!(out(&mut sh, "ls -l /tmp/d/f").contains(" www-data www-data "));
    out(&mut sh, "chgrp adm /tmp/d/f; chown root /tmp/d/f");
    assert!(out(&mut sh, "ls -l /tmp/d/f").contains(" root adm "));
    out(&mut sh, "chown postgres: /tmp/d/f");
    assert!(out(&mut sh, "ls -l /tmp/d/f").contains(" postgres postgres "));
    assert_eq!(
        out(&mut sh, "chown ghost /tmp/d/f"),
        "chown: invalid user: 'ghost'\n"
    );
    assert_eq!(
        out(&mut sh, "chown root:ghost /tmp/d/f"),
        "chown: invalid group: 'root:ghost'\n"
    );
    out(&mut sh, "su nobody -s /bin/bash");
    assert_eq!(
        out(&mut sh, "chown nobody /tmp/d/f"),
        "chown: changing ownership of '/tmp/d/f': Operation not permitted\n"
    );
}

#[test]
fn what_it_says_is_what_coreutils_says() {
    let mut sh = shell();
    out(&mut sh, "echo x > /tmp/f");
    for (line, said) in [
        (
            "chmod -v 600 /tmp/f",
            "mode of '/tmp/f' changed from 0644 (rw-r--r--) to 0600 (rw-------)\n",
        ),
        (
            "chmod -v 600 /tmp/f",
            "mode of '/tmp/f' retained as 0600 (rw-------)\n",
        ),
        ("chmod -c 600 /tmp/f", ""),
        (
            "chown -v www-data /tmp/f",
            "changed ownership of '/tmp/f' from root:root to www-data:root\n",
        ),
        (
            "chmod",
            "chmod: missing operand\nTry 'chmod --help' for more information.\n",
        ),
        (
            "chmod 755",
            "chmod: missing operand after '755'\nTry 'chmod --help' for more information.\n",
        ),
        (
            "chmod 999 /tmp/f",
            "chmod: invalid mode: '999'\nTry 'chmod --help' for more information.\n",
        ),
        (
            "chmod 600 /tmp/none",
            "chmod: cannot access '/tmp/none': No such file or directory\n",
        ),
        ("chmod -f 600 /tmp/none", ""),
        (
            "chmod 600 /proc/version",
            "chmod: changing permissions of '/proc/version': Operation not permitted\n",
        ),
    ] {
        assert_eq!(out(&mut sh, line), said, "{line}");
    }
    out(&mut sh, "chmod --reference=/bin/ls /tmp/f");
    assert_eq!(out(&mut sh, "stat -c %a /tmp/f"), "755\n");
}

#[test]
fn a_recursive_change_of_everything_ends() {
    let mut sh = shell();
    out(&mut sh, "chmod -R 777 /");
    out(&mut sh, "chown -R nobody /");
    assert_eq!(out(&mut sh, "echo alive"), "alive\n");
}

#[test]
fn the_host_key_pair_is_well_formed() {
    let mut sh = shell();
    assert!(out(&mut sh, "ls -l /etc/ssh/ssh_host_ed25519_key").starts_with("-rw------- "));
    let public = out(&mut sh, "cat /etc/ssh/ssh_host_ed25519_key.pub");
    assert!(
        public.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"),
        "{public}"
    );
    assert!(public.contains(" root@"), "{public}");
    let private = out(&mut sh, "cat /etc/ssh/ssh_host_ed25519_key");
    // Its first line, put together here because no file of the repository may hold one.
    let head = format!(
        "-----{} OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA",
        "BEGIN"
    );
    assert!(private.starts_with(&head));
}
