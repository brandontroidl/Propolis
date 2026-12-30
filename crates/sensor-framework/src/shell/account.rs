//! Who the shell runs as: `su`, `id`, `whoami`, and what an account other than root is refused.
//!
//! The session logs in as root. `su` opens a shell as an account of `/etc/passwd`, as that file
//! stands in the session, and from then on the filesystem holds reads and writes to its
//! permissions ([`crate::fakefs::FakeFs::set_who`]) and the commands that only root may use answer
//! as they do for anyone else ([`FakeShell::needs_root`]).

use std::sync::Arc;

use super::registry::Registry;
use super::{
    CommandResult, FakeShell, HandlerId, ShellFlavor, ShellLevel, command_basename, dbclient,
};
use crate::fakefs::Who;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Account {
    pub name: String,
    pub uid: u32,
    /// The primary group first.
    pub groups: Vec<(u32, String)>,
    pub home: String,
    pub shell: String,
}

/// Bytes of `/etc/passwd` or `/etc/group` read to find an account.
const FILE_MAX: u64 = 64 * 1024;

pub(super) fn register(r: &mut Registry) {
    r.register("id", HandlerId::Id, FakeShell::builtin_id);
    r.register("whoami", HandlerId::Whoami, FakeShell::builtin_whoami);
    r.register("su", HandlerId::Su, FakeShell::builtin_su);
}

impl FakeShell {
    /// Hold the filesystem to the account of the shell level that is running.
    pub(super) fn hold_to_account(&mut self) {
        match self.state().account.clone() {
            Some(account) => {
                let gids = account.groups.iter().map(|g| g.0).collect();
                self.fs.set_who(&Who {
                    uid: account.uid,
                    gids,
                });
            }
            None => self.fs.set_who(&Who::default()),
        }
    }

    /// Give the running command one more group, as a setgid program has.
    pub(super) fn join_group(&mut self, gid: u32) {
        if let Some(account) = self.state().account.clone() {
            let gids = account.groups.iter().map(|g| g.0).chain([gid]).collect();
            self.fs.set_who(&Who {
                uid: account.uid,
                gids,
            });
        }
    }

    fn uid(&self) -> u32 {
        self.state().account.as_deref().map_or(0, |a| a.uid)
    }

    /// The name the running shell's account goes by.
    pub(super) fn account_name(&self) -> String {
        self.state()
            .account
            .as_deref()
            .map_or_else(|| "root".to_string(), |a| a.name.clone())
    }

    /// The account `name` (or, for a number, the one with that id) in the session's own files.
    fn account(&mut self, name: &str) -> Option<Account> {
        let read = |shell: &mut Self, path: &str| -> String {
            match shell.read_charged(path, FILE_MAX) {
                Some(Ok(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
                _ => String::new(),
            }
        };
        let users = read(self, "/etc/passwd");
        let fields: Vec<&str> = users
            .lines()
            .map(|l| l.split(':').collect::<Vec<_>>())
            .find(|f| f.len() >= 7 && (f.first() == Some(&name) || f.get(2) == Some(&name)))?;
        let field = |n: usize| fields.get(n).copied().unwrap_or("");
        let user = field(0);
        let gid = field(3);
        let mut groups: Vec<(u32, String)> = Vec::new();
        let list = read(self, "/etc/group");
        for line in list.lines() {
            let mut parts = line.split(':');
            let (group, id) = (parts.next().unwrap_or(""), parts.nth(1).unwrap_or(""));
            let member = parts.next().unwrap_or("").split(',').any(|m| m == user);
            let Ok(number) = id.parse::<u32>() else {
                continue;
            };
            if id == gid {
                groups.insert(0, (number, group.to_string()));
            } else if member {
                groups.push((number, group.to_string()));
            }
        }
        if groups.first().map(|g| g.0.to_string()).as_deref() != Some(gid) {
            groups.insert(0, (gid.parse().ok()?, gid.to_string()));
        }
        Some(Account {
            name: user.to_string(),
            uid: field(2).parse().ok()?,
            groups,
            home: field(5).to_string(),
            shell: field(6).to_string(),
        })
    }

    pub(super) fn builtin_whoami(&mut self, _parts: &[&str]) -> CommandResult {
        CommandResult::stdout(format!("{}\n", self.account_name()))
    }

    /// `id [-ugGn] [USER]`.
    pub(super) fn builtin_id(&mut self, parts: &[&str]) -> CommandResult {
        const ROOT: &str = "uid=0(root) gid=0(root) groups=0(root)\n";
        let args = parts.get(1..).unwrap_or(&[]);
        if self.flavor == ShellFlavor::AndroidSh || self.busybox_depth > 0 {
            return CommandResult::stdout(ROOT);
        }
        let flags: String = args
            .iter()
            .filter(|a| a.starts_with('-') && !a.starts_with("--"))
            .flat_map(|a| a.chars().skip(1))
            .collect();
        let named = args.iter().find(|a| !a.starts_with('-'));
        let account = match named {
            Some(name) => match self.account(name) {
                Some(account) => account,
                None => {
                    return CommandResult::stderr(1, format!("id: '{name}': no such user\n"));
                }
            },
            None => match self.state().account.as_deref() {
                Some(account) => account.clone(),
                None => Account {
                    name: "root".to_string(),
                    uid: 0,
                    groups: vec![(0, "root".to_string())],
                    home: "/root".to_string(),
                    shell: "/bin/bash".to_string(),
                },
            },
        };
        let by_name = flags.contains('n');
        let group = |g: &(u32, String)| {
            if by_name {
                g.1.clone()
            } else {
                g.0.to_string()
            }
        };
        let out = if flags.contains('u') {
            if by_name {
                account.name
            } else {
                account.uid.to_string()
            }
        } else if flags.contains('g') {
            account.groups.first().map(group).unwrap_or_default()
        } else if flags.contains('G') {
            let all: Vec<String> = account.groups.iter().map(group).collect();
            all.join(" ")
        } else {
            let all: Vec<String> = account
                .groups
                .iter()
                .map(|(id, name)| format!("{id}({name})"))
                .collect();
            format!(
                "uid={}({}) gid={} groups={}",
                account.uid,
                account.name,
                all.first().cloned().unwrap_or_default(),
                all.join(",")
            )
        };
        CommandResult::stdout(format!("{out}\n"))
    }

    /// `su [-] [-c COMMAND] [-s SHELL] [USER]`. Root changes to anyone unasked, and it is a real
    /// nested level: one `exit` returns to the caller. Anyone else is asked for a password, and
    /// any is right, as at the login.
    pub(super) fn builtin_su(&mut self, parts: &[&str]) -> CommandResult {
        if self.flavor == ShellFlavor::AndroidSh {
            self.push_level(ShellLevel::AndroidMksh);
            return CommandResult::silent(0);
        }
        let mut words = parts.iter().skip(1).copied();
        let (mut login, mut command, mut shell, mut name) = (false, None, None, None);
        while let Some(word) = words.next() {
            match word {
                "-" | "-l" | "--login" => login = true,
                "-c" | "--command" => command = words.next(),
                "-s" | "--shell" => shell = words.next(),
                _ if word.starts_with('-') => {}
                _ => name = name.or(Some(word)),
            }
        }
        let name = name.unwrap_or("root");
        let Some(mut account) = self.account(name) else {
            return CommandResult::stderr(
                1,
                format!(
                    "su: user {name} does not exist or the user entry does not contain all the required fields\n"
                ),
            );
        };
        if let Some(shell) = shell {
            account.shell = shell.to_string();
        }
        if self.uid() != 0 {
            return match command {
                None if self.ask_su_password(&account, login) => CommandResult::silent(0),
                _ => CommandResult::stderr(1, "Password: \nsu: Authentication failure\n"),
            };
        }
        match command_basename(&account.shell) {
            "nologin" => {
                return CommandResult {
                    status: 1,
                    ..CommandResult::stdout("This account is currently not available.\n")
                };
            }
            "false" => return CommandResult::silent(1),
            _ => {}
        }
        let Some(command) = command else {
            return self.enter_account(account, login);
        };
        // One command in a shell of the account's, and back.
        let before = (
            self.state().account.clone(),
            self.state().vars.clone(),
            self.state().cwd.clone(),
        );
        let mut result = self.become_account(account, login);
        result.append(self.dispatch(&["bash", "-c", command]));
        let state = self.state_mut();
        (state.account, state.vars, state.cwd) = before;
        self.hold_to_account();
        result
    }

    /// Open a shell level as `account`.
    pub(super) fn enter_account(&mut self, account: Account, login: bool) -> CommandResult {
        self.push_level(ShellLevel::Bash { login: false });
        self.become_account(account, login)
    }

    /// Make the running level `account`'s: its identity, its environment and, for a login, its
    /// home directory.
    fn become_account(&mut self, account: Account, login: bool) -> CommandResult {
        let mut result = CommandResult::silent(0);
        let home = account.home.clone();
        let there = self.fs.is_dir(&home);
        let state = self.state_mut();
        for (name, value) in [
            ("HOME", account.home.clone()),
            ("USER", account.name.clone()),
            ("LOGNAME", account.name.clone()),
            ("SHELL", account.shell.clone()),
        ] {
            state.set_var(name, value, true);
        }
        for name in ["UID", "EUID"] {
            state.set_var(name, account.uid.to_string(), false);
        }
        if login {
            if there {
                state.set_cwd(home);
            } else {
                state.set_cwd("/".to_string());
                result = CommandResult::stderr(
                    0,
                    format!(
                        "su: warning: cannot change directory to {home}: No such file or directory\n"
                    ),
                );
            }
        }
        // Root by another road is still root, with nothing held against it.
        state.account = (account.uid != 0).then(|| Arc::new(account));
        self.hold_to_account();
        result
    }

    /// Ask for a password at the terminal; the shell opens when it is typed.
    fn ask_su_password(&mut self, account: &Account, login: bool) -> bool {
        self.ask_password(
            "Password: ".to_string(),
            dbclient::Client::Su {
                account: account.clone(),
                login,
            },
        )
    }

    /// What a command that only root may use says to anyone else; `None` when it may run.
    pub(super) fn needs_root(&self, parts: &[&str]) -> Option<CommandResult> {
        if self.uid() == 0 {
            return None;
        }
        let name = command_basename(parts.first().copied().unwrap_or(""));
        let args = parts.get(1..).unwrap_or(&[]);
        let verb = args
            .iter()
            .copied()
            .find(|a| !a.starts_with('-'))
            .unwrap_or("");
        let text = match name {
            "apt" | "apt-get"
                if matches!(
                    verb,
                    "install" | "remove" | "purge" | "autoremove" | "upgrade" | "dist-upgrade"
                ) =>
            {
                "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n\
                 E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n"
                    .to_string()
            }
            "apt" | "apt-get" if verb == "update" => {
                "Reading package lists... Done\n\
                 E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)\n\
                 E: Unable to lock directory /var/lib/apt/lists/\n"
                    .to_string()
            }
            "systemctl"
                if matches!(
                    verb,
                    "start" | "stop" | "restart" | "reload" | "enable" | "disable" | "mask"
                        | "unmask" | "daemon-reload" | "reboot" | "poweroff"
                ) =>
            {
                let unit = args.iter().copied().skip_while(|a| *a != verb).nth(1);
                match unit {
                    Some(unit) => {
                        let unit = if unit.contains('.') {
                            unit.to_string()
                        } else {
                            format!("{unit}.service")
                        };
                        format!(
                            "Failed to {verb} {unit}: Interactive authentication required.\n\
                             See system logs and 'systemctl status {unit}' for details.\n"
                        )
                    }
                    None => format!("Failed to {verb}: Interactive authentication required.\n"),
                }
            }
            "service" if matches!(args.get(1), Some(&("start" | "stop" | "restart" | "reload"))) => {
                format!(
                    "Failed to {} {verb}.service: Interactive authentication required.\n",
                    args.get(1).copied().unwrap_or("")
                )
            }
            "mount" if !verb.is_empty() => {
                let point = args.last().copied().unwrap_or(verb);
                format!("mount: {point}: must be superuser to use mount.\n")
            }
            "chattr" if !args.is_empty() => {
                let file = args.last().copied().unwrap_or("");
                format!("chattr: Operation not permitted while setting flags on {file}\n")
            }
            _ => return None,
        };
        Some(CommandResult::stderr(
            if name.starts_with("apt") { 100 } else { 1 },
            text,
        ))
    }
}
