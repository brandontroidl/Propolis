//! `chmod`, `chown` and `chgrp`, on the session's own files and on those the box shipped.
//!
//! Wording is GNU coreutils 8.32's, from knowledge of it and not captured [unverified]. The
//! phone's and busybox's complaints are not recorded, so there both stay silent.
#![deny(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use super::fileinfo::mode_string;
use super::registry::Registry;
use super::texttools::stopped;
use super::trace::FsEffect;
use super::{
    CommandResult, FakeShell, HandlerId, ShellFlavor, budget_refusal_text, command_basename,
    len_u64,
};
use crate::fakefs::{FileKind, FsError, Metadata};

pub(super) fn register(r: &mut Registry) {
    r.register("chmod", HandlerId::Chmod, FakeShell::cmd_chmod);
    let ubuntu = |shell: &FakeShell, _: &[&str]| shell.flavor == ShellFlavor::Bash;
    r.register_if("chown", ubuntu, HandlerId::Chown, FakeShell::cmd_chown);
    r.register_if("chgrp", ubuntu, HandlerId::Chown, FakeShell::cmd_chown);
}

/// Directories a recursive change descends, and nodes it visits, before it stops.
const MAX_DEPTH: u32 = 24;
const MAX_WALK: u32 = 4096;
/// What one node costs the line: its path is resolved from the root more than once.
const NODE_COST: usize = 128;

/// What a command does to each file.
enum Change<'a> {
    Mode(&'a str),
    Owner { uid: Option<u32>, gid: Option<u32> },
}

struct Walk<'a> {
    tool: &'a str,
    change: Change<'a>,
    recursive: bool,
    /// `-h`: a link itself, not what it names.
    no_follow: bool,
    /// `-f`.
    quiet: bool,
    /// `-v` or `-c`.
    says: Option<char>,
    visited: u32,
    out: String,
    err: String,
    failed: bool,
}

/// The mode `text` makes of `old`, or `None` for one chmod does not accept. `dir` for a directory:
/// `X`, and an octal mode leaves its set-ID bits alone.
fn applied(text: &str, old: u32, dir: bool) -> Option<u32> {
    const UMASK: u32 = 0o022;
    if text.starts_with(|c: char| c.is_ascii_digit()) {
        let bits = u32::from_str_radix(text, 8).ok().filter(|b| *b <= 0o7777)?;
        let kept = if dir && text.len() < 5 {
            old & 0o6000
        } else {
            0
        };
        return Some(bits | kept);
    }
    let mut mode = old & 0o7777;
    for clause in text.split(',') {
        let ops = clause.find(['+', '-', '='])?;
        let (who, mut rest) = clause.split_at_checked(ops)?;
        // The bits of rwx, set-ID and sticky each class of user may change.
        let mut mask = 0;
        for class in who.chars() {
            mask |= match class {
                'u' => 0o4700,
                'g' => 0o2070,
                'o' => 0o1007,
                'a' => 0o7777,
                _ => return None,
            };
        }
        let all = who.is_empty();
        if all {
            mask = 0o7777;
        }
        while let Some(op) = rest.chars().next() {
            let perms = rest.get(1..)?;
            let end = perms.find(['+', '-', '=']).unwrap_or(perms.len());
            let (perms, next) = perms.split_at_checked(end)?;
            rest = next;
            let mut bits = 0;
            for perm in perms.chars() {
                let copied = |shift: u32| ((mode >> shift) & 7).wrapping_mul(0o111);
                bits |= match perm {
                    'r' => 0o444,
                    'w' => 0o222,
                    'x' => 0o111,
                    'X' if dir || mode & 0o111 != 0 => 0o111,
                    'X' => 0,
                    's' => 0o6000,
                    't' => 0o1000,
                    'u' if perms.len() == 1 => copied(6),
                    'g' if perms.len() == 1 => copied(3),
                    'o' if perms.len() == 1 => copied(0),
                    _ => return None,
                };
            }
            bits &= mask;
            if all {
                bits &= !UMASK;
            }
            mode = match op {
                '+' => mode | bits,
                '-' => mode & !bits,
                _ => (mode & !(mask & if dir { 0o1777 } else { 0o7777 })) | bits,
            };
        }
    }
    Some(mode)
}

/// Whether an argument that starts with `-` is a mode (`-x`, `-rwx`) and not options.
fn is_mode(arg: &str) -> bool {
    arg.strip_prefix('-')
        .is_some_and(|rest| rest.starts_with(['r', 'w', 'x', 'X', 's', 't', 'u', 'g', 'o']))
}

impl FakeShell {
    fn cmd_chmod(&mut self, parts: &[&str]) -> CommandResult {
        self.change_nodes("chmod", parts.get(1..).unwrap_or(&[]))
    }

    fn cmd_chown(&mut self, parts: &[&str]) -> CommandResult {
        let grouped = parts
            .first()
            .is_some_and(|name| command_basename(name) == "chgrp");
        let tool = if grouped { "chgrp" } else { "chown" };
        self.change_nodes(tool, parts.get(1..).unwrap_or(&[]))
    }

    fn change_nodes(&mut self, tool: &str, args: &[&str]) -> CommandResult {
        let worded = self.flavor == ShellFlavor::Bash && self.busybox_depth == 0;
        let refuse = |text: String| match worded {
            true => CommandResult::stderr(1, format!("{tool}: {text}\n")),
            false => CommandResult::silent(0),
        };
        let try_help = format!("Try '{tool} --help' for more information.");
        let mut walk = Walk {
            tool,
            change: Change::Owner {
                uid: None,
                gid: None,
            },
            recursive: false,
            no_follow: false,
            quiet: !worded,
            says: None,
            visited: 0,
            out: String::new(),
            err: String::new(),
            failed: false,
        };
        let mut operands: Vec<&str> = Vec::new();
        let (mut ended, mut like) = (false, None);
        let mut words = args.iter().copied();
        while let Some(arg) = words.next() {
            if ended || arg == "-" || !arg.starts_with('-') {
                operands.push(arg);
            } else if tool == "chmod" && is_mode(arg) {
                operands.insert(0, arg);
            } else if let Some(long) = arg.strip_prefix("--") {
                match long.split_once('=').unwrap_or((long, "")) {
                    ("", _) => ended = true,
                    ("recursive", _) => walk.recursive = true,
                    ("silent" | "quiet", _) => walk.quiet = true,
                    ("verbose", _) => walk.says = Some('v'),
                    ("changes", _) => walk.says = Some('c'),
                    ("no-dereference", _) => walk.no_follow = true,
                    ("reference", "") => like = words.next(),
                    ("reference", file) => like = Some(file),
                    ("dereference" | "preserve-root" | "no-preserve-root" | "from", _) => {}
                    _ => return refuse(format!("unrecognized option '{arg}'\n{try_help}")),
                }
            } else {
                for flag in arg.chars().skip(1) {
                    match flag {
                        'R' => walk.recursive = true,
                        'f' => walk.quiet = true,
                        'v' | 'c' => walk.says = Some(flag),
                        'h' if tool != "chmod" => walk.no_follow = true,
                        'H' | 'L' | 'P' if tool != "chmod" => {}
                        _ => return refuse(format!("invalid option -- '{flag}'\n{try_help}")),
                    }
                }
            }
        }
        walk.says = walk.says.filter(|_| worded);
        let reference = match like {
            Some(file) => {
                let path = self.resolve_logical(file);
                let Some(stat) = self.fs.stat(&path, true) else {
                    return refuse(format!(
                        "failed to get attributes of '{file}': No such file or directory"
                    ));
                };
                Some((format!("{:o}", stat.mode & 0o7777), stat.uid, stat.gid))
            }
            None => None,
        };
        let spec = match (&reference, operands.is_empty()) {
            (Some((mode, ..)), false) => mode.as_str(),
            (_, true) => return refuse(format!("missing operand\n{try_help}")),
            (None, false) => operands.remove(0),
        };
        if operands.is_empty() {
            return refuse(format!("missing operand after '{spec}'\n{try_help}"));
        }
        walk.change = match (&reference, tool) {
            (_, "chmod") => {
                if applied(spec, 0, false).is_none() {
                    return refuse(format!("invalid mode: '{spec}'\n{try_help}"));
                }
                Change::Mode(spec)
            }
            (Some((_, uid, gid)), _) => Change::Owner {
                uid: (tool == "chown").then_some(*uid),
                gid: Some(*gid),
            },
            (None, _) => match self.owner(tool, spec) {
                Ok(change) => change,
                Err(what) => return refuse(format!("invalid {what}: '{spec}'")),
            },
        };
        for name in operands {
            let path = self.resolve_logical(name);
            if !self.pay_operand(name.len(), 0) || !self.change_walk(&mut walk, name, &path, 0) {
                return stopped();
            }
        }
        let mut result = CommandResult::stdout(walk.out);
        if !walk.err.is_empty() {
            result.append(CommandResult::stderr(1, walk.err));
        }
        result.status = u8::from(walk.failed && worded);
        result
    }

    /// `USER`, `USER:GROUP`, `USER:`, `:GROUP`, or for `chgrp` a group. `Err` names what is not
    /// one.
    fn owner(&mut self, tool: &str, spec: &str) -> Result<Change<'static>, &'static str> {
        let mut find = |file: &str, name: &str| -> Option<(u32, Option<u32>)> {
            let text = self.config_bytes(file, 65_536);
            let found = String::from_utf8_lossy(&text).lines().find_map(|line| {
                let mut fields = line.split(':');
                let is = fields.next()? == name;
                let id = fields.nth(1)?.parse().ok()?;
                is.then(|| (id, fields.next().and_then(|gid| gid.parse().ok())))
            });
            found.or_else(|| Some((name.parse().ok()?, None)))
        };
        if tool == "chgrp" {
            let (gid, _) = find("/etc/group", spec).ok_or("group")?;
            return Ok(Change::Owner {
                uid: None,
                gid: Some(gid),
            });
        }
        let (user, group) = match spec.split_once(':') {
            Some((user, group)) => (user, Some(group)),
            // The old separator, where no account has the whole name.
            None => match spec.split_once('.') {
                Some((user, group)) if find("/etc/passwd", spec).is_none() => (user, Some(group)),
                _ => (spec, None),
            },
        };
        let account = match user {
            "" => None,
            user => Some(find("/etc/passwd", user).ok_or("user")?),
        };
        let gid = match group {
            None => None,
            Some("") => account.and_then(|(_, login)| login),
            Some(group) => Some(find("/etc/group", group).ok_or("group")?.0),
        };
        Ok(Change::Owner {
            uid: account.map(|(uid, _)| uid),
            gid,
        })
    }

    /// Change `path`, which the command line called `name`, then what is under it. False once the
    /// line cannot pay.
    fn change_walk(&mut self, walk: &mut Walk<'_>, name: &str, path: &str, depth: u32) -> bool {
        walk.visited = walk.visited.saturating_add(1);
        if walk.visited > MAX_WALK {
            return true;
        }
        if !self.charge_work(len_u64(name.len().saturating_add(NODE_COST))) {
            return false;
        }
        let tool = walk.tool;
        let Some(stat) = self.fs.stat(path, !walk.no_follow) else {
            walk.failed = true;
            let dangling = self.fs.stat(path, false).is_some();
            return walk.quiet
                || self.pay_line(
                    &mut walk.err,
                    &match (dangling, tool) {
                        (true, "chmod") => {
                            format!("chmod: cannot operate on dangling symlink '{name}'\n")
                        }
                        (true, _) => {
                            format!(
                                "{tool}: cannot dereference '{name}': No such file or directory\n"
                            )
                        }
                        _ => format!("{tool}: cannot access '{name}': No such file or directory\n"),
                    },
                );
        };
        let old = Metadata {
            mode: stat.mode,
            uid: stat.uid,
            gid: stat.gid,
            mtime: stat.mtime,
        };
        let dir = stat.kind == FileKind::Directory;
        let mut new = old;
        let (allowed, doing) = match &walk.change {
            Change::Mode(text) => {
                let bits = applied(text, old.mode, dir).unwrap_or(old.mode & 0o7777);
                new.mode = (old.mode & !0o7777) | bits;
                (self.fs.owns(path), "permissions")
            }
            Change::Owner { uid, gid } => {
                new.uid = uid.unwrap_or(old.uid);
                new.gid = gid.unwrap_or(old.gid);
                let doing = if tool == "chgrp" || uid.is_none() {
                    "group"
                } else {
                    "ownership"
                };
                let same = (new.uid, new.gid) == (old.uid, old.gid);
                (self.account_name() == "root" || same, doing)
            }
        };
        let done = match allowed {
            true => self.fs.set_meta(path, !walk.no_follow, new),
            false => Err(FsError::AccessDenied),
        };
        let line = match &done {
            Ok(()) => self.said(walk, name, &old, &new),
            Err(error) => {
                walk.failed = true;
                let why = match error {
                    FsError::AccessDenied => "Operation not permitted",
                    FsError::ReadOnly => "Read-only file system",
                    other => budget_refusal_text(other).unwrap_or("No such file or directory"),
                };
                if !walk.quiet
                    && !self.pay_line(
                        &mut walk.err,
                        &format!("{tool}: changing {doing} of '{name}': {why}\n"),
                    )
                {
                    return false;
                }
                String::new()
            }
        };
        if !self.pay_line(&mut walk.out, &line) {
            return false;
        }
        if done.is_ok()
            && matches!(walk.change, Change::Mode(_))
            && new.mode & 0o111 != 0
            && self.fs.is_session_file(path)
        {
            self.trace_fs(FsEffect::MarkedExecutable {
                path: path.to_string(),
            });
            // An echo loader marks its assembled file executable once the last chunk is in.
            self.loader_trigger(path);
        }
        if !walk.recursive || !dir || depth >= MAX_DEPTH {
            return true;
        }
        for child in self.fs.list_dir(path).unwrap_or_default() {
            let under = |dir: &str| format!("{}/{child}", dir.trim_end_matches('/'));
            let path = under(path);
            // A link met on the way is left alone.
            let link = self
                .fs
                .stat(&path, false)
                .is_some_and(|s| s.kind == FileKind::Symlink);
            let name = under(name);
            if !link && !self.change_walk(walk, &name, &path, depth.saturating_add(1)) {
                return false;
            }
        }
        true
    }

    /// The line `-v` or `-c` prints for one file.
    fn said(&mut self, walk: &Walk<'_>, name: &str, old: &Metadata, new: &Metadata) -> String {
        let Some(flag) = walk.says else {
            return String::new();
        };
        let changed = old != new;
        if flag == 'c' && !changed {
            return String::new();
        }
        if matches!(walk.change, Change::Mode(_)) {
            let show = |mode: u32| {
                let text = mode_string(mode, FileKind::Regular);
                format!("{:04o} ({})", mode & 0o7777, text.get(1..).unwrap_or(""))
            };
            return match changed {
                true => format!(
                    "mode of '{name}' changed from {} to {}\n",
                    show(old.mode),
                    show(new.mode)
                ),
                false => format!("mode of '{name}' retained as {}\n", show(old.mode)),
            };
        }
        let mut show = |m: &Metadata| match walk.tool {
            "chgrp" => self.group_name(m.gid),
            _ => format!("{}:{}", self.user_name(m.uid), self.group_name(m.gid)),
        };
        let (was, is) = (show(old), show(new));
        let what = if walk.tool == "chgrp" {
            "group"
        } else {
            "ownership"
        };
        match changed {
            true => format!("changed {what} of '{name}' from {was} to {is}\n"),
            false => format!("{what} of '{name}' retained as {was}\n"),
        }
    }

    /// Add `line` to `to` if the command line can pay for it.
    fn pay_line(&mut self, to: &mut String, line: &str) -> bool {
        let paid = self.charge_work(len_u64(line.len()));
        if paid {
            to.push_str(line);
        }
        paid
    }
}

#[cfg(test)]
#[path = "modes_tests.rs"]
mod tests;
