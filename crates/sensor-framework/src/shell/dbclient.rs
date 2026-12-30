//! `mysql`, `mysqldump` and `redis-cli` in the fake shell, over the made-up portal the MySQL and
//! Redis sensors serve ([`crate::decoy`], [`crate::decoy_sql`]). Nothing connects anywhere: a host
//! that is not this one is unreachable.
//!
//! At a terminal `mysql` and `redis-cli` open their own prompt. [`FakeShell::client_line`] then
//! takes each line in the shell's place, until the client's own `exit`; every line is still one
//! command event.
//!
//! **A typed password is never recorded.** `mysql -p` asks for one, and the line that answers is
//! compared with the planted canaries and dropped before any event exists
//! ([`FakeShell::take_password`]); a sensor neither echoes nor captures it
//! ([`FakeShell::hides_input`]). A password on the command line (`-pSECRET`) is part of the
//! command, as for every other command.
#![deny(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use super::registry::Registry;
use super::texttools::stopped;
use super::trace::ParseNode;
use super::{CommandResult, FakeShell, HandlerId, ShellContext, ShellFlavor, Stdin, len_u64};
use crate::canary::{self, Place};
use crate::decoy;
use crate::decoy_sql::{Answer, Row, Session, VERSION};
use sensor_wire::SensorEvent;

pub(super) fn register(r: &mut Registry) {
    r.register_if("mysql", ubuntu, HandlerId::Mysql, FakeShell::cmd_mysql);
    r.register_if(
        "mysqldump",
        ubuntu,
        HandlerId::Mysqldump,
        FakeShell::cmd_mysqldump,
    );
    r.register_if(
        "redis-cli",
        ubuntu,
        HandlerId::RedisCli,
        FakeShell::cmd_redis_cli,
    );
    for name in ["mysqld", "nginx", "php", "redis-server"] {
        r.register_if(
            name,
            ubuntu,
            HandlerId::PortalServer,
            FakeShell::cmd_portal_server,
        );
    }
}

fn ubuntu(shell: &FakeShell, _parts: &[&str]) -> bool {
    shell.flavor == ShellFlavor::Bash
}

/// The most script text one batch run reads, and the most an unfinished statement may hold.
const SCRIPT_MAX: u64 = 65_536;
/// Statements one batch runs.
const STATEMENTS_MAX: usize = 200;
/// Keys one `redis-cli` session may add.
const KEYS_MAX: usize = 64;
const MYSQL_CONNECTION: u32 = 4_128;

/// The client whose prompt the terminal is at.
#[derive(Debug, Clone)]
pub(super) enum Client {
    /// `mysql -p` is waiting for a password.
    Password(Session),
    Mysql {
        session: Session,
        /// The lines of a statement not finished yet.
        open: String,
    },
    Redis(Vec<(String, String)>),
}

#[derive(Default)]
struct MysqlArgs {
    user: Option<String>,
    host: Option<String>,
    ask: bool,
    execute: Option<String>,
    database: Option<String>,
    no_header: bool,
    operands: Vec<String>,
}

/// The options of `mysql` and `mysqldump` that matter here; every other one is accepted.
fn mysql_args(args: &[&str]) -> MysqlArgs {
    let mut plan = MysqlArgs::default();
    let mut words = args.iter().copied();
    while let Some(word) = words.next() {
        if let Some(long) = word.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (long, None),
            };
            match name {
                "user" => plan.user = value.or_else(|| words.next().map(str::to_string)),
                "host" => plan.host = value.or_else(|| words.next().map(str::to_string)),
                "execute" => plan.execute = value.or_else(|| words.next().map(str::to_string)),
                "database" => plan.database = value.or_else(|| words.next().map(str::to_string)),
                "password" => plan.ask = value.is_none(),
                "skip-column-names" => plan.no_header = true,
                "port" | "socket" | "protocol" if value.is_none() => {
                    words.next();
                }
                _ => {}
            }
        } else if let Some(short) = word.strip_prefix('-').filter(|s| !s.is_empty()) {
            for (at, flag) in short.char_indices() {
                let rest = short
                    .get(at.saturating_add(flag.len_utf8())..)
                    .unwrap_or("");
                match flag {
                    // The value is only ever attached: `-p secret` names a database.
                    'p' => {
                        plan.ask = rest.is_empty();
                        break;
                    }
                    'u' | 'h' | 'e' | 'D' | 'P' | 'S' => {
                        let value = if rest.is_empty() {
                            words.next().map(str::to_string)
                        } else {
                            Some(rest.to_string())
                        };
                        match flag {
                            'u' => plan.user = value,
                            'h' => plan.host = value,
                            'e' => plan.execute = value,
                            'D' => plan.database = value,
                            _ => {}
                        }
                        break;
                    }
                    'N' => plan.no_header = true,
                    _ => {}
                }
            }
        } else {
            plan.operands.push(word.to_string());
        }
    }
    plan
}

const PASSWORD_WARNING: &str =
    "[Warning] Using a password on the command line interface can be insecure.\n";

fn password_on_line(args: &[&str]) -> bool {
    args.iter()
        .any(|a| a.starts_with("--password=") || (a.starts_with("-p") && a.len() > 2))
}

/// One result as the client draws it at a terminal.
fn boxed(columns: &[String], rows: &[Row]) -> String {
    let cell = |c: &Option<String>| c.clone().unwrap_or_else(|| "NULL".to_string());
    let widths: Vec<usize> = columns
        .iter()
        .enumerate()
        .map(|(i, name)| {
            rows.iter()
                .filter_map(|r| r.get(i))
                .map(|c| cell(c).chars().count())
                .chain([name.chars().count()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let rule: String = widths
        .iter()
        .map(|w| format!("+{}", "-".repeat(w.saturating_add(2))))
        .chain(["+\n".to_string()])
        .collect();
    // Whole numbers sit to the right, as in a numeric column.
    let numeric: Vec<bool> = (0..columns.len())
        .map(|i| {
            let mut cells = rows.iter().filter_map(|r| r.get(i)?.as_deref()).peekable();
            cells.peek().is_some() && cells.all(|v| v.parse::<i64>().is_ok())
        })
        .collect();
    let line = |cells: Vec<String>, right: bool| -> String {
        let mut out = String::new();
        for ((text, &width), &number) in cells.iter().zip(&widths).zip(&numeric) {
            if right && number {
                out.push_str(&format!("| {text:>width$} "));
            } else {
                out.push_str(&format!("| {text:<width$} "));
            }
        }
        out + "|\n"
    };
    let mut out = rule.clone();
    out.push_str(&line(columns.to_vec(), false));
    out.push_str(&rule);
    for row in rows {
        out.push_str(&line(row.iter().map(cell).collect(), true));
    }
    out + &rule
}

/// `\G`: one column a line.
fn vertical(columns: &[String], rows: &[Row]) -> String {
    let width = columns.iter().map(|c| c.chars().count()).max().unwrap_or(0);
    let mut out = String::new();
    for (i, row) in rows.iter().enumerate() {
        out.push_str(&format!(
            "*************************** {}. row ***************************\n",
            i.saturating_add(1)
        ));
        for (name, value) in columns.iter().zip(row) {
            out.push_str(&format!(
                "{name:>width$}: {}\n",
                value.as_deref().unwrap_or("NULL")
            ));
        }
    }
    out
}

/// What the prompt prints for one statement.
fn interactive(answer: &Answer, down: bool, statement: &str) -> String {
    match answer {
        Answer::Ok { .. }
            if statement
                .trim_start()
                .get(..4)
                .is_some_and(|w| w.eq_ignore_ascii_case("use ")) =>
        {
            "Database changed\n".to_string()
        }
        Answer::Ok { affected } => format!(
            "Query OK, {affected} row{} affected (0.01 sec)\n\n",
            if *affected == 1 { "" } else { "s" }
        ),
        Answer::Rows { rows, .. } if rows.is_empty() => "Empty set (0.00 sec)\n\n".to_string(),
        Answer::Rows { columns, rows } => format!(
            "{}{} row{} in set (0.00 sec)\n\n",
            if down {
                vertical(columns, rows)
            } else {
                boxed(columns, rows)
            },
            rows.len(),
            if rows.len() == 1 { "" } else { "s" }
        ),
        Answer::Error { code, state, text } => format!("ERROR {code} ({state}): {text}\n"),
    }
}

/// Split script text at the `;`, `\G` or `\g` that end a statement outside quotes. The last piece
/// is what was left unfinished.
fn statements(text: &str) -> (Vec<(String, bool)>, String) {
    let mut done = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(_), '\\') => {
                current.push(c);
                current.extend(chars.next());
            }
            (Some(q), c) => {
                current.push(c);
                if c == q {
                    quote = None;
                }
            }
            (None, '\'' | '"' | '`') => {
                quote = Some(c);
                current.push(c);
            }
            (None, ';') => done.push((std::mem::take(&mut current), false)),
            (None, '\\') if matches!(chars.peek(), Some('G' | 'g')) => {
                let down = chars.next() == Some('G');
                done.push((std::mem::take(&mut current), down));
            }
            (None, c) => current.push(c),
        }
    }
    (done, current)
}

impl FakeShell {
    /// Whether a client started now can hold the terminal: the session is typing at a prompt and
    /// the command is not part of a script or a pipeline.
    fn can_prompt(&self) -> bool {
        self.stdout_is_terminal()
            && self.context == ShellContext::LoginInteractive
            && self.tty_input
            && self.client.is_none()
            && !matches!(self.stdin, Stdin::Data { .. })
    }

    fn is_this_host(&self, host: Option<&str>) -> bool {
        host.is_none_or(|h| {
            matches!(
                h,
                "localhost" | "127.0.0.1" | "::1" | "0.0.0.0" | "172.31.16.42"
            ) || h == self.hostname
        })
    }

    fn mysql_session(&self, plan: &MysqlArgs) -> Session {
        // `/root/.my.cnf` names the user when the command does not.
        let user = plan.user.as_deref().unwrap_or("root");
        Session::new(self.ctx.source_ip, user, MYSQL_CONNECTION)
    }

    pub(super) fn cmd_mysql(&mut self, parts: &[&str]) -> CommandResult {
        let args = parts.get(1..).unwrap_or(&[]);
        if args.iter().any(|a| matches!(*a, "-V" | "--version")) {
            return CommandResult::stdout(format!(
                "mysql  Ver 14.14 Distrib {VERSION}, for Linux (x86_64) using  EditLine wrapper\n"
            ));
        }
        let plan = mysql_args(args);
        let mut result = CommandResult::silent(0);
        if password_on_line(args) {
            result.append(CommandResult::stderr(
                0,
                format!("mysql: {PASSWORD_WARNING}"),
            ));
        }
        if !self.is_this_host(plan.host.as_deref()) {
            let host = plan.host.as_deref().unwrap_or_default();
            result.append(CommandResult::stderr(
                1,
                format!("ERROR 2003 (HY000): Can't connect to MySQL server on '{host}' (110)\n"),
            ));
            return result;
        }
        let mut session = self.mysql_session(&plan);
        if let Some(name) = plan.database.as_ref().or(plan.operands.first())
            && let Answer::Error { code, state, text } = session.use_database(name)
        {
            result.append(CommandResult::stderr(
                1,
                format!("ERROR {code} ({state}): {text}\n"),
            ));
            return result;
        }
        let script = match plan.execute {
            Some(script) => script,
            None if self.can_prompt() => {
                if plan.ask {
                    self.client = Some(Box::new(Client::Password(session)));
                } else {
                    result.append(CommandResult::stdout(greeting()));
                    self.client = Some(Box::new(Client::Mysql {
                        session,
                        open: String::new(),
                    }));
                }
                return result;
            }
            None => {
                let bytes = self.stdin.take(SCRIPT_MAX);
                self.pay_for_read(len_u64(bytes.len()));
                String::from_utf8_lossy(&bytes).into_owned()
            }
        };
        let (mut run, rest) = statements(&script);
        run.push((rest, false));
        let table = self.stdout_is_terminal();
        for (sql, down) in run
            .iter()
            .filter(|(s, _)| !s.trim().is_empty())
            .take(STATEMENTS_MAX)
        {
            if !self.charge_work(len_u64(sql.len())) {
                return stopped();
            }
            match session.run(sql) {
                Answer::Ok { .. } => {}
                Answer::Rows { rows, .. } if rows.is_empty() => {}
                Answer::Rows { columns, rows } => {
                    let text = if *down {
                        vertical(&columns, &rows)
                    } else if table {
                        boxed(&columns, &rows)
                    } else {
                        tabbed(&columns, &rows, !plan.no_header)
                    };
                    result.append(CommandResult::stdout(text));
                }
                Answer::Error { code, state, text } => {
                    result.append(CommandResult::stderr(
                        1,
                        format!("ERROR {code} ({state}) at line 1: {text}\n"),
                    ));
                    return result;
                }
            }
        }
        result
    }

    pub(super) fn cmd_mysqldump(&mut self, parts: &[&str]) -> CommandResult {
        let args = parts.get(1..).unwrap_or(&[]);
        let plan = mysql_args(args);
        let mut result = CommandResult::silent(0);
        if password_on_line(args) {
            result.append(CommandResult::stderr(
                0,
                format!("mysqldump: {PASSWORD_WARNING}"),
            ));
        }
        let everything = args.iter().any(|a| matches!(*a, "--all-databases" | "-A"));
        let database = plan.operands.first().map(String::as_str);
        match database {
            None if !everything => result.append(CommandResult::stderr(
                1,
                "Usage: mysqldump [OPTIONS] database [tables]\n\
                 OR     mysqldump [OPTIONS] --databases [OPTIONS] DB1 [DB2 DB3...]\n\
                 OR     mysqldump [OPTIONS] --all-databases [OPTIONS]\n\
                 For more options, use mysqldump --help\n",
            )),
            Some(name) if name != decoy::DATABASE && !everything => {
                result.append(CommandResult::stderr(
                    2,
                    format!(
                        "mysqldump: Got error: 1049: Unknown database '{name}' when selecting the database\n"
                    ),
                ));
            }
            _ => {
                let mut tables = decoy::tables(self.ctx.source_ip, Place::Database);
                let wanted = plan.operands.get(1..).unwrap_or(&[]);
                if !everything && !wanted.is_empty() {
                    tables.retain(|t| wanted.iter().any(|w| w == t.name));
                }
                // The stored export was made yesterday; this one was made now.
                let dump = decoy::sql_dump(&tables);
                let body = dump.split("-- Dump completed on").next().unwrap_or("");
                result.append(CommandResult::stdout(format!(
                    "{body}-- Dump completed on {}\n",
                    (self.clock)().format("%Y-%m-%d %H:%M:%S")
                )));
            }
        }
        result
    }

    pub(super) fn cmd_redis_cli(&mut self, parts: &[&str]) -> CommandResult {
        let mut words = parts.get(1..).unwrap_or(&[]).iter().copied();
        let mut host = None;
        let mut command: Vec<&str> = Vec::new();
        while let Some(word) = words.next() {
            match word {
                "-v" | "--version" => return CommandResult::stdout("redis-cli 7.2.4\n"),
                "-h" => host = words.next(),
                "-p" | "-a" | "-n" | "-u" | "--user" | "--pass" => {
                    words.next();
                }
                _ if word.starts_with('-') => {}
                first => {
                    command.push(first);
                    command.extend(words.by_ref());
                }
            }
        }
        if !self.is_this_host(host) {
            return CommandResult::stderr(
                1,
                format!(
                    "Could not connect to Redis at {}:6379: Connection timed out\n",
                    host.unwrap_or_default()
                ),
            );
        }
        let mut keys = decoy::cache(self.ctx.source_ip);
        let tty = self.stdout_is_terminal();
        if !command.is_empty() {
            return CommandResult::stdout(redis(&mut keys, &command, tty));
        }
        if self.can_prompt() {
            self.client = Some(Box::new(Client::Redis(keys)));
            return CommandResult::silent(0);
        }
        let bytes = self.stdin.take(SCRIPT_MAX);
        self.pay_for_read(len_u64(bytes.len()));
        let mut out = String::new();
        for line in String::from_utf8_lossy(&bytes).lines().take(STATEMENTS_MAX) {
            let words: Vec<&str> = line.split_whitespace().collect();
            if !words.is_empty() {
                out.push_str(&redis(&mut keys, &words, false));
            }
        }
        CommandResult::stdout(out)
    }

    /// The prompt of the client the terminal is at.
    pub(super) fn client_prompt(&self) -> Option<&'static str> {
        Some(match self.client.as_deref()? {
            Client::Password(_) => "Enter password: ",
            Client::Mysql { open, .. } if !open.is_empty() => "    -> ",
            Client::Mysql { .. } => "mysql> ",
            Client::Redis(_) => "127.0.0.1:6379> ",
        })
    }

    /// Whether the next line typed is a password: a sensor must not echo it or keep its bytes.
    pub fn hides_input(&self) -> bool {
        matches!(self.client.as_deref(), Some(Client::Password(_)))
    }

    /// Answer the line typed at `Enter password:`, or `None` when none was asked for. The password
    /// is compared with the canaries and dropped here, before anything records a line. Any one is
    /// let in, as the MySQL sensor lets any login in. Only a canary leaves an event.
    pub(super) fn take_password(
        &mut self,
        line: &[u8],
    ) -> Option<(CommandResult, Vec<SensorEvent>)> {
        if !self.hides_input() {
            return None;
        }
        let Client::Password(session) = *self.client.take()? else {
            return None;
        };
        self.client = Some(Box::new(Client::Mysql {
            session,
            open: String::new(),
        }));
        let events = canary::recognise(line)
            .map(|hit| {
                let mut event = self.command_event(serde_json::json!({
                    "protocol_label": self.ctx.protocol_label,
                    "command": "<password typed at the mysql prompt>",
                }));
                canary::record(&mut event.metadata, &hit);
                event
            })
            .into_iter()
            .collect();
        Some((CommandResult::stdout(greeting()), events))
    }

    /// One line typed at a client's prompt.
    pub(super) fn client_line(&mut self, line: &str) -> CommandResult {
        // An unfinished statement is read again with each line added to it.
        let (id, open) = match self.client.as_deref() {
            Some(Client::Mysql { open, .. }) => (HandlerId::Mysql, open.len()),
            _ => (HandlerId::RedisCli, 0),
        };
        if !self.charge_work(len_u64(line.len().saturating_add(open))) {
            return stopped();
        }
        self.trace_open(&[], ParseNode::Simple, id);
        let result = self.client_reply(line);
        self.trace_close(result.status);
        result
    }

    fn client_reply(&mut self, line: &str) -> CommandResult {
        let line = line.trim_end_matches(['\r', '\n']);
        let word = line.trim().trim_end_matches(';').trim();
        let leaves = |w: &str| w.eq_ignore_ascii_case("exit") || w.eq_ignore_ascii_case("quit");
        let mut client = match self.client.take() {
            Some(client) => client,
            None => return CommandResult::silent(0),
        };
        let out = match client.as_mut() {
            Client::Password(_) => String::new(),
            Client::Redis(keys) => {
                if leaves(word) {
                    return CommandResult::silent(0);
                }
                let words: Vec<&str> = line.split_whitespace().collect();
                if words.is_empty() {
                    String::new()
                } else {
                    redis(keys, &words, true)
                }
            }
            Client::Mysql { session, open } => {
                if open.is_empty() && (leaves(word) || word == "\\q") {
                    return CommandResult::stdout("Bye\n");
                }
                let first = word.split_whitespace().next().unwrap_or("");
                if word.ends_with("\\c") {
                    open.clear();
                    String::new()
                } else if open.is_empty() && matches!(word, "help" | "\\h" | "?") {
                    "\nFor information about MySQL products and services, visit:\n   http://www.mysql.com/\n\n"
                        .to_string()
                } else if open.is_empty() && first.eq_ignore_ascii_case("use") {
                    // The one statement the client ends at the line, `;` or not.
                    interactive(&session.run(word), false, word)
                } else {
                    open.push_str(line);
                    open.push('\n');
                    if len_u64(open.len()) > SCRIPT_MAX {
                        open.clear();
                        "ERROR 2020 (HY000): Got packet bigger than 'max_allowed_packet' bytes\n"
                            .to_string()
                    } else {
                        let (done, rest) = statements(open);
                        *open = if rest.trim().is_empty() {
                            String::new()
                        } else {
                            rest
                        };
                        done.iter()
                            .take(STATEMENTS_MAX)
                            .map(|(sql, down)| {
                                if sql.trim().is_empty() {
                                    "ERROR: \nNo query specified\n\n".to_string()
                                } else {
                                    interactive(&session.run(sql), *down, sql)
                                }
                            })
                            .collect()
                    }
                }
            }
        };
        self.client = Some(client);
        CommandResult::stdout(out)
    }

    /// The version and self-test options of the portal's servers. Started any other way they say
    /// nothing, as a daemon does.
    pub(super) fn cmd_portal_server(&mut self, parts: &[&str]) -> CommandResult {
        let name = super::command_basename(parts.first().copied().unwrap_or(""));
        let args = parts.get(1..).unwrap_or(&[]);
        let version = args.iter().any(|a| matches!(*a, "-v" | "-V" | "--version"));
        match (name, version) {
            ("nginx", true) => CommandResult::stderr(0, "nginx version: nginx/1.18.0 (Ubuntu)\n"),
            ("nginx", false) if args.contains(&"-t") => CommandResult::stderr(
                0,
                "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\n\
                 nginx: configuration file /etc/nginx/nginx.conf test is successful\n",
            ),
            ("php", true) => CommandResult::stdout(
                "PHP 8.1.2-1ubuntu2.22 (cli) (built: Jul 15 2025 12:11:22) (NTS)\n\
                 Copyright (c) The PHP Group\n\
                 Zend Engine v4.1.2, Copyright (c) Zend Technologies\n    \
                 with Zend OPcache v8.1.2-1ubuntu2.22, Copyright (c), by Zend Technologies\n",
            ),
            ("mysqld", true) => CommandResult::stdout(format!(
                "mysqld  Ver {VERSION} for Linux on x86_64 (MySQL Community Server (GPL))\n"
            )),
            ("redis-server", true) => CommandResult::stdout(
                "Redis server v=7.2.4 sha=00000000:0 malloc=jemalloc-5.3.0 bits=64 \
                 build=9f1c2d7b5a3e8046\n",
            ),
            _ => CommandResult::silent(0),
        }
    }
}

fn greeting() -> String {
    format!(
        "Welcome to the MySQL monitor.  Commands end with ; or \\g.\n\
         Your MySQL connection id is {MYSQL_CONNECTION}\n\
         Server version: {VERSION} MySQL Community Server (GPL)\n\n\
         Type 'help;' or '\\h' for help. Type '\\c' to clear the current input statement.\n\n"
    )
}

/// A result as the client writes it to a pipe.
fn tabbed(columns: &[String], rows: &[Row], header: bool) -> String {
    let mut out = String::new();
    if header {
        out.push_str(&columns.join("\t"));
        out.push('\n');
    }
    for row in rows {
        let cells: Vec<String> = row
            .iter()
            .map(|c| {
                c.as_deref()
                    .unwrap_or("NULL")
                    .replace('\\', "\\\\")
                    .replace('\n', "\\n")
                    .replace('\t', "\\t")
            })
            .collect();
        out.push_str(&cells.join("\t"));
        out.push('\n');
    }
    out
}

/// One Redis command over `keys`, printed as `redis-cli` prints a reply: typed at a terminal, raw
/// to a pipe.
fn redis(keys: &mut Vec<(String, String)>, words: &[&str], tty: bool) -> String {
    let status = |s: &str| format!("{s}\n");
    let number = |n: usize| {
        if tty {
            format!("(integer) {n}\n")
        } else {
            format!("{n}\n")
        }
    };
    let bulk = |s: &str| {
        if tty {
            format!("\"{}\"\n", s.replace('\\', "\\\\").replace('"', "\\\""))
        } else {
            format!("{s}\n")
        }
    };
    let error = |s: String| {
        if tty {
            format!("(error) {s}\n")
        } else {
            format!("{s}\n")
        }
    };
    let command = words.first().copied().unwrap_or("").to_ascii_uppercase();
    let key = words.get(1).map(|k| k.trim_matches('"'));
    match (command.as_str(), key) {
        ("PING", None) => status("PONG"),
        ("PING" | "ECHO", Some(text)) => bulk(text),
        ("CONFIG", Some(verb)) if verb.eq_ignore_ascii_case("get") => {
            let value = match words.get(2).copied().unwrap_or("") {
                "dir" => "/var/lib/redis",
                "dbfilename" => "dump.rdb",
                "port" => "6379",
                "protected-mode" => "no",
                "requirepass" => "",
                _ => return (if tty { "(empty array)\n" } else { "\n" }).to_string(),
            };
            let name = words.get(2).copied().unwrap_or("");
            if tty {
                format!("1) {}2) {}", bulk(name), bulk(value))
            } else {
                format!("{name}\n{value}\n")
            }
        }
        ("AUTH" | "SELECT" | "SAVE" | "CONFIG", Some(_)) | ("SAVE", None) => status("OK"),
        ("BGSAVE", _) => status("Background saving started"),
        ("DBSIZE", _) => number(keys.len()),
        ("KEYS", Some(pattern)) => {
            let prefix = pattern.split('*').next().unwrap_or("");
            let mut out = String::new();
            let found = keys
                .iter()
                .filter(|(k, _)| k.starts_with(prefix) && (pattern.contains('*') || k == pattern));
            for (i, (name, _)) in found.enumerate() {
                if tty {
                    out.push_str(&format!("{}) ", i.saturating_add(1)));
                }
                out.push_str(&bulk(name));
            }
            if out.is_empty() {
                (if tty { "(empty array)\n" } else { "\n" }).to_string()
            } else {
                out
            }
        }
        ("GET", Some(name)) => match keys.iter().find(|(k, _)| k == name) {
            Some((_, value)) => bulk(value),
            None => (if tty { "(nil)\n" } else { "\n" }).to_string(),
        },
        ("TYPE", Some(name)) => status(if keys.iter().any(|(k, _)| k == name) {
            "string"
        } else {
            "none"
        }),
        ("SET", Some(name)) if words.len() > 2 => {
            let value = words.get(2..).unwrap_or(&[]).join(" ");
            keys.retain(|(k, _)| k != name);
            if keys.len() < KEYS_MAX {
                keys.push((name.to_string(), value.trim_matches('"').to_string()));
            }
            status("OK")
        }
        ("DEL", Some(_)) => {
            let before = keys.len();
            keys.retain(|(k, _)| !words.iter().skip(1).any(|w| w == k));
            number(before.saturating_sub(keys.len()))
        }
        ("FLUSHALL" | "FLUSHDB", _) => {
            keys.clear();
            status("OK")
        }
        ("INFO", _) => format!(
            "# Server\nredis_version:7.2.4\nredis_mode:standalone\narch_bits:64\ntcp_port:6379\n\n\
             # Keyspace\ndb0:keys={},expires=0,avg_ttl=0\n",
            keys.len()
        ),
        ("KEYS" | "GET" | "SET" | "DEL" | "TYPE" | "AUTH" | "ECHO" | "SELECT" | "CONFIG", _) => {
            error(format!(
                "ERR wrong number of arguments for '{}' command",
                command.to_ascii_lowercase()
            ))
        }
        _ => {
            let rest: String = words
                .iter()
                .skip(1)
                .take(16)
                .map(|w| format!("'{w}' "))
                .collect();
            error(format!(
                "ERR unknown command '{}', with args beginning with: {rest}",
                words.first().copied().unwrap_or("")
            ))
        }
    }
}
