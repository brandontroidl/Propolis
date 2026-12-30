//! `mysql`, `mysqldump`, `psql` and `redis-cli` in the fake shell, over the made-up portal the
//! MySQL, PostgreSQL and Redis sensors serve ([`crate::decoy`], [`crate::decoy_sql`],
//! [`crate::decoy_pg`]). Nothing connects anywhere: a host that is not this one is unreachable.
//! What one client changes the next one finds changed, in the same shell ([`Servers`]) or, on a
//! sensor, when the same address is back ([`crate::returning`]).
//!
//! At a terminal `mysql`, `psql` and `redis-cli` open their own prompt. [`FakeShell::client_line`] then
//! takes each line in the shell's place, until the client's own `exit`; every line is still one
//! command event.
//!
//! **A typed password is never recorded.** `mysql -p` and `psql -h` ask for one, and the line that answers is
//! compared with the planted canaries and dropped before any event exists
//! ([`FakeShell::take_password`]); a sensor neither echoes nor captures it
//! ([`FakeShell::hides_input`]). A password on the command line (`-pSECRET`) is part of the
//! command, as for every other command.
#![deny(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use super::account::Account;
use super::registry::Registry;
use super::texttools::stopped;
use super::trace::ParseNode;
use super::{CommandResult, FakeShell, HandlerId, ShellContext, ShellFlavor, Stdin, len_u64};
use crate::canary;
use crate::decoy;
use crate::decoy_pg;
use crate::decoy_sql::{Answer, Row, Session, VERSION};
use crate::returning;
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
    r.register_if("psql", ubuntu, HandlerId::Psql, FakeShell::cmd_psql);
    for name in ["pg_dump", "pg_dumpall"] {
        r.register_if(name, ubuntu, HandlerId::PgDump, FakeShell::cmd_pg_dump);
    }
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
    /// A client is waiting for a password, and then is the one it holds.
    Password {
        prompt: String,
        then: Box<Client>,
    },
    Psql {
        session: decoy_pg::Session,
        open: String,
    },
    Mysql {
        session: Session,
        /// The lines of a statement not finished yet.
        open: String,
    },
    Redis(Vec<(String, String)>),
    /// `su`, which opens its shell once it has the password.
    Su {
        account: Account,
        login: bool,
    },
}

/// The three servers as this shell's clients left them.
#[derive(Debug, Clone, Default)]
pub(super) struct Servers {
    mysql: Option<Session>,
    postgres: Option<decoy_pg::Session>,
    redis: Option<Vec<(String, String)>>,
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

    /// Ask for a password with `prompt`, and then be `then`. False where nobody can type one.
    pub(super) fn ask_password(&mut self, prompt: String, then: Client) -> bool {
        let can = self.can_prompt();
        if can {
            self.client = Some(Box::new(Client::Password {
                prompt,
                then: Box::new(then),
            }));
        }
        can
    }

    fn keep_mysql(&mut self, server: Session) {
        if server.changes() != (0, 0, 0) {
            returning::MYSQL.put(self.ctx.source_ip, &server);
        }
        self.servers.mysql = Some(server);
    }

    fn keep_postgres(&mut self, server: decoy_pg::Session) {
        if server.changes().is_some_and(|n| n > 0) {
            returning::POSTGRES.put(self.ctx.source_ip, &server);
        }
        self.servers.postgres = Some(server);
    }

    fn keep_redis(&mut self, keys: Vec<(String, String)>) {
        if keys != decoy::cache(self.ctx.source_ip) {
            returning::REDIS_CLI.put(self.ctx.source_ip, &keys);
        }
        self.servers.redis = Some(keys);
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
        let kept = returning::MYSQL.get(self.ctx.source_ip);
        match kept.as_ref().or(self.servers.mysql.as_ref()) {
            Some(server) => server.reconnected(user),
            None => Session::new(self.ctx.source_ip, user, MYSQL_CONNECTION),
        }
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
                    self.client = Some(Box::new(Client::Password {
                        prompt: "Enter password: ".to_string(),
                        then: Box::new(Client::Mysql {
                            session,
                            open: String::new(),
                        }),
                    }));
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
                    break;
                }
            }
        }
        self.keep_mysql(session);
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
                let mut tables = self.mysql_session(&plan).portal();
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
        let mut keys = returning::REDIS_CLI
            .get(self.ctx.source_ip)
            .or_else(|| self.servers.redis.clone())
            .unwrap_or_else(|| decoy::cache(self.ctx.source_ip));
        let tty = self.stdout_is_terminal();
        if !command.is_empty() {
            let out = redis(&mut keys, &command, tty);
            self.keep_redis(keys);
            return CommandResult::stdout(out);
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
        self.keep_redis(keys);
        CommandResult::stdout(out)
    }

    /// The prompt of the client the terminal is at.
    pub(super) fn client_prompt(&self) -> Option<String> {
        Some(match self.client.as_deref()? {
            Client::Password { prompt, .. } => prompt.clone(),
            Client::Psql { session, open } => format!(
                "{}{}{}# ",
                session.database,
                if open.is_empty() { "=" } else { "-" },
                match session.block {
                    decoy_pg::Block::Idle => "",
                    decoy_pg::Block::Open => "*",
                    decoy_pg::Block::Failed => "!",
                }
            ),
            Client::Mysql { open, .. } if !open.is_empty() => "    -> ".to_string(),
            Client::Mysql { .. } => "mysql> ".to_string(),
            Client::Redis(_) => "127.0.0.1:6379> ".to_string(),
            Client::Su { .. } => String::new(),
        })
    }

    /// Whether the next line typed is a password: a sensor must not echo it or keep its bytes.
    pub fn hides_input(&self) -> bool {
        matches!(self.client.as_deref(), Some(Client::Password { .. }))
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
        let Client::Password { then, .. } = *self.client.take()? else {
            return None;
        };
        let (client, greeting) = match *then {
            Client::Su { account, login } => ("su", self.enter_account(account, login)),
            next => {
                let (name, greeting) = match next {
                    Client::Psql { .. } => ("psql", psql_greeting()),
                    _ => ("mysql", greeting()),
                };
                self.client = Some(Box::new(next));
                (name, CommandResult::stdout(greeting))
            }
        };
        let events = canary::recognise(line)
            .map(|hit| {
                let mut event = self.command_event(serde_json::json!({
                    "protocol_label": self.ctx.protocol_label,
                    "command": format!("<password typed at the {client} prompt>"),
                }));
                canary::record(&mut event.metadata, &hit);
                event
            })
            .into_iter()
            .collect();
        Some((greeting, events))
    }

    /// One line typed at a client's prompt.
    pub(super) fn client_line(&mut self, line: &str) -> CommandResult {
        // An unfinished statement is read again with each line added to it.
        let (id, open) = match self.client.as_deref() {
            Some(Client::Mysql { open, .. }) => (HandlerId::Mysql, open.len()),
            Some(Client::Psql { open, .. }) => (HandlerId::Psql, open.len()),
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
            Client::Password { .. } | Client::Su { .. } => String::new(),
            Client::Psql { session, open } => {
                let lone = open.is_empty();
                if lone && (leaves(word) || word == "\\q") {
                    self.keep_postgres(session.clone());
                    return CommandResult::silent(0);
                }
                if lone && let Some(command) = word.strip_prefix("\\!") {
                    let result = self.run_input(command);
                    self.client = Some(client);
                    return result;
                }
                if word.starts_with('\\') {
                    open.clear();
                    psql_command(session, word)
                } else {
                    open.push_str(line);
                    open.push('\n');
                    let (done, rest) = statements(open);
                    *open = if rest.trim().is_empty() || len_u64(rest.len()) > SCRIPT_MAX {
                        String::new()
                    } else {
                        rest.trim_start().to_string()
                    };
                    let mut out = String::new();
                    for (sql, _) in done.iter().take(STATEMENTS_MAX) {
                        let (text, errors, _) =
                            psql_run(session, sql.trim_start(), Style::default());
                        out.push_str(&text);
                        out.push_str(&errors);
                    }
                    out
                }
            }
            Client::Redis(keys) => {
                if leaves(word) {
                    self.keep_redis(std::mem::take(keys));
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
                    self.keep_mysql(session.clone());
                    return CommandResult::stdout("Bye\n");
                }
                let escape = word
                    .strip_prefix("\\!")
                    .or_else(|| word.strip_prefix("system "))
                    .filter(|_| open.is_empty());
                if let Some(command) = escape {
                    let result = self.run_input(command);
                    self.client = Some(client);
                    return result;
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

    /// Connect as `plan` says: the session, and whether a password has to be asked for.
    fn pg_connect(
        &mut self,
        tool: &str,
        plan: &PsqlArgs,
    ) -> Result<(decoy_pg::Session, bool), CommandResult> {
        let variable = |name: &str| self.state().get(name).map(str::to_string);
        let user = plan
            .user
            .clone()
            .or_else(|| variable("PGUSER"))
            .unwrap_or_else(|| self.account_name());
        let host = plan
            .host
            .clone()
            .or_else(|| variable("PGHOST"))
            .filter(|h| !h.starts_with('/'));
        let status = if tool == "psql" { 2 } else { 1 };
        if !self.is_this_host(host.as_deref()) {
            let host = host.unwrap_or_default();
            return Err(CommandResult::stderr(
                status,
                format!(
                    "{tool}: error: connection to server at \"{host}\", port 5432 failed: Connection timed out\n\
                     \tIs the server running on that host and accepting TCP/IP connections?\n"
                ),
            ));
        }
        if host.is_none() && user == "root" {
            // The socket trusts whoever asks, and there is no role by root's name.
            return Err(CommandResult::stderr(
                status,
                format!(
                    "{tool}: error: connection to server on socket \"/var/run/postgresql/.s.PGSQL.5432\" failed: FATAL:  role \"root\" does not exist\n"
                ),
            ));
        }
        let database = plan
            .database
            .clone()
            .or_else(|| variable("PGDATABASE"))
            .unwrap_or_else(|| user.clone());
        let asks = host.is_some() && !plan.password && variable("PGPASSWORD").is_none();
        let kept = returning::POSTGRES.get(self.ctx.source_ip);
        let session = match kept.as_ref().or(self.servers.postgres.as_ref()) {
            Some(server) => server.reconnected(&user, &database),
            None => decoy_pg::Session::new(self.ctx.source_ip, &user, &database, PG_BACKEND),
        };
        Ok((session, asks))
    }

    /// `pg_dump [-s|-a] [-t TABLE]... [-f FILE] [DATABASE]`, and `pg_dumpall`. Always the plain
    /// script, whatever `-F` asks for.
    pub(super) fn cmd_pg_dump(&mut self, parts: &[&str]) -> CommandResult {
        let tool = super::command_basename(parts.first().copied().unwrap_or("pg_dump")).to_string();
        let args = parts.get(1..).unwrap_or(&[]);
        if args.iter().any(|a| matches!(*a, "-V" | "--version")) {
            return CommandResult::stdout(format!("{tool} (PostgreSQL) {}\n", decoy_pg::VERSION));
        }
        let everything = tool == "pg_dumpall";
        let (mut schema, mut data, mut file) = (true, true, None);
        let mut tables = Vec::new();
        // What is left names the connection, as for `psql`.
        let mut rest = Vec::new();
        let mut words = args.iter().copied();
        while let Some(word) = words.next() {
            let (flag, value) = match word.split_once('=') {
                Some((flag, value)) if word.starts_with("--") => (flag, Some(value)),
                _ if word.len() > 2 && word.starts_with('-') && !word.starts_with("--") => {
                    match word.split_at_checked(2) {
                        Some((flag, value)) => (flag, Some(value)),
                        None => (word, None),
                    }
                }
                _ => (word, None),
            };
            match flag {
                "-s" | "--schema-only" => data = false,
                "-a" | "--data-only" => schema = false,
                "-t" | "--table" => {
                    tables.extend(value.or_else(|| words.next()).map(str::to_string))
                }
                "-f" | "--file" => file = value.or_else(|| words.next()).map(str::to_string),
                "-F" | "--format" | "-Z" | "-n" | "-N" | "-T" | "-j" | "-E" if value.is_none() => {
                    words.next();
                }
                "-F" | "--format" | "-Z" | "-n" | "-N" | "-T" | "-j" | "-E" | "-c" | "-C"
                | "-O" | "-x" | "-v" | "-w" | "-W" | "-b" => {}
                "-U" | "-h" | "-p" | "-d" => {
                    rest.push(flag);
                    rest.extend(value.or_else(|| words.next()));
                }
                _ => rest.push(word),
            }
        }
        let plan = psql_args(&rest);
        let (mut session, asks) = match self.pg_connect(&tool, &plan) {
            Ok(connected) => connected,
            Err(refused) => return refused,
        };
        if asks && !self.can_prompt() {
            return CommandResult::stderr(
                1,
                format!(
                    "{tool}: error: connection to server at \"localhost\" (127.0.0.1), port 5432 failed: fe_sendauth: no password supplied\n"
                ),
            );
        }
        let mut out = String::new();
        if everything {
            out.push_str(
                "--\n-- PostgreSQL database cluster dump\n--\n\n\
                 SET default_transaction_read_only = off;\n\n\
                 SET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\n\n\
                 --\n-- Roles\n--\n\n",
            );
            for (role, may) in [("deploy", "NO"), ("postgres", "")] {
                out.push_str(&format!(
                    "CREATE ROLE {role};\n\
                     ALTER ROLE {role} WITH {may}SUPERUSER INHERIT {may}CREATEROLE {may}CREATEDB LOGIN {may}REPLICATION {may}BYPASSRLS PASSWORD '{}';\n",
                    decoy::md5_text(role)
                ));
            }
            out.push_str("\n\n");
            for name in session.databases() {
                if name.starts_with("template") {
                    continue;
                }
                session.database.clone_from(&name);
                out.push_str(&format!("\\connect {name}\n\n"));
                out.push_str(&session.dump(&[], schema, data).unwrap_or_default());
            }
            out.push_str("--\n-- PostgreSQL database cluster dump complete\n--\n\n");
        } else {
            match session.dump(&tables, schema, data) {
                Some(dump) => out = dump,
                None => {
                    return CommandResult::stderr(
                        1,
                        format!("{tool}: error: no matching tables were found\n"),
                    );
                }
            }
        }
        if !self.charge_work(len_u64(out.len())) {
            return stopped();
        }
        match file {
            Some(file) => {
                let path = self.resolve_logical(&file);
                match self.traced_write_file(&path, out.as_bytes()) {
                    Ok(()) => CommandResult::silent(0),
                    Err(error) => CommandResult::stderr(
                        1,
                        format!(
                            "{tool}: error: could not open output file \"{file}\": {}\n",
                            super::budget_refusal_text(&error)
                                .unwrap_or("No such file or directory")
                        ),
                    ),
                }
            }
            None => CommandResult::stdout(out),
        }
    }

    pub(super) fn cmd_psql(&mut self, parts: &[&str]) -> CommandResult {
        let args = parts.get(1..).unwrap_or(&[]);
        if args.iter().any(|a| matches!(*a, "-V" | "--version")) {
            return CommandResult::stdout(format!("psql (PostgreSQL) {}\n", decoy_pg::VERSION));
        }
        let plan = psql_args(args);
        let (mut session, asks) = match self.pg_connect("psql", &plan) {
            Ok(connected) => connected,
            Err(refused) => return refused,
        };
        let user = session.user().to_string();
        let style = Style {
            bare: plan.bare,
            plain: plan.plain,
        };
        let mut commands = plan.commands;
        if commands.is_empty() {
            if self.can_prompt() {
                let client = Client::Psql {
                    session,
                    open: String::new(),
                };
                if asks {
                    self.ask_password(format!("Password for user {user}: "), client);
                    return CommandResult::silent(0);
                }
                self.client = Some(Box::new(client));
                return CommandResult::stdout(psql_greeting());
            }
            let bytes = match plan.file {
                Some(path) => {
                    let path = self.resolve_logical(&path);
                    match self.read_charged(&path, SCRIPT_MAX) {
                        Some(Ok(bytes)) => bytes,
                        Some(Err(_)) => {
                            return CommandResult::stderr(
                                1,
                                format!("psql: error: {path}: No such file or directory\n"),
                            );
                        }
                        None => return stopped(),
                    }
                }
                None => {
                    let bytes = self.stdin.take(SCRIPT_MAX);
                    self.pay_for_read(len_u64(bytes.len()));
                    bytes
                }
            };
            // A line that starts with a backslash is the client's own; the rest is SQL.
            let mut sql = String::new();
            for line in String::from_utf8_lossy(&bytes).lines() {
                if line.starts_with('\\') {
                    commands.push(std::mem::take(&mut sql));
                    commands.push(line.to_string());
                } else {
                    sql.push_str(line);
                    sql.push('\n');
                }
            }
            commands.push(sql);
        }
        let mut result = CommandResult::silent(0);
        for command in commands.iter().filter(|c| !c.trim().is_empty()) {
            if !self.charge_work(len_u64(command.len())) {
                return stopped();
            }
            if command.trim_start().starts_with('\\') {
                result.append(CommandResult::stdout(psql_command(
                    &mut session,
                    command.trim(),
                )));
                continue;
            }
            let (mut run, rest) = statements(command);
            run.push((rest, false));
            for (sql, _) in run
                .iter()
                .filter(|(s, _)| !s.trim().is_empty())
                .take(STATEMENTS_MAX)
            {
                let (text, errors, failed) = psql_run(&mut session, sql.trim_start(), style);
                result.append(CommandResult::stdout(text));
                result.append(CommandResult::stderr(u8::from(failed), errors));
            }
        }
        self.keep_postgres(session);
        result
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

const PG_BACKEND: u32 = 2_209;

#[derive(Default)]
struct PsqlArgs {
    user: Option<String>,
    host: Option<String>,
    database: Option<String>,
    commands: Vec<String>,
    file: Option<String>,
    /// The address on the command line carried a password.
    password: bool,
    bare: bool,
    plain: bool,
}

/// How `psql` prints a result: `-t` leaves out its frame, `-A` its padding.
#[derive(Clone, Copy, Default)]
struct Style {
    bare: bool,
    plain: bool,
}

fn psql_args(args: &[&str]) -> PsqlArgs {
    let mut plan = PsqlArgs::default();
    let mut operands = Vec::new();
    let mut words = args.iter().copied();
    while let Some(word) = words.next() {
        let (flag, mut value) = if let Some(long) = word.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (long, None),
            };
            let flag = match name {
                "username" => 'U',
                "host" => 'h',
                "dbname" => 'd',
                "command" => 'c',
                "file" => 'f',
                "port" => 'p',
                "list" => 'l',
                "tuples-only" => 't',
                "no-align" => 'A',
                _ => ' ',
            };
            (flag, value)
        } else if let Some(short) = word.strip_prefix('-').filter(|s| !s.is_empty()) {
            // `-tAc 'select 1'`: the last letter may take a value.
            let mut flags = short.chars();
            let mut flag = flags.next().unwrap_or(' ');
            while matches!(flag, 't' | 'A' | 'q' | 'X' | 'w' | 'W' | 'x' | '1' | 'l') {
                plan.bare |= flag == 't';
                plan.plain |= flag == 'A';
                if flag == 'l' {
                    plan.commands.push("\\l".to_string());
                }
                flag = flags.next().unwrap_or(' ');
            }
            let rest = flags.as_str();
            (flag, (!rest.is_empty()).then(|| rest.to_string()))
        } else {
            operands.push(word.to_string());
            continue;
        };
        if value.is_none() && matches!(flag, 'U' | 'h' | 'd' | 'c' | 'f' | 'p' | 'v' | 'F' | 'P') {
            value = words.next().map(str::to_string);
        }
        match flag {
            'U' => plan.user = value,
            'h' => plan.host = value,
            'd' => operands.insert(0, value.unwrap_or_default()),
            'c' => plan.commands.extend(value),
            'f' => plan.file = value,
            'l' => plan.commands.push("\\l".to_string()),
            't' => plan.bare = true,
            'A' => plan.plain = true,
            _ => {}
        }
    }
    let mut operands = operands.into_iter();
    if let Some(first) = operands.next() {
        let address = first
            .strip_prefix("postgresql://")
            .or_else(|| first.strip_prefix("postgres://"));
        if let Some(address) = address {
            let (login, place) = address.rsplit_once('@').unwrap_or(("", address));
            let (user, password) = login.split_once(':').unwrap_or((login, ""));
            let (host, database) = place.split_once('/').unwrap_or((place, ""));
            let some = |v: &str| (!v.is_empty()).then(|| v.to_string());
            plan.user = some(user).or(plan.user);
            plan.password = !password.is_empty();
            plan.host = some(host.split(':').next().unwrap_or(""));
            plan.database = some(database.split('?').next().unwrap_or(""));
        } else {
            plan.database = Some(first);
        }
    }
    if plan.user.is_none() {
        plan.user = operands.next();
    }
    plan
}

fn psql_greeting() -> String {
    format!("psql ({})\nType \"help\" for help.\n\n", decoy_pg::VERSION)
}

/// Run SQL and print the answers: what goes to the output, what to the errors, and whether the
/// last statement failed.
fn psql_run(session: &mut decoy_pg::Session, sql: &str, style: Style) -> (String, String, bool) {
    let (mut out, mut errors, mut failed) = (String::new(), String::new(), false);
    for reply in session.run(sql) {
        match reply {
            decoy_pg::Reply::Done { tag, notice } => {
                if let Some(notice) = notice {
                    errors.push_str(&format!("NOTICE:  {notice}\n"));
                }
                out.push_str(&format!("{tag}\n"));
            }
            decoy_pg::Reply::Rows { columns, rows, .. } => {
                out.push_str(&aligned("", &columns, &rows, style));
            }
            decoy_pg::Reply::CopyOut { rows, .. } => {
                out.extend(rows.iter().map(decoy_pg::copy_line));
            }
            decoy_pg::Reply::CopyIn { .. } => out.push_str("COPY 0\n"),
            decoy_pg::Reply::Empty => {}
            decoy_pg::Reply::Failed(e) => {
                failed = true;
                errors.push_str(&format!("ERROR:  {}\n", e.text));
                // The line at fault, with a mark under the place.
                if let Some(before) = e.at.and_then(|at| sql.get(..at)) {
                    let number = before.matches('\n').count();
                    let column = before.rsplit('\n').next().unwrap_or("").chars().count();
                    let line = sql.lines().nth(number).unwrap_or("");
                    let head = format!("LINE {}: ", number.saturating_add(1));
                    let indent = head.len().saturating_add(column);
                    errors.push_str(&format!("{head}{line}\n{}^\n", " ".repeat(indent)));
                }
            }
        }
    }
    (out, errors, failed)
}

/// A result as `psql` lays it out.
fn aligned(title: &str, columns: &[decoy_pg::Column], rows: &[Row], style: Style) -> String {
    let count = format!(
        "({} row{})\n",
        rows.len(),
        if rows.len() == 1 { "" } else { "s" }
    );
    let text = |c: &Option<String>| c.clone().unwrap_or_default();
    if style.plain {
        let mut lines: Vec<String> = Vec::new();
        if !style.bare {
            let names: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
            lines.push(names.join("|"));
        }
        for row in rows {
            let cells: Vec<String> = row.iter().map(text).collect();
            lines.push(cells.join("|"));
        }
        let mut out: String = lines.iter().map(|l| format!("{l}\n")).collect();
        if !style.bare {
            out.push_str(&count);
        }
        return out;
    }
    let widths: Vec<usize> = columns
        .iter()
        .enumerate()
        .map(|(i, c)| {
            rows.iter()
                .filter_map(|r| r.get(i))
                .map(|v| text(v).chars().count())
                .chain([c.name.chars().count()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let centre = |s: &str, width: usize| {
        let room = width.saturating_sub(s.chars().count());
        let left = room / 2;
        format!(
            "{}{s}{}",
            " ".repeat(left),
            " ".repeat(room.saturating_sub(left))
        )
    };
    let mut out = String::new();
    if !style.bare {
        if !title.is_empty() {
            let whole: usize = widths.iter().map(|w| w.saturating_add(3)).sum();
            out.push_str(centre(title, whole.saturating_sub(1)).trim_end());
            out.push('\n');
        }
        let heads: Vec<String> = columns
            .iter()
            .zip(&widths)
            .map(|(c, &w)| format!(" {} ", centre(&c.name, w)))
            .collect();
        out.push_str(&heads.join("|"));
        out.push('\n');
        let rule: Vec<String> = widths
            .iter()
            .map(|w| "-".repeat(w.saturating_add(2)))
            .collect();
        out.push_str(&rule.join("+"));
        out.push('\n');
    }
    for row in rows {
        let last = row.len().saturating_sub(1);
        let cells: Vec<String> = row
            .iter()
            .zip(&widths)
            .zip(columns)
            .enumerate()
            .map(|(i, ((cell, &w), c))| {
                let cell = text(cell);
                match c.kind {
                    decoy_pg::INT2
                    | decoy_pg::INT4
                    | decoy_pg::INT8
                    | decoy_pg::OID
                    | decoy_pg::FLOAT8
                    | decoy_pg::NUMERIC => format!(" {cell:>w$}"),
                    _ if i == last => format!(" {cell}"),
                    _ => format!(" {cell:<w$}"),
                }
            })
            .collect();
        out.push_str(&cells.join(" |"));
        out.push('\n');
    }
    if !style.bare {
        out.push_str(&count);
    }
    out + "\n"
}

/// One of `psql`'s own commands.
fn psql_command(session: &mut decoy_pg::Session, line: &str) -> String {
    let mut words = line.split_whitespace();
    let command = words.next().unwrap_or("").trim_end_matches('+');
    let name = words.next().map(|n| n.trim_end_matches(';'));
    let (title, sql) = match (command, name) {
        ("\\l" | "\\list", _) => (
            "List of databases".to_string(),
            "select datname as \"Name\", 'postgres'::name as \"Owner\", 'UTF8'::name as \"Encoding\", datcollate as \"Collate\", datctype as \"Ctype\", null as \"Access privileges\" from pg_database order by 1"
                .to_string(),
        ),
        ("\\dt" | "\\d", None) => (
            "List of relations".to_string(),
            "select schemaname as \"Schema\", tablename as \"Name\", 'table'::text as \"Type\", tableowner as \"Owner\" from pg_tables order by 2"
                .to_string(),
        ),
        ("\\dt" | "\\d", Some(table)) => {
            let table = table.rsplit('.').next().unwrap_or(table).replace('\'', "''");
            let known = format!("select 1 from pg_tables where tablename = '{table}'");
            if !matches!(
                session.run(&known).first(),
                Some(decoy_pg::Reply::Rows { rows, .. }) if !rows.is_empty()
            ) {
                return format!("Did not find any relation named \"{table}\".\n");
            }
            (
                format!("Table \"public.{table}\""),
                format!(
                    "select attname as \"Column\", format_type(atttypid, atttypmod) as \"Type\", null as \"Collation\", case when attnotnull then 'not null' end as \"Nullable\", null as \"Default\" from pg_attribute where attrelid = '{table}'::regclass order by attnum"
                ),
            )
        }
        ("\\du" | "\\dg", _) => (
            "List of roles".to_string(),
            "select rolname as \"Role name\", case when rolsuper then 'Superuser, Create role, Create DB, Replication, Bypass RLS' else '' end as \"Attributes\" from pg_roles order by 1"
                .to_string(),
        ),
        ("\\dn", _) => (
            "List of schemas".to_string(),
            "select 'public'::name as \"Name\", 'postgres'::name as \"Owner\"".to_string(),
        ),
        ("\\c" | "\\connect", name) => {
            if let Some(name) = name {
                if !session.databases().iter().any(|d| d == name) {
                    return format!(
                        "connection to server on socket \"/var/run/postgresql/.s.PGSQL.5432\" failed: FATAL:  database \"{name}\" does not exist\nPrevious connection kept\n"
                    );
                }
                session.database = name.to_string();
            }
            return format!(
                "You are now connected to database \"{}\" as user \"{}\".\n",
                session.database,
                session.user()
            );
        }
        ("\\conninfo", _) => {
            return format!(
                "You are connected to database \"{}\" as user \"{}\" via socket in \"/var/run/postgresql\" at port \"5432\".\n",
                session.database,
                session.user()
            );
        }
        ("\\q" | "\\x" | "\\timing" | "\\set" | "\\pset" | "\\echo" | "\\r" | "\\!", _) => {
            return String::new();
        }
        (command, _) => {
            return format!("invalid command {command}\nTry \\? for help.\n");
        }
    };
    match session.run(&sql).pop() {
        Some(decoy_pg::Reply::Rows { columns, rows, .. }) => {
            if rows.is_empty() {
                return "Did not find any relations.\n".to_string();
            }
            let out = aligned(&title, &columns, &rows, Style::default());
            // A table's description has no count under it.
            match title.strip_prefix("Table ") {
                Some(_) => {
                    let cut = out.rfind('(').unwrap_or(out.len());
                    format!("{}\n", out.get(..cut).unwrap_or(&out))
                }
                None => out,
            }
        }
        _ => String::new(),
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
