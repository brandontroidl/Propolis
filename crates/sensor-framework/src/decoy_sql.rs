//! What the MySQL sensor answers after a login, and the `mysql` client in the fake shell prints: a small reader of the SQL that clients, dump tools
//! and ransom bots send, over the made-up portal database ([`crate::decoy`]).
//!
//! Nothing is executed and nothing is stored. A `DROP` or `CREATE` is remembered for the rest of
//! the connection, by name, because the scripts that hold databases to ransom look at the result
//! before they leave their note. A statement this does not understand gets the error a real server
//! gives for a statement it cannot parse.

use std::net::IpAddr;

use crate::canary::Place;
use crate::decoy::{self, DATABASE, Table};
use crate::persona;

pub const VERSION: &str = "5.7.42";

/// Names created or dropped that one connection may leave behind.
const MAX_CHANGES: usize = 128;
/// Expressions one `SELECT` may list.
const MAX_COLUMNS: usize = 64;

pub type Row = Vec<Option<String>>;

#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Ok {
        affected: u64,
    },
    Rows {
        columns: Vec<String>,
        rows: Vec<Row>,
    },
    Error {
        code: u16,
        state: &'static str,
        text: String,
    },
}

fn error(code: u16, state: &'static str, text: impl Into<String>) -> Answer {
    Answer::Error {
        code,
        state,
        text: text.into(),
    }
}

fn rows(columns: &[&str], rows: Vec<Row>) -> Answer {
    Answer::Rows {
        columns: columns.iter().map(|c| c.to_string()).collect(),
        rows,
    }
}

const OK: Answer = Answer::Ok { affected: 0 };

/// One word, name, string, number or symbol of a statement, with where it stood in the text.
#[derive(Debug, Clone, PartialEq)]
struct Token {
    kind: Kind,
    text: String,
    from: usize,
    to: usize,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Word,
    /// A name in backticks, never a keyword.
    Name,
    Text,
    Number,
    Symbol,
}

impl Token {
    fn is(&self, word: &str) -> bool {
        matches!(self.kind, Kind::Word | Kind::Symbol) && self.text.eq_ignore_ascii_case(word)
    }

    fn names(&self) -> bool {
        matches!(self.kind, Kind::Word | Kind::Name)
    }
}

/// Split `sql` into tokens. Comments are skipped, versioned ones (`/*!40001 ... */`) included:
/// what dump tools put in them changes nothing here.
fn tokens(sql: &str) -> Vec<Token> {
    let b = sql.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let from = i;
        let rest = &b[i..];
        let (kind, text, to) = match b[i] {
            c if c.is_ascii_whitespace() => {
                i += 1;
                continue;
            }
            b'#' => {
                i += rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
                continue;
            }
            b'-' if rest.starts_with(b"--") && rest.get(2).is_none_or(u8::is_ascii_whitespace) => {
                i += rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
                continue;
            }
            b'/' if rest.starts_with(b"/*") => {
                i = sql[i + 2..].find("*/").map_or(b.len(), |n| i + 2 + n + 2);
                continue;
            }
            quote @ (b'\'' | b'"' | b'`') => {
                let mut text = Vec::new();
                let mut j = i + 1;
                while j < b.len() {
                    if b[j] == b'\\' && quote != b'`' && j + 1 < b.len() {
                        // `\_` and `\%` keep their backslash: they only mean something to LIKE.
                        if matches!(b[j + 1], b'_' | b'%') {
                            text.push(b'\\');
                        }
                        text.push(b[j + 1]);
                        j += 2;
                    } else if b[j] == quote && b.get(j + 1) == Some(&quote) {
                        text.push(quote);
                        j += 2;
                    } else if b[j] == quote {
                        break;
                    } else {
                        text.push(b[j]);
                        j += 1;
                    }
                }
                let kind = if quote == b'`' {
                    Kind::Name
                } else {
                    Kind::Text
                };
                (kind, String::from_utf8_lossy(&text).into_owned(), j + 1)
            }
            c if c.is_ascii_digit() => {
                let n = rest
                    .iter()
                    .position(|c| !c.is_ascii_alphanumeric() && *c != b'.')
                    .unwrap_or(rest.len());
                (Kind::Number, sql[i..i + n].to_string(), i + n)
            }
            c if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'@' | b'$') || c >= 0x80 => {
                let n = rest
                    .iter()
                    .position(|&c| {
                        !(c.is_ascii_alphanumeric() || matches!(c, b'_' | b'@' | b'$') || c >= 0x80)
                    })
                    .unwrap_or(rest.len());
                (Kind::Word, sql[i..i + n].to_string(), i + n)
            }
            c => (Kind::Symbol, char::from(c).to_string(), i + 1),
        };
        let to = to.min(b.len());
        out.push(Token {
            kind,
            text,
            from,
            to,
        });
        i = to;
    }
    out
}

/// SQL `LIKE`, without case, as MySQL's default collation compares.
fn like(value: &str, pattern: &str) -> bool {
    let v: Vec<char> = value.to_lowercase().chars().collect();
    let mut p = Vec::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => p.extend(chars.next().map(|c| (false, c.to_ascii_lowercase()))),
            '%' | '_' => p.push((true, c)),
            c => p.extend(c.to_lowercase().map(|c| (false, c))),
        }
    }
    let (mut i, mut j, mut star) = (0, 0, None);
    while i < v.len() {
        match p.get(j) {
            Some((true, '%')) => {
                star = Some((j, i));
                j += 1;
            }
            Some((true, _)) => (i, j) = (i + 1, j + 1),
            Some((false, c)) if *c == v[i] => (i, j) = (i + 1, j + 1),
            _ => match star {
                Some((s, at)) => {
                    star = Some((s, at + 1));
                    (i, j) = (at + 1, s + 1);
                }
                None => return false,
            },
        }
    }
    p[j..].iter().all(|w| *w == (true, '%'))
}

/// The server variables a client, a dump tool or an intruder asks about.
fn variables() -> Vec<(&'static str, String)> {
    let s = str::to_string;
    vec![
        ("basedir", s("/usr/")),
        ("character_set_client", s("utf8")),
        ("character_set_connection", s("utf8")),
        ("character_set_database", s("utf8")),
        ("character_set_results", s("utf8")),
        ("character_set_server", s("utf8")),
        ("collation_connection", s("utf8_general_ci")),
        ("collation_database", s("utf8_general_ci")),
        ("collation_server", s("utf8_general_ci")),
        ("datadir", s("/var/lib/mysql/")),
        ("general_log", s("OFF")),
        (
            "general_log_file",
            format!("/var/lib/mysql/{}.log", persona::hostname()),
        ),
        ("gtid_mode", s("OFF")),
        ("have_ssl", s("DISABLED")),
        ("hostname", persona::hostname()),
        ("init_connect", s("")),
        ("interactive_timeout", s("28800")),
        ("license", s("GPL")),
        ("local_infile", s("ON")),
        ("lower_case_table_names", s("0")),
        ("max_allowed_packet", s("16777216")),
        ("net_write_timeout", s("60")),
        ("performance_schema", s("ON")),
        ("plugin_dir", s("/usr/lib/mysql/plugin/")),
        ("port", s("3306")),
        ("read_only", s("OFF")),
        ("secure_file_priv", s("/var/lib/mysql-files/")),
        ("socket", s("/var/run/mysqld/mysqld.sock")),
        (
            "sql_mode",
            s(
                "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_AUTO_CREATE_USER,NO_ENGINE_SUBSTITUTION",
            ),
        ),
        ("system_time_zone", s("UTC")),
        ("time_zone", s("SYSTEM")),
        ("transaction_isolation", s("REPEATABLE-READ")),
        ("tx_isolation", s("REPEATABLE-READ")),
        ("version", s(VERSION)),
        ("version_comment", s("MySQL Community Server (GPL)")),
        ("version_compile_machine", s("x86_64")),
        ("version_compile_os", s("Linux")),
        ("wait_timeout", s("28800")),
    ]
}

/// One connection's view of the server.
#[derive(Debug, Clone)]
pub struct Session {
    reader: IpAddr,
    user: String,
    connection_id: u32,
    pub database: Option<String>,
    /// `db` or `db.table` names dropped, emptied, or created on this connection.
    dropped: Vec<String>,
    emptied: Vec<String>,
    created: Vec<String>,
}

impl Session {
    pub fn new(reader: IpAddr, user: &str, connection_id: u32) -> Self {
        Self {
            reader,
            user: user.to_string(),
            connection_id,
            database: None,
            dropped: Vec::new(),
            emptied: Vec::new(),
            created: Vec::new(),
        }
    }

    /// Changes whenever a statement changes what a later connection would find.
    pub fn changes(&self) -> (usize, usize, usize) {
        (self.dropped.len(), self.emptied.len(), self.created.len())
    }

    /// The server as this connection left it, to a new one of `user`'s.
    pub fn reconnected(&self, user: &str) -> Self {
        Self {
            user: user.to_string(),
            connection_id: self.connection_id.saturating_add(1),
            database: None,
            ..self.clone()
        }
    }

    /// What it changed, to share.
    pub(crate) fn left(&self) -> [&[String]; 3] {
        [&self.dropped, &self.emptied, &self.created]
    }

    /// The server as another sensor says it was left, or `None` for what no server is like.
    pub(crate) fn from_left(reader: IpAddr, left: [Vec<String>; 3]) -> Option<Self> {
        if left.iter().any(|names| {
            names.len() > MAX_CHANGES || !names.iter().all(|n| crate::shared::plain(n, 256))
        }) {
            return None;
        }
        let [dropped, emptied, created] = left;
        Some(Self {
            dropped,
            emptied,
            created,
            ..Self::new(reader, "root", 40)
        })
    }

    /// The portal's tables as they stand.
    pub fn portal(&self) -> Vec<Table> {
        self.tables(DATABASE)
    }

    fn databases(&self) -> Vec<String> {
        let mut all: Vec<String> = [
            "information_schema",
            "mysql",
            "performance_schema",
            DATABASE,
            "sys",
        ]
        .iter()
        .map(|d| d.to_string())
        .filter(|d| !self.dropped.contains(d))
        .chain(self.created.iter().filter(|c| !c.contains('.')).cloned())
        .collect();
        all.sort();
        all
    }

    /// The tables of `database`, with their rows.
    fn tables(&self, database: &str) -> Vec<Table> {
        let all = match database {
            gone if self.dropped.iter().any(|d| d == gone) => Vec::new(),
            DATABASE => decoy::tables(self.reader, Place::Database),
            "mysql" => vec![Table {
                name: "user",
                columns: &[
                    "Host",
                    "User",
                    "Super_priv",
                    "plugin",
                    "authentication_string",
                ],
                rows: [("localhost", "root", "Y"), ("%", "deploy", "N")]
                    .iter()
                    .map(|(host, user, admin)| {
                        [*host, *user, *admin, "mysql_native_password", ""]
                            .iter()
                            .map(|v| Some(v.to_string()))
                            .collect()
                    })
                    .collect(),
            }],
            _ => Vec::new(),
        };
        all.into_iter()
            .filter(|t| !self.dropped.contains(&format!("{database}.{}", t.name)))
            .map(|mut t| {
                if self.emptied.contains(&format!("{database}.{}", t.name)) {
                    t.rows.clear();
                }
                t
            })
            .collect()
    }

    fn table_names(&self, database: &str) -> Vec<String> {
        let prefix = format!("{database}.");
        let mut names: Vec<String> = self
            .tables(database)
            .iter()
            .map(|t| t.name.to_string())
            .chain(
                self.created
                    .iter()
                    .filter_map(|c| c.strip_prefix(&prefix).map(str::to_string)),
            )
            .collect();
        names.sort();
        names
    }

    fn remember(&mut self, list: fn(&mut Self) -> &mut Vec<String>, name: String) {
        let total = self.dropped.len() + self.emptied.len() + self.created.len();
        if total < MAX_CHANGES && !list(self).contains(&name) {
            list(self).push(name);
        }
    }

    /// Change the default database, as `USE` or the client's own command.
    pub fn use_database(&mut self, name: &str) -> Answer {
        if self.databases().iter().any(|d| d == name) {
            self.database = Some(name.to_string());
            OK
        } else {
            error(1049, "42000", format!("Unknown database '{name}'"))
        }
    }

    /// The columns of a table, for the command clients send to complete names.
    pub fn columns(&self, table: &str) -> Vec<String> {
        let database = self.database.clone().unwrap_or_default();
        self.tables(&database)
            .iter()
            .find(|t| t.name == table)
            .map(|t| t.columns.iter().map(|c| c.to_string()).collect())
            .unwrap_or_default()
    }

    pub fn run(&mut self, sql: &str) -> Answer {
        let mut t = tokens(sql);
        // One statement: what follows a `;` is only run for a client that asked for several.
        if let Some(end) = t.iter().position(|t| t.is(";")) {
            t.truncate(end);
        }
        let Some(first) = t.first() else {
            // A lone versioned comment is a statement to a real server.
            return if sql.contains("/*!") {
                OK
            } else {
                error(1065, "42000", "Query was empty")
            };
        };
        let word = |i: usize, w: &str| t.get(i).is_some_and(|t: &Token| t.is(w));
        match first.text.to_ascii_lowercase().as_str() {
            "select" => self.select(sql, &t),
            "show" => self.show(sql, &t),
            "use" => match t.get(1) {
                Some(name) => self.use_database(&name.text.clone()),
                None => syntax(sql, &t, 1),
            },
            "describe" | "desc" | "explain" => match self.target(&t, 1) {
                Ok((database, table, _)) => self.describe(&database, &table),
                Err(e) => e,
            },
            "set" | "begin" | "start" | "commit" | "rollback" | "savepoint" | "release"
            | "lock" | "unlock" | "flush" | "grant" | "revoke" | "analyze" | "optimize" => OK,
            "drop" if word(1, "database") || word(1, "schema") => {
                let at = if word(2, "if") { 4 } else { 2 };
                match t.get(at).map(|t| t.text.clone()) {
                    Some(name) if self.databases().contains(&name) => {
                        let affected = self.table_names(&name).len() as u64;
                        self.created
                            .retain(|c| *c != name && !c.starts_with(&format!("{name}.")));
                        if self.database.as_deref() == Some(&name) {
                            self.database = None;
                        }
                        self.remember(|s| &mut s.dropped, name);
                        Answer::Ok { affected }
                    }
                    Some(_) if at == 4 => OK,
                    Some(name) => error(
                        1008,
                        "HY000",
                        format!("Can't drop database '{name}'; database doesn't exist"),
                    ),
                    None => syntax(sql, &t, at),
                }
            }
            "create" if word(1, "database") || word(1, "schema") => {
                let at = if word(2, "if") { 5 } else { 2 };
                match t.get(at).map(|t| t.text.clone()) {
                    Some(name) if self.databases().contains(&name) => {
                        if at == 5 {
                            Answer::Ok { affected: 1 }
                        } else {
                            error(
                                1007,
                                "HY000",
                                format!("Can't create database '{name}'; database exists"),
                            )
                        }
                    }
                    Some(name) => {
                        self.dropped.retain(|d| *d != name);
                        // The decoy's own name comes back empty.
                        if name == DATABASE {
                            for table in decoy::tables(self.reader, Place::Database) {
                                self.remember(
                                    |s| &mut s.dropped,
                                    format!("{DATABASE}.{}", table.name),
                                );
                            }
                        } else {
                            self.remember(|s| &mut s.created, name);
                        }
                        Answer::Ok { affected: 1 }
                    }
                    None => syntax(sql, &t, at),
                }
            }
            "create" if word(1, "function") => {
                // The user-defined-function route to running a command.
                let library = t
                    .iter()
                    .rfind(|t| t.kind == Kind::Text)
                    .map_or("", |t| t.text.as_str());
                error(
                    1126,
                    "HY000",
                    format!(
                        "Can't open shared library '{library}' (errno: 2 /usr/lib/mysql/plugin/{library}: cannot open shared object file: No such file or directory)"
                    ),
                )
            }
            "drop" if word(1, "table") => {
                let at = if word(2, "if") { 4 } else { 2 };
                let (database, table, _) = match self.target(&t, at) {
                    Ok(target) => target,
                    Err(e) => return e,
                };
                let name = format!("{database}.{table}");
                if self.table_names(&database).contains(&table) {
                    self.created.retain(|c| *c != name);
                    self.remember(|s| &mut s.dropped, name);
                    OK
                } else if at == 4 {
                    OK
                } else {
                    error(1051, "42S02", format!("Unknown table '{name}'"))
                }
            }
            "create" if word(1, "table") => {
                let exists_ok = word(2, "if");
                let (database, table, _) = match self.target(&t, if exists_ok { 5 } else { 2 }) {
                    Ok(target) => target,
                    Err(e) => return e,
                };
                if self.table_names(&database).contains(&table) {
                    return if exists_ok {
                        OK
                    } else {
                        error(1050, "42S01", format!("Table '{table}' already exists"))
                    };
                }
                self.remember(|s| &mut s.created, format!("{database}.{table}"));
                OK
            }
            "create" | "drop" | "alter" | "rename" => OK,
            kind @ ("insert" | "replace" | "update" | "delete" | "truncate" | "load") => {
                let at = match kind {
                    "insert" | "replace" | "delete" => {
                        if word(1, "into") || word(1, "from") || word(1, "ignore") {
                            2
                        } else {
                            1
                        }
                    }
                    "truncate" if word(1, "table") => 2,
                    "load" => {
                        return error(
                            1290,
                            "HY000",
                            "The MySQL server is running with the --secure-file-priv option so it cannot execute this statement",
                        );
                    }
                    _ => 1,
                };
                let (database, table, _) = match self.target(&t, at) {
                    Ok(target) => target,
                    Err(e) => return e,
                };
                if !self.table_names(&database).contains(&table) {
                    return no_table(&database, &table);
                }
                let held = self
                    .tables(&database)
                    .iter()
                    .find(|t| t.name == table)
                    .map_or(0, |t| t.rows.len() as u64);
                match kind {
                    "truncate" => {
                        self.remember(|s| &mut s.emptied, format!("{database}.{table}"));
                        OK
                    }
                    "delete" if !t.iter().any(|t| t.is("where")) => {
                        self.remember(|s| &mut s.emptied, format!("{database}.{table}"));
                        Answer::Ok { affected: held }
                    }
                    _ => Answer::Ok { affected: 1 },
                }
            }
            _ => syntax(sql, &t, 0),
        }
    }

    /// The `[database.]table` at token `at`, and the token after it.
    fn target(&self, t: &[Token], at: usize) -> Result<(String, String, usize), Answer> {
        let Some(name) = t.get(at).filter(|t| t.names()) else {
            return Err(syntax("", t, at));
        };
        if t.get(at + 1).is_some_and(|t| t.is("."))
            && let Some(table) = t.get(at + 2).filter(|t| t.names())
        {
            return Ok((name.text.clone(), table.text.clone(), at + 3));
        }
        match &self.database {
            Some(database) => Ok((database.clone(), name.text.clone(), at + 1)),
            None => Err(error(1046, "3D000", "No database selected")),
        }
    }

    fn describe(&self, database: &str, table: &str) -> Answer {
        let columns = ["Field", "Type", "Null", "Key", "Default", "Extra"];
        if let Some(found) = self.tables(database).iter().find(|t| t.name == table) {
            let rows_of = found
                .columns
                .iter()
                .map(|c| {
                    let (kind, null, key, extra) = match *c {
                        "id" => ("int(10) unsigned", "NO", "PRI", "auto_increment"),
                        "total" => ("decimal(10,2)", "NO", "", ""),
                        c if c.ends_with("_at") => ("timestamp", "YES", "", ""),
                        _ => ("varchar(255)", "NO", "", ""),
                    };
                    vec![
                        Some(c.to_string()),
                        Some(kind.to_string()),
                        Some(null.to_string()),
                        Some(key.to_string()),
                        None,
                        Some(extra.to_string()),
                    ]
                })
                .collect();
            rows(&columns, rows_of)
        } else if self.table_names(database).iter().any(|n| n == table) {
            rows(&columns, Vec::new())
        } else {
            no_table(database, table)
        }
    }

    fn show(&self, sql: &str, t: &[Token]) -> Answer {
        let mut at = 1;
        while t
            .get(at)
            .is_some_and(|t| t.is("full") || t.is("global") || t.is("session") || t.is("extended"))
        {
            at += 1;
        }
        let Some(what) = t.get(at).map(|t| t.text.to_ascii_lowercase()) else {
            return syntax(sql, t, at);
        };
        let pattern = t
            .iter()
            .position(|t| t.is("like"))
            .and_then(|i| t.get(i + 1))
            .map(|t| t.text.clone());
        let matches = |name: &str| pattern.as_deref().is_none_or(|p| like(name, p));
        // `FROM db` or `IN db`, the last one: SHOW COLUMNS FROM table FROM db.
        let from = t
            .iter()
            .rposition(|t| t.is("from") || t.is("in"))
            .and_then(|i| t.get(i + 1))
            .map(|t| t.text.clone());
        let one = |v: String| vec![Some(v)];
        match what.as_str() {
            "databases" | "schemas" => rows(
                &["Database"],
                self.databases()
                    .into_iter()
                    .filter(|d| matches(d))
                    .map(one)
                    .collect(),
            ),
            "tables" => {
                let Some(database) = from.or_else(|| self.database.clone()) else {
                    return error(1046, "3D000", "No database selected");
                };
                if !self.databases().contains(&database) {
                    return error(1049, "42000", format!("Unknown database '{database}'"));
                }
                let full = t.iter().any(|t| t.is("full"));
                let mut columns = vec![format!("Tables_in_{database}")];
                if full {
                    columns.push("Table_type".to_string());
                }
                Answer::Rows {
                    columns,
                    rows: self
                        .table_names(&database)
                        .into_iter()
                        .filter(|n| matches(n))
                        .map(|n| {
                            let mut row = vec![Some(n)];
                            if full {
                                row.push(Some("BASE TABLE".to_string()));
                            }
                            row
                        })
                        .collect(),
                }
            }
            "variables" => rows(
                &["Variable_name", "Value"],
                variables()
                    .into_iter()
                    .filter(|(name, _)| matches(name))
                    .map(|(name, value)| vec![Some(name.to_string()), Some(value)])
                    .collect(),
            ),
            "status" => rows(&["Variable_name", "Value"], Vec::new()),
            "columns" | "fields" => {
                let Some(first) = t.iter().position(|t| t.is("from") || t.is("in")) else {
                    return syntax(sql, t, at + 1);
                };
                match self.target(t, first + 1) {
                    Ok((database, table, next)) => {
                        let database = t
                            .get(next)
                            .filter(|t| t.is("from") || t.is("in"))
                            .and_then(|_| t.get(next + 1))
                            .map_or(database, |t| t.text.clone());
                        self.describe(&database, &table)
                    }
                    Err(e) => e,
                }
            }
            "create" if t.get(at + 1).is_some_and(|t| t.is("table")) => {
                match self.target(t, at + 2) {
                    Ok((database, table, _)) => {
                        match self.tables(&database).iter().find(|t| t.name == table) {
                            Some(found) => rows(
                                &["Table", "Create Table"],
                                vec![vec![Some(table), Some(decoy::create_table(found))]],
                            ),
                            None => no_table(&database, &table),
                        }
                    }
                    Err(e) => e,
                }
            }
            "create" => {
                let name = t.last().map_or(String::new(), |t| t.text.clone());
                rows(
                    &["Database", "Create Database"],
                    vec![vec![
                        Some(name.clone()),
                        Some(format!(
                            "CREATE DATABASE `{name}` /*!40100 DEFAULT CHARACTER SET utf8 */"
                        )),
                    ]],
                )
            }
            "grants" => rows(
                &[&format!("Grants for {}@%", self.user)],
                vec![one(format!(
                    "GRANT ALL PRIVILEGES ON *.* TO '{}'@'%' WITH GRANT OPTION",
                    self.user
                ))],
            ),
            "processlist" => rows(
                &[
                    "Id", "User", "Host", "db", "Command", "Time", "State", "Info",
                ],
                vec![vec![
                    Some(self.connection_id.to_string()),
                    Some(self.user.clone()),
                    Some(self.reader.to_string()),
                    self.database.clone(),
                    Some("Query".to_string()),
                    Some("0".to_string()),
                    Some("starting".to_string()),
                    Some(sql.chars().take(100).collect()),
                ]],
            ),
            "table" => {
                let database = from.or_else(|| self.database.clone()).unwrap_or_default();
                rows(
                    &[
                        "Name",
                        "Engine",
                        "Version",
                        "Row_format",
                        "Rows",
                        "Collation",
                        "Comment",
                    ],
                    self.tables(&database)
                        .iter()
                        .filter(|t| matches(t.name))
                        .map(|t| {
                            let count = t.rows.len().to_string();
                            [
                                t.name,
                                "InnoDB",
                                "10",
                                "Dynamic",
                                &count,
                                "utf8_general_ci",
                                "",
                            ]
                            .iter()
                            .map(|v| Some(v.to_string()))
                            .collect()
                        })
                        .collect(),
                )
            }
            "engines" => rows(
                &["Engine", "Support", "Comment"],
                vec![
                    [
                        "InnoDB",
                        "DEFAULT",
                        "Supports transactions, row-level locking, and foreign keys",
                    ],
                    ["MyISAM", "YES", "MyISAM storage engine"],
                ]
                .into_iter()
                .map(|r| r.iter().map(|v| Some(v.to_string())).collect())
                .collect(),
            ),
            "warnings" | "errors" => rows(&["Level", "Code", "Message"], Vec::new()),
            "triggers" => rows(&["Trigger", "Event", "Table", "Statement"], Vec::new()),
            "events" => rows(&["Db", "Name", "Definer"], Vec::new()),
            "procedure" | "function" => rows(&["Db", "Name", "Type"], Vec::new()),
            "plugins" => rows(
                &["Name", "Status", "Type", "Library", "License"],
                Vec::new(),
            ),
            "slave" | "master" | "binary" => rows(&["File", "Position"], Vec::new()),
            _ => syntax(sql, t, at),
        }
    }

    fn select(&self, sql: &str, t: &[Token]) -> Answer {
        if t.iter().any(|t| t.is("outfile") || t.is("dumpfile")) {
            // Writing a web shell from SQL.
            return error(
                1290,
                "HY000",
                "The MySQL server is running with the --secure-file-priv option so it cannot execute this statement",
            );
        }
        let mut start = 1;
        while t
            .get(start)
            .is_some_and(|t| t.is("distinct") || t.is("sql_no_cache") || t.is("all"))
        {
            start += 1;
        }
        // The list ends at a FROM or LIMIT outside any parenthesis.
        let mut depth = 0i32;
        let mut items: Vec<&[Token]> = Vec::new();
        let mut begin = start;
        let mut end = t.len();
        for (i, token) in t.iter().enumerate().skip(start) {
            match token.text.as_str() {
                "(" if token.kind == Kind::Symbol => depth += 1,
                ")" if token.kind == Kind::Symbol => depth -= 1,
                "," if depth == 0 && token.kind == Kind::Symbol => {
                    items.push(&t[begin..i]);
                    begin = i + 1;
                }
                _ if depth == 0 && (token.is("from") || token.is("limit") || token.is("union")) => {
                    end = i;
                    break;
                }
                _ => {}
            }
        }
        items.push(&t[begin..end]);
        if items.len() > MAX_COLUMNS || items.iter().any(|i| i.is_empty()) {
            return syntax(sql, t, start);
        }
        if t.get(end).is_some_and(|t| t.is("from")) && !t.get(end + 1).is_some_and(|t| t.is("dual"))
        {
            return self.select_from(sql, t, &items, end + 1);
        }
        let mut columns = Vec::new();
        let mut row = Vec::new();
        for item in items {
            let (value, name) = alias(sql, item);
            match self.value(value) {
                Ok(v) => row.push(v),
                Err(e) => return e,
            }
            columns.push(name);
        }
        Answer::Rows {
            columns,
            rows: vec![row],
        }
    }

    fn select_from(&self, sql: &str, t: &[Token], items: &[&[Token]], at: usize) -> Answer {
        let (database, table, next) = match self.target(t, at) {
            Ok(target) => target,
            Err(e) => return e,
        };
        let known = self.known_table(&database, &table);
        let Some((columns, mut data)) = known else {
            if database.eq_ignore_ascii_case("information_schema") {
                // A view this does not model holds nothing.
                return Answer::Rows {
                    columns: items.iter().map(|i| alias(sql, i).1).collect(),
                    rows: Vec::new(),
                };
            }
            return no_table(&database, &table);
        };
        let find = |name: &str| columns.iter().position(|c| c.eq_ignore_ascii_case(name));
        let tail = &t[next..];

        // `WHERE column = value [AND ...]`. A condition of another shape is taken as matching
        // everything when it compares two equal literals (1=1), and nothing otherwise.
        if let Some(w) = tail.iter().position(|t| t.is("where")) {
            let stop = tail
                .iter()
                .position(|t| t.is("order") || t.is("limit") || t.is("group"))
                .unwrap_or(tail.len());
            for condition in tail[(w + 1).min(stop)..stop].split(|t| t.is("and")) {
                // The column is the last word before the operator: a qualifier goes unread.
                let op = condition.iter().position(|t| t.is("=") || t.is("like"));
                let (Some(op), Some(value)) = (op, op.and_then(|i| condition.get(i + 1))) else {
                    data.clear();
                    break;
                };
                let Some(left) = op.checked_sub(1).map(|i| &condition[i]) else {
                    data.clear();
                    break;
                };
                if left.names()
                    && let Some(column) = find(&left.text)
                {
                    let pattern = condition[op].is("like");
                    let wanted = if value.is("database") {
                        self.database.clone().unwrap_or_default()
                    } else {
                        value.text.clone()
                    };
                    data.retain(|row| {
                        row[column].as_deref().is_some_and(|v| {
                            if pattern {
                                like(v, &wanted)
                            } else {
                                v.eq_ignore_ascii_case(&wanted)
                            }
                        })
                    });
                } else if left.names() {
                    return error(
                        1054,
                        "42S22",
                        format!("Unknown column '{}' in 'where clause'", left.text),
                    );
                } else if left.text != value.text {
                    data.clear();
                }
            }
        }
        // `LIMIT n`, `LIMIT skip, n` and `LIMIT n OFFSET skip`; an aggregate is taken first.
        let counted = data.len();
        if let Some(l) = tail.iter().position(|t| t.is("limit")) {
            let number = |i: usize| tail.get(i).and_then(|t| t.text.parse::<usize>().ok());
            let (skip, take) = match (number(l + 1), tail.get(l + 2), number(l + 3)) {
                (Some(a), Some(s), Some(b)) if s.is(",") => (a, b),
                (Some(a), Some(s), Some(b)) if s.is("offset") => (b, a),
                (Some(a), _, _) => (0, a),
                _ => return syntax(sql, t, next + l + 1),
            };
            data = data.into_iter().skip(skip).take(take).collect();
        }

        let mut names = Vec::new();
        let mut from: Vec<Result<usize, Option<String>>> = Vec::new();
        let mut aggregate = false;
        for item in items {
            let (value, name) = alias(sql, item);
            match value {
                [.., star] if star.is("*") => {
                    names.extend(columns.iter().cloned());
                    from.extend((0..columns.len()).map(Ok));
                    continue;
                }
                [f, open, ..] if f.is("count") && open.is("(") => {
                    aggregate = true;
                    from.push(Err(Some(counted.to_string())));
                }
                [.., last] if last.names() && !last.text.starts_with('@') => match find(&last.text)
                {
                    Some(column) => from.push(Ok(column)),
                    None => {
                        return error(
                            1054,
                            "42S22",
                            format!("Unknown column '{}' in 'field list'", last.text),
                        );
                    }
                },
                other => match self.value(other) {
                    Ok(v) => from.push(Err(v)),
                    Err(e) => return e,
                },
            }
            names.push(name);
        }
        if aggregate {
            data = vec![data.into_iter().next().unwrap_or(vec![None; columns.len()])];
        }
        Answer::Rows {
            columns: names,
            rows: data
                .iter()
                .map(|row| {
                    from.iter()
                        .map(|f| match f {
                            Ok(column) => row[*column].clone(),
                            Err(value) => value.clone(),
                        })
                        .collect()
                })
                .collect(),
        }
    }

    /// The columns and rows of a table, the three `information_schema` views that intruders read
    /// included.
    fn known_table(&self, database: &str, table: &str) -> Option<(Vec<String>, Vec<Row>)> {
        let own = |c: &[&str]| c.iter().map(|c| c.to_string()).collect::<Vec<_>>();
        if database.eq_ignore_ascii_case("information_schema") {
            let some = |v: &str| Some(v.to_string());
            return match table.to_ascii_lowercase().as_str() {
                "schemata" => Some((
                    own(&["CATALOG_NAME", "SCHEMA_NAME", "DEFAULT_CHARACTER_SET_NAME"]),
                    self.databases()
                        .into_iter()
                        .map(|d| vec![some("def"), Some(d), some("utf8")])
                        .collect(),
                )),
                "tables" => Some((
                    own(&[
                        "TABLE_CATALOG",
                        "TABLE_SCHEMA",
                        "TABLE_NAME",
                        "TABLE_TYPE",
                        "ENGINE",
                        "TABLE_ROWS",
                        "DATA_LENGTH",
                        "INDEX_LENGTH",
                    ]),
                    self.databases()
                        .iter()
                        .flat_map(|d| {
                            let counts: Vec<(String, usize)> = self
                                .tables(d)
                                .iter()
                                .map(|t| (t.name.to_string(), t.rows.len()))
                                .collect();
                            self.table_names(d).into_iter().map(move |n| {
                                let count = counts.iter().find(|c| c.0 == n).map_or(0, |c| c.1);
                                vec![
                                    some("def"),
                                    some(d),
                                    Some(n),
                                    some("BASE TABLE"),
                                    some("InnoDB"),
                                    Some(count.to_string()),
                                    some("16384"),
                                    some("0"),
                                ]
                            })
                        })
                        .collect(),
                )),
                "columns" => Some((
                    own(&[
                        "TABLE_SCHEMA",
                        "TABLE_NAME",
                        "COLUMN_NAME",
                        "ORDINAL_POSITION",
                    ]),
                    self.databases()
                        .iter()
                        .flat_map(|d| {
                            self.tables(d).into_iter().flat_map(move |t| {
                                t.columns
                                    .iter()
                                    .enumerate()
                                    .map(|(i, c)| {
                                        vec![
                                            some(d),
                                            some(t.name),
                                            some(c),
                                            Some((i + 1).to_string()),
                                        ]
                                    })
                                    .collect::<Vec<_>>()
                            })
                        })
                        .collect(),
                )),
                _ => None,
            };
        }
        if let Some(t) = self.tables(database).into_iter().find(|t| t.name == table) {
            return Some((own(t.columns), t.rows));
        }
        self.created
            .contains(&format!("{database}.{table}"))
            .then(|| (own(&["id"]), Vec::new()))
    }

    /// A select-list expression that needs no table.
    fn value(&self, t: &[Token]) -> Result<Option<String>, Answer> {
        let some = |v: String| Ok(Some(v));
        match t {
            [one] if matches!(one.kind, Kind::Text | Kind::Number) => some(one.text.clone()),
            [one] if one.is("null") => Ok(None),
            [one] if one.is("current_user") => some(format!("{}@%", self.user)),
            [name, rest @ ..] if name.text.starts_with("@@") => {
                // `@@version`, `@@global.version`, `@@session.version`.
                let name = match rest {
                    [] => name.text.trim_start_matches('@'),
                    [dot, last] if dot.is(".") => &last.text,
                    _ => return Err(syntax("", t, 1)),
                };
                variables()
                    .into_iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(name))
                    .map(|(_, v)| Some(v))
                    .ok_or_else(|| {
                        error(1193, "HY000", format!("Unknown system variable '{name}'"))
                    })
            }
            [name] if name.text.starts_with('@') => Ok(None),
            [f, open, args @ .., close] if open.is("(") && close.is(")") && f.names() => {
                match f.text.to_ascii_lowercase().as_str() {
                    "version" => some(VERSION.to_string()),
                    "user" | "session_user" | "system_user" => {
                        some(format!("{}@{}", self.user, self.reader))
                    }
                    "current_user" => some(format!("{}@%", self.user)),
                    "database" | "schema" => Ok(self.database.clone()),
                    "connection_id" => some(self.connection_id.to_string()),
                    "now" | "sysdate" | "current_timestamp" => {
                        some(chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string())
                    }
                    // Never waits: a sleep would hold a connection for the intruder's choosing.
                    "sleep" | "benchmark" | "found_rows" | "row_count" => some("0".to_string()),
                    // What a server answers for a file it may not read.
                    "load_file" => Ok(None),
                    "count" => some("1".to_string()),
                    "concat" => {
                        let mut out = String::new();
                        for part in args.split(|t| t.is(",")) {
                            match self.value(part)? {
                                Some(v) => out.push_str(&v),
                                None => return Ok(None),
                            }
                        }
                        some(out)
                    }
                    name => Err(match &self.database {
                        Some(d) => {
                            error(1305, "42000", format!("FUNCTION {d}.{name} does not exist"))
                        }
                        None => error(1046, "3D000", "No database selected"),
                    }),
                }
            }
            // `1+1` and the like: tools use it to see whether the server computes.
            [a, op, b] if a.kind == Kind::Number && b.kind == Kind::Number => {
                let (Ok(x), Ok(y)) = (a.text.parse::<i64>(), b.text.parse::<i64>()) else {
                    return Err(syntax("", t, 0));
                };
                let result = match op.text.as_str() {
                    "+" => x.checked_add(y),
                    "-" => x.checked_sub(y),
                    "*" => x.checked_mul(y),
                    "=" => Some(i64::from(x == y)),
                    _ => None,
                };
                result
                    .map(|r| Some(r.to_string()))
                    .ok_or_else(|| syntax("", t, 1))
            }
            [one] if one.names() => Err(error(
                1054,
                "42S22",
                format!("Unknown column '{}' in 'field list'", one.text),
            )),
            _ => Err(syntax("", t, 0)),
        }
    }
}

/// An item of a select list without its alias, and the name its column gets.
fn alias<'a>(sql: &str, item: &'a [Token]) -> (&'a [Token], String) {
    let text = |t: &[Token]| match (t.first(), t.last()) {
        (Some(a), Some(b)) => sql.get(a.from..b.to).unwrap_or_default().to_string(),
        _ => String::new(),
    };
    match item {
        [value @ .., keyword, name] if keyword.is("as") && !value.is_empty() => {
            (value, name.text.clone())
        }
        [value @ .., name] if name.names() && value.last().is_some_and(|v| v.is(")")) => {
            (value, name.text.clone())
        }
        [one] if one.kind == Kind::Text || one.names() => (item, one.text.clone()),
        [.., dot, one] if dot.is(".") && !item[0].text.starts_with('@') => (item, one.text.clone()),
        _ => (item, text(item)),
    }
}

fn no_table(database: &str, table: &str) -> Answer {
    error(
        1146,
        "42S02",
        format!("Table '{database}.{table}' doesn't exist"),
    )
}

/// MySQL's error for a statement it cannot parse, quoting from the token it stopped at.
fn syntax(sql: &str, t: &[Token], at: usize) -> Answer {
    let near: String = match t.get(at) {
        Some(token) if !sql.is_empty() => sql
            .get(token.from..)
            .unwrap_or_default()
            .chars()
            .take(80)
            .collect(),
        Some(token) => token.text.chars().take(80).collect(),
        None => String::new(),
    };
    error(
        1064,
        "42000",
        format!(
            "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '{near}' at line 1"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> Session {
        Session::new("203.0.113.5".parse().unwrap(), "root", 1234)
    }

    /// The first column of a result.
    fn first(a: Answer) -> Vec<String> {
        match a {
            Answer::Rows { rows, .. } => rows
                .into_iter()
                .map(|r| r[0].clone().unwrap_or("NULL".into()))
                .collect(),
            other => panic!("{other:?}"),
        }
    }

    fn code(a: Answer) -> u16 {
        match a {
            Answer::Error { code, .. } => code,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_intruder_can_look_around() {
        let mut s = session();
        assert_eq!(
            first(s.run("select @@version_comment limit 1")),
            ["MySQL Community Server (GPL)"]
        );
        assert_eq!(first(s.run("SELECT VERSION();")), ["5.7.42"]);
        assert_eq!(first(s.run("SELECT DATABASE()")), ["NULL"]);
        assert!(first(s.run("show databases")).contains(&"portal".to_string()));
        assert_eq!(code(s.run("show tables")), 1046);
        assert_eq!(s.run("use `portal`"), OK);
        assert_eq!(first(s.run("SHOW TABLES")), ["orders", "settings", "users"]);
        assert_eq!(first(s.run("select count(*) from users")), ["12"]);
        assert_eq!(
            first(s.run("select email from portal.users where id = 1")),
            ["admin@portal.internal"]
        );
        assert_eq!(
            first(s.run("select u.email from users u where u.role='admin'")),
            ["admin@portal.internal"]
        );
        assert_eq!(
            first(s.run("SELECT * FROM users WHERE 1=1 LIMIT 2, 3")),
            ["3", "4", "5"]
        );
        assert_eq!(
            first(s.run("SELECT * FROM users ORDER BY id LIMIT 1 OFFSET 4")),
            ["5"]
        );
        assert_eq!(
            first(s.run("select user from mysql.user")),
            ["root", "deploy"]
        );
        assert_eq!(
            first(s.run(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = database()"
            )),
            ["orders", "settings", "users"]
        );
        assert_eq!(first(s.run("desc settings")), ["id", "name", "value"]);
        assert_eq!(
            first(s.run("show variables like 'secure%'")),
            ["secure_file_priv"]
        );
        assert_eq!(
            first(s.run(r"SHOW VARIABLES LIKE 'gtid\_mode'")),
            ["gtid_mode"]
        );
        assert_eq!(first(s.run("SELECT 1+1")), ["2"]);
        assert_eq!(
            first(s.run("select concat('a', version(), 'b')")),
            ["a5.7.42b"]
        );
    }

    #[test]
    fn the_routes_from_sql_to_a_shell_fail_as_on_a_real_server() {
        let mut s = session();
        assert_eq!(
            code(s.run("select '<?php ?>' into outfile '/var/www/html/x.php'")),
            1290
        );
        assert_eq!(
            code(s.run("create function sys_exec returns integer soname 'udf.so'")),
            1126
        );
        assert_eq!(first(s.run("select load_file('/etc/passwd')")), ["NULL"]);
        let started = std::time::Instant::now();
        assert_eq!(first(s.run("select sleep(30)")), ["0"]);
        assert!(started.elapsed().as_secs() < 1);
    }

    #[test]
    fn a_ransom_script_sees_what_it_did() {
        let mut s = session();
        assert_eq!(s.run("DROP DATABASE portal"), Answer::Ok { affected: 3 });
        assert!(!first(s.run("show databases")).contains(&"portal".to_string()));
        assert_eq!(code(s.run("select * from portal.users")), 1146);
        assert_eq!(code(s.run("drop database portal")), 1008);
        assert_eq!(
            s.run("CREATE DATABASE README_TO_RECOVER"),
            Answer::Ok { affected: 1 }
        );
        s.run("use README_TO_RECOVER");
        assert_eq!(s.run("create table README (id int, note text)"), OK);
        assert_eq!(
            s.run("insert into README values (1, 'pay; now')"),
            Answer::Ok { affected: 1 }
        );
        assert_eq!(first(s.run("show tables")), ["README"]);
        // Another connection finds it all in place.
        assert_eq!(
            first(session().run("select count(*) from portal.orders")),
            ["45"]
        );
    }

    #[test]
    fn hostile_text_is_answered_and_never_panics() {
        let mut s = session();
        for sql in [
            "",
            ";",
            "--",
            "/*",
            "/*!",
            "'",
            "`",
            "select",
            "select ,",
            "select (",
            "select )",
            "select 'é",
            "show",
            "show create",
            "use",
            "drop table",
            "select * from",
            "é",
            "select * from users where",
            "select * from users where =",
            "select a.b.c from users",
            "select * from mysql.user limit",
            "select 9223372036854775807+1",
            "select @@",
            "select @",
            "select \\",
            "insert",
            "create database",
            "select concat(",
            "desc",
            "select * from .",
            "select x from users where and",
            "select * from users where like",
        ] {
            s.run(sql);
            s.run(&format!("use portal; {sql}"));
        }
        s.run("use portal");
        for sql in [
            "select * from users where",
            "select * from users limit x",
            "update users",
        ] {
            s.run(sql);
        }
        assert_eq!(code(s.run(&"(".repeat(60_000))), 1064);
        assert_eq!(
            code(s.run(&format!("select {}", "1,".repeat(30_000)))),
            1064
        );
        for i in 0..1000 {
            s.run(&format!("create table t{i} (a int)"));
        }
        assert!(s.created.len() <= MAX_CHANGES);
    }
}
