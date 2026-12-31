//! The files the made-up portal's servers keep writing: their logs, and MySQL's own data. They are
//! made for each session, from its clock and its reader, so a log starts when the process table
//! says its server did and runs up to now.
//!
//! The access log names only addresses of the persona's own network and VPN, any public address
//! being somebody's, and the reader's own, for the requests it made ([`crate::shared::visits`]).

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use chrono::{DateTime, Duration, Utc};

use super::FakeShell;
use crate::canary::Place;
use crate::decoy;
use crate::etc::{ADM_GID, MYSQL, POSTGRES, REDIS, WWW_DATA};
use crate::fakefs::{Blob, Node};
use crate::shared::Visit;

const MIB: u64 = 1024 * 1024;
/// Where a tablespace's first page of rows has its first row.
const ROWS_AT: u64 = 3 * 16_384 + 120;

/// `(path, content, permissions, (uid, gid), last written)`.
type Live = (String, Blob, u32, (u32, u32), DateTime<Utc>);

/// Nodes made once and kept while the clock's hour and the boot time stand. The access logs
/// also follow the reader's visits over HTTP.
#[derive(Debug, Clone, Default)]
pub(super) struct LiveFiles {
    made_for: Option<(i64, i64)>,
    /// When the last visit in the access log was made, 0 for none.
    visited: i64,
    nodes: Vec<(String, Node)>,
}

impl FakeShell {
    pub(super) fn portal_nodes(
        &mut self,
        boot: DateTime<Utc>,
        now: DateTime<Utc>,
        sshd: Option<u32>,
    ) -> HashMap<String, Node> {
        let key = (boot.timestamp(), now.timestamp().div_euclid(3600));
        if self.live_files.made_for != Some(key) {
            let visits = crate::shared::visits(self.ctx.source_ip);
            self.live_files.visited = visits.last().map_or(0, |v| v.0);
            let mut files = data_files(self.ctx.source_ip, boot, now);
            let reader = self.ctx.source_ip;
            files.extend(
                common_logs(boot, now, &self.hostname)
                    .into_iter()
                    .map(|log| self.with_login(log, sshd)),
            );
            if !visits.is_empty() {
                files.retain(|f| !f.0.starts_with("/var/log/nginx/access.log"));
                files.extend(visited_logs(boot, now, reader, &visits));
            }
            self.live_files.nodes = files.into_iter().map(node).collect();
            self.live_files.made_for = Some(key);
        }
        self.live_files.nodes.iter().cloned().collect()
    }

    /// Bring the access logs up to a visit made since they were last written.
    pub(super) fn refresh_visits(&mut self, boot: DateTime<Utc>, now: DateTime<Utc>) {
        let reader = self.ctx.source_ip;
        let visits = crate::shared::visits(reader);
        let last = visits.last().map_or(0, |v| v.0);
        if last == self.live_files.visited {
            return;
        }
        self.live_files.visited = last;
        for file in visited_logs(boot, now, reader, &visits) {
            let (path, node) = node(file);
            let kept = self.live_files.nodes.iter_mut().find(|n| n.0 == path);
            if let Some(kept) = kept {
                kept.1 = node.clone();
                self.fs.put_generated(&path, node);
            }
        }
    }

    /// `log`, or the `auth.log` with the login that opened this session after it.
    fn with_login(&self, log: Live, sshd: Option<u32>) -> Live {
        let (path, blob, permissions, owner, at) = log;
        let Some(pid) = sshd.filter(|_| path == AUTH_LOG) else {
            return (path, blob, permissions, owner, at);
        };
        let at = self.session_time();
        let (when, host) = (at.format("%b %e %H:%M:%S"), &self.hostname);
        let login = format!(
            "{when} {host} sshd[{pid}]: Accepted password for root from {} port {} ssh2\n\
             {when} {host} sshd[{pid}]: pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)\n",
            self.ctx.source_ip,
            self.client_port()
        );
        let blob = Blob::join([blob, Blob::from_bytes(login)]);
        (path, blob, permissions, owner, at)
    }
}

const AUTH_LOG: &str = "/var/log/auth.log";

/// The logs as every reader sees them. They are the same for all, so a process holds one copy,
/// which belongs to no session, and makes it again when it is ten minutes old.
fn common_logs(boot: DateTime<Utc>, now: DateTime<Utc>, host: &str) -> Vec<Live> {
    type Made = ((i64, i64, String), Vec<Live>);
    static MADE: Mutex<Option<Made>> = Mutex::new(None);
    let key = (
        boot.timestamp(),
        now.timestamp().div_euclid(600),
        host.to_string(),
    );
    let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, files)) = made.as_ref().filter(|(of, _)| *of == key) {
        return files.clone();
    }
    crate::session_memory::unaccounted(|| {
        let mut files = logs(boot, now);
        files.extend(system_logs(boot, now, host));
        *made = Some((key, files));
    });
    made.as_ref().map(|m| m.1.clone()).unwrap_or_default()
}

/// The access log and the one before it, with the reader's own visits.
fn visited_logs(
    boot: DateTime<Utc>,
    now: DateTime<Utc>,
    reader: std::net::IpAddr,
    visits: &[(i64, Visit)],
) -> [Live; 2] {
    let midnight = now.date_naive().and_time(chrono::NaiveTime::MIN).and_utc();
    let before = midnight - Duration::days(1);
    let today = access(midnight.max(boot), now);
    let yesterday = access(before.max(boot), midnight);
    [
        access_log("", with_visits(today, midnight, now, reader, visits)),
        access_log(
            ".1",
            with_visits(yesterday, before, midnight, reader, visits),
        ),
    ]
}

fn access_log(suffix: &str, (text, last): (String, DateTime<Utc>)) -> Live {
    (
        format!("/var/log/nginx/access.log{suffix}"),
        Blob::from_bytes(text),
        0o640,
        (WWW_DATA.0, ADM_GID),
        last,
    )
}

/// `syslog` and `auth.log` for the last two days: cron's hourly job.
fn system_logs(boot: DateTime<Utc>, now: DateTime<Utc>, host: &str) -> [Live; 2] {
    let (mut system, mut auth) = (String::new(), String::new());
    let hour = now.timestamp().div_euclid(3600);
    let mut last = boot;
    for n in hour.saturating_sub(48)..=hour {
        let at = DateTime::from_timestamp(n.saturating_mul(3600).saturating_add(1021), 0);
        let Some(at) = at.filter(|at| *at > boot && *at <= now) else {
            continue;
        };
        let when = at.format("%b %e %H:%M:%S");
        let pid = 1_200 + decoy::pick("cron-pid", n.unsigned_abs()) % 900;
        system.push_str(&format!(
            "{when} {host} CRON[{}]: (root) CMD (   cd / && run-parts --report /etc/cron.hourly)\n",
            pid + 1
        ));
        auth.push_str(&format!(
            "{when} {host} CRON[{pid}]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)\n\
             {when} {host} CRON[{pid}]: pam_unix(cron:session): session closed for user root\n"
        ));
        last = at;
    }
    // Written by rsyslog, uid 104.
    let log = |path: &str, text: String| -> Live {
        (
            path.into(),
            Blob::from_bytes(text),
            0o640,
            (104, ADM_GID),
            last,
        )
    };
    [log("/var/log/syslog", system), log(AUTH_LOG, auth)]
}

fn node((path, blob, permissions, (uid, gid), at): Live) -> (String, Node) {
    let mut node = Node::regular(blob, 0o100_000 | permissions);
    node.meta.uid = uid;
    node.meta.gid = gid;
    node.meta.mtime = at.timestamp();
    (path, node)
}

/// When a process whose start is `ticks` after boot wrote its first line.
fn after(boot: DateTime<Utc>, ticks: i64) -> DateTime<Utc> {
    boot + Duration::milliseconds(ticks.saturating_mul(10))
}

/// MySQL's tablespaces and Redis's dump. A table's file holds its rows as InnoDB does, one value
/// after another in the page after the first three, so `strings` finds them; the rest is zeroes.
fn data_files(reader: std::net::IpAddr, boot: DateTime<Utc>, now: DateTime<Utc>) -> Vec<Live> {
    let own = |name: &str, blob: Blob, at: DateTime<Utc>| -> Live {
        (format!("/var/lib/mysql/{name}"), blob, 0o640, MYSQL, at)
    };
    let started = after(boot, 1_744);
    let recent = now - Duration::seconds(now.timestamp().rem_euclid(540) + 20);
    let hex = |n: u64| format!("{:016x}", decoy::pick("server-uuid", n));
    let (a, b) = (hex(0), hex(1));
    let uuid = format!(
        "{}-{}-11ee-{}-{}",
        a.get(..8).unwrap_or(""),
        a.get(8..12).unwrap_or(""),
        b.get(..4).unwrap_or(""),
        b.get(4..).unwrap_or(""),
    );
    // `head`, zeroes up to `at`, `body`, and zeroes up to `len`. Zeroes take no memory: this is
    // held for as long as the session is.
    let sparse = |head: &[u8], at: u64, body: Vec<u8>, len: u64| {
        let gap = at.saturating_sub(head.len() as u64);
        let rest = len.saturating_sub(at.saturating_add(body.len() as u64));
        Blob::join([
            Blob::from_bytes(head),
            Blob::fill(0, gap),
            Blob::from_bytes(body),
            Blob::fill(0, rest),
        ])
    };
    let mut files = vec![
        own(
            "auto.cnf",
            Blob::from_bytes(format!("[auto]\nserver-uuid={uuid}\n")),
            boot,
        ),
        own("ibdata1", Blob::fill(0, 12 * MIB), recent),
        own("ib_logfile0", Blob::fill(0, 48 * MIB), recent),
        own("ib_logfile1", Blob::fill(0, 48 * MIB), started),
        own("ibtmp1", Blob::fill(0, 12 * MIB), started),
        (
            "/var/lib/redis/dump.rdb".to_string(),
            Blob::from_bytes(redis_dump(reader)),
            0o660,
            REDIS,
            recent,
        ),
    ];
    for table in decoy::tables(reader, Place::Database) {
        let mut names = Vec::new();
        for column in table.columns {
            names.push(column.len() as u8 + 1);
            names.extend_from_slice(column.as_bytes());
            names.push(0xff);
        }
        let len = 8_192 + names.len() as u64 + 96;
        files.push(own(
            &format!("portal/{}.frm", table.name),
            sparse(&[0xfe, 0x01, 0x0a, 0x0c], 8_192, names, len),
            boot - Duration::days(40),
        ));
        let mut rows = Vec::new();
        for row in &table.rows {
            for value in row.iter().skip(1).flatten() {
                rows.extend_from_slice(value.as_bytes());
            }
            rows.extend_from_slice(&[0, 0, 0x10, 0]);
        }
        let len = (ROWS_AT + rows.len() as u64)
            .next_multiple_of(16_384)
            .max(6 * 16_384);
        files.push(own(
            &format!("portal/{}.ibd", table.name),
            sparse(&[], ROWS_AT, rows, len),
            recent,
        ));
    }
    files
}

/// The start of a Redis dump, with the cache's keys and values in it.
fn redis_dump(reader: std::net::IpAddr) -> Vec<u8> {
    let mut out = b"REDIS0011\xfa\x09redis-ver\x057.2.4\xfa\x0aredis-bits\xc0\x40\xfe\x00".to_vec();
    for (key, value) in decoy::cache(reader) {
        out.push(0);
        for text in [key, value] {
            // A 14-bit length.
            out.extend_from_slice(&((text.len() as u16 & 0x3fff) | 0x4000).to_be_bytes());
            out.extend_from_slice(text.as_bytes());
        }
    }
    out.push(0xff);
    out.extend_from_slice(&decoy::pick("rdb-sum", 0).to_be_bytes());
    out
}

fn logs(boot: DateTime<Utc>, now: DateTime<Utc>) -> Vec<Live> {
    let midnight = now.date_naive().and_time(chrono::NaiveTime::MIN).and_utc();
    let today = access(midnight.max(boot), now);
    let yesterday = access((midnight - Duration::days(1)).max(boot), midnight);
    let mysql = after(boot, 1_744).format("%Y-%m-%dT%H:%M:%S");
    let mysql: String = [
        ("104233", "/usr/sbin/mysqld (mysqld 5.7.42) starting as process 712 ..."),
        ("108120", "InnoDB: Initializing buffer pool, total size = 128M, instances = 1, chunk size = 128M"),
        ("116874", "InnoDB: Completed initialization of buffer pool"),
        ("151902", "InnoDB: Highest supported file format is Barracuda."),
        ("214377", "InnoDB: 5.7.42 started; log sequence number 2837114"),
        ("221560", "Plugin 'FEDERATED' is disabled."),
        ("229018", "Server hostname (bind-address): '::'; port: 3306"),
        ("229046", "IPv6 is available."),
        ("229061", "Server socket created on IP: '::'."),
        ("247715", "/usr/sbin/mysqld: ready for connections."),
    ]
    .iter()
    .map(|(micros, text)| format!("{mysql}.{micros}Z 0 [Note] {text}\n"))
    .chain([
        "Version: '5.7.42'  socket: '/var/run/mysqld/mysqld.sock'  port: 3306  MySQL Community Server (GPL)\n"
            .to_string(),
    ])
    .collect();
    let pg = after(boot, 1_704);
    let stamp = pg.format("%Y-%m-%d %H:%M:%S");
    let shut = (boot - Duration::seconds(41)).format("%Y-%m-%d %H:%M:%S");
    let postgres = format!(
        "{stamp}.118 UTC [702] LOG:  starting PostgreSQL {} on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, 64-bit\n\
         {stamp}.119 UTC [702] LOG:  listening on IPv4 address \"0.0.0.0\", port 5432\n\
         {stamp}.119 UTC [702] LOG:  listening on IPv6 address \"::\", port 5432\n\
         {stamp}.121 UTC [702] LOG:  listening on Unix socket \"/var/run/postgresql/.s.PGSQL.5432\"\n\
         {stamp}.131 UTC [713] LOG:  database system was shut down at {shut} UTC\n\
         {stamp}.142 UTC [702] LOG:  database system is ready to accept connections\n",
        crate::decoy_pg::VERSION
    );
    let at = |t: DateTime<Utc>| t.format("%d %b %Y %H:%M:%S").to_string();
    let start = at(after(boot, 1_708));
    let mut redis = format!(
        "705:C {start}.061 * oO0OoO0OoO0Oo Redis is starting oO0OoO0OoO0Oo\n\
         705:C {start}.061 * Redis version=7.2.4, bits=64, commit=00000000, modified=0, pid=705, just started\n\
         705:C {start}.061 * Configuration loaded\n\
         705:M {start}.062 * monotonic clock: POSIX clock_gettime\n\
         705:M {start}.064 * Running mode=standalone, port=6379.\n\
         705:M {start}.065 * Server initialized\n\
         705:M {start}.066 * Ready to accept connections tcp\n"
    );
    // The hourly saves of the last half day.
    let hour = now.timestamp().div_euclid(3600);
    let mut saved = after(boot, 1_708);
    for n in hour.saturating_sub(12)..hour {
        let pick = decoy::pick("redis-save", n as u64);
        let Some(when) = DateTime::from_timestamp(n * 3600 + (pick % 3_500) as i64, 0) else {
            continue;
        };
        if when <= saved {
            continue;
        }
        saved = when;
        let (when, pid, ms) = (at(when), 2_000 + n.rem_euclid(150), pick % 700 + 100);
        redis.push_str(&format!(
            "705:M {when}.{ms} * 1 changes in 3600 seconds. Saving...\n\
             705:M {when}.{ms} * Background saving started by pid {pid}\n\
             {pid}:C {when}.{} * DB saved on disk\n\
             705:M {when}.{} * Background saving terminated with success\n",
            ms + 9,
            ms + 101
        ));
    }
    vec![
        access_log("", today),
        access_log(".1", yesterday),
        (
            "/var/log/mysql/error.log".into(),
            Blob::from_bytes(mysql),
            0o640,
            (MYSQL.0, ADM_GID),
            after(boot, 1_770),
        ),
        (
            "/var/log/postgresql/postgresql-14-main.log".into(),
            Blob::from_bytes(postgres),
            0o640,
            (POSTGRES.0, ADM_GID),
            pg,
        ),
        (
            "/var/log/redis/redis-server.log".into(),
            Blob::from_bytes(redis),
            0o640,
            REDIS,
            saved,
        ),
    ]
}

/// `log` with the reader's own visits from `from` to `to` at their places in it.
fn with_visits(
    log: (String, DateTime<Utc>),
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    reader: std::net::IpAddr,
    visits: &[(i64, Visit)],
) -> (String, DateTime<Utc>) {
    const STAMP: &str = "%d/%b/%Y:%H:%M:%S +0000";
    let (mut text, mut last) = log;
    for (at, v) in visits {
        let Some(at) = DateTime::from_timestamp_millis(*at).filter(|at| *at >= from && *at <= to)
        else {
            continue;
        };
        // Before the first line that is later.
        let place = text
            .split_inclusive('\n')
            .scan(0, |next, line| {
                let start = *next;
                *next += line.len();
                Some((start, line))
            })
            .find(|(_, line)| {
                line.split_once('[')
                    .and_then(|(_, rest)| rest.split_once(']'))
                    .and_then(|(stamp, _)| chrono::NaiveDateTime::parse_from_str(stamp, STAMP).ok())
                    .is_some_and(|t| t > at.naive_utc())
            })
            .map_or(text.len(), |(start, _)| start);
        let line = format!(
            "{reader} - - [{}] \"{}\" {} {} \"{}\" \"{}\"\n",
            at.format(STAMP),
            v.request,
            v.status,
            v.size,
            v.referer,
            v.agent
        );
        text.insert_str(place, &line);
        last = last.max(at);
    }
    (text, last)
}

/// nginx's combined log from `from` to `to`: about one visit an hour in working hours and fewer
/// otherwise, the same ones however often it is read. And when the last was written.
fn access(from: DateTime<Utc>, to: DateTime<Utc>) -> (String, DateTime<Utc>) {
    const BROWSER: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    const STEPS: [(&str, u16, u32, &str); 6] = [
        ("GET /login", 200, 1_187, "-"),
        ("POST /login", 302, 0, "/login"),
        ("GET /admin", 200, 2_410, "/login"),
        ("GET /admin/orders", 200, 7_936, "/admin"),
        ("GET /admin/users", 200, 3_122, "/admin"),
        ("GET /admin/files", 200, 1_544, "/admin"),
    ];
    let mut out = String::new();
    let mut last = from;
    let slot = 3_000;
    for n in from.timestamp().div_euclid(slot)..=to.timestamp().div_euclid(slot) {
        let pick = decoy::pick("visit", n as u64);
        let hour = (n * slot).rem_euclid(86_400) / 3_600;
        if !(14..24).contains(&hour) && !pick.is_multiple_of(3) {
            continue;
        }
        let person = 6 + (pick >> 8) % 5;
        let mut second = n * slot + ((pick >> 16) % 900) as i64;
        let first = if (pick >> 24).is_multiple_of(3) { 0 } else { 3 };
        for (step, (request, status, size, referer)) in STEPS.iter().enumerate().skip(first) {
            if first == 3 && (pick >> (32 + step)) & 1 == 0 {
                continue;
            }
            let Some(at) = DateTime::from_timestamp(second, 0).filter(|at| *at >= from && *at < to)
            else {
                break;
            };
            let referer = match *referer {
                "-" => "-".to_string(),
                path => format!("http://{}{path}", crate::persona::hostname()),
            };
            out.push_str(&format!(
                "10.8.0.{person} - - [{}] \"{request} HTTP/1.1\" {status} {size} \"{referer}\" \"{BROWSER}\"\n",
                at.format("%d/%b/%Y:%H:%M:%S +0000")));
            last = at;
            second += 2 + ((pick >> (40 + step)) % 19) as i64;
        }
    }
    (out, last)
}
