//! The made-up business behind the honeypot's services: a small customer portal, its database, its
//! cache and its web pages. One module, so the services agree: the database the web server's
//! `/.env` names holds the users the portal lists, and an export downloaded over HTTP matches what
//! MySQL returns.
//!
//! Everything here is invented and derived from the persona's hostname, so two sites do not hold
//! the same people, and one site holds the same ones after a restart. Mail addresses are under
//! `.internal`, which can never be a real domain, and the password hashes are random text that no
//! password matches. The only secrets are canaries ([`crate::canary`]).

use std::net::IpAddr;

use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};

use crate::canary::{self, Place};
use crate::persona;

/// The database's name, as `/.env` gives it.
pub const DATABASE: &str = "portal";

pub struct Table {
    pub name: &'static str,
    pub columns: &'static [&'static str],
    pub rows: Vec<Vec<Option<String>>>,
}

const FIRST: [&str; 20] = [
    "Aaron", "Beth", "Carla", "Daniel", "Elena", "Frank", "Grace", "Hector", "Irene", "Jason",
    "Karen", "Luis", "Megan", "Nathan", "Olivia", "Paul", "Rosa", "Steven", "Tina", "Victor",
];
const LAST: [&str; 20] = [
    "Abbott", "Barnes", "Castillo", "Dawson", "Ellis", "Foster", "Garner", "Hayes", "Ingram",
    "Jensen", "Keller", "Lowe", "Mercer", "Nolan", "Ortega", "Pruitt", "Quinn", "Reyes", "Sutton",
    "Walsh",
];
const CUSTOMER_A: [&str; 12] = [
    "Harbor", "Cedar", "Summit", "Lakeside", "Granite", "Prairie", "Copper", "Willow", "Ridge",
    "Delta", "Maple", "Anchor",
];
const CUSTOMER_B: [&str; 6] = [
    "Supply",
    "Logistics",
    "Interiors",
    "Fabrication",
    "Foods",
    "Dental",
];
const STATUSES: [&str; 4] = ["paid", "paid", "shipped", "pending"];

/// A stable number for this site: the same every time it is asked for.
pub(crate) fn pick(label: &str, n: u64) -> u64 {
    let mut h = Sha256::new();
    h.update(persona::hostname());
    h.update([0]);
    h.update(label);
    h.update(n.to_be_bytes());
    u64::from_be_bytes(h.finalize()[..8].try_into().expect("eight of 32 bytes"))
}

fn of<'a>(list: &[&'a str], label: &str, n: u64) -> &'a str {
    list[(pick(label, n) % list.len() as u64) as usize]
}

/// `len` characters of the alphabet bcrypt writes.
fn hash_text(label: &str, n: u64, len: usize) -> String {
    const B: &[u8; 64] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    (0..len as u64)
        .map(|i| char::from(B[(pick(label, n << 8 | i) % 64) as usize]))
        .collect()
}

/// What PostgreSQL would store for `user`'s password: random text of an md5 hash's shape.
pub(crate) fn md5_text(user: &str) -> String {
    format!(
        "md5{:016x}{:016x}",
        pick(&format!("pg-{user}"), 0),
        pick(&format!("pg-{user}"), 1)
    )
}

fn stamp(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%d %H:%M:%S").to_string()
}

/// A moment on the day `days` before `now`, at a time of day fixed for (`label`, day). On the
/// current day it can still be ahead.
fn on_day(now: DateTime<Utc>, days: i64, label: &str) -> DateTime<Utc> {
    let midnight = now.date_naive() - Duration::days(days);
    let day = midnight.signed_duration_since(DateTime::UNIX_EPOCH.date_naive());
    // Working hours in the Americas.
    let second = 14 * 3600 + (pick(label, day.num_days() as u64) % (9 * 3600)) as i64;
    midnight.and_time(chrono::NaiveTime::MIN).and_utc() + Duration::seconds(second)
}

fn text(s: impl Into<String>) -> Option<String> {
    Some(s.into())
}

/// The portal's tables as `reader` is shown them. `place` says which service is showing them, and
/// so which canary the mail password in `settings` is.
pub fn tables(reader: IpAddr, place: Place) -> Vec<Table> {
    let now = Utc::now();
    let mut users = vec![vec![
        text("1"),
        text("Administrator"),
        text("admin@portal.internal"),
        text("admin"),
        text(format!("$2y$10${}", hash_text("user-hash", 1, 53))),
        text(stamp(on_day(now, 1, "admin-login"))),
    ]];
    let start = pick("users", 0);
    for i in 0..11u64 {
        let first = FIRST[((start + i * 7) % 20) as usize];
        let last = LAST[((start / 20 + i * 3) % 20) as usize];
        users.push(vec![
            text((i + 2).to_string()),
            text(format!("{first} {last}")),
            text(format!(
                "{}.{}@portal.internal",
                first.to_lowercase(),
                last.to_lowercase()
            )),
            text(if i < 2 { "manager" } else { "staff" }),
            text(format!("$2y$10${}", hash_text("user-hash", i + 2, 53))),
            text(stamp(on_day(
                now,
                (pick("seen", i) % 25) as i64 + 1,
                &format!("login-{i}"),
            ))),
        ]);
    }

    // One order a day, numbered by the day, so the list moves forward by itself and an order keeps
    // its number and contents.
    let today = now
        .date_naive()
        .signed_duration_since(DateTime::UNIX_EPOCH.date_naive());
    // Today's appears once its time has passed.
    let newest = i64::from(on_day(now, 0, "order") > now);
    let orders = (newest..newest + 45)
        .rev()
        .map(|ago| {
            let day = (today.num_days() - ago) as u64;
            let cents = 4_500 + pick("total", day) % 480_000;
            vec![
                text((day - 18_900).to_string()),
                text(format!(
                    "{} {}",
                    of(&CUSTOMER_A, "customer-a", day % 23),
                    of(&CUSTOMER_B, "customer-b", day % 23)
                )),
                text(format!("{}.{:02}", cents / 100, cents % 100)),
                text(if ago < 2 {
                    "pending"
                } else {
                    of(&STATUSES, "status", day)
                }),
                text(stamp(on_day(now, ago, "order"))),
            ]
        })
        .collect();

    let password = canary::active().map_or_else(String::new, |c| c.password(place, reader));
    let settings = [
        ("site_name", "Portal".to_string()),
        ("maintenance", "0".to_string()),
        ("backup_schedule", "daily 02:30".to_string()),
        ("mail_host", "127.0.0.1".to_string()),
        ("mail_username", "deploy".to_string()),
        ("mail_password", password),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (key, value))| vec![text((i + 1).to_string()), text(key), text(value)])
    .collect();

    vec![
        Table {
            name: "orders",
            columns: &["id", "customer", "total", "status", "created_at"],
            rows: orders,
        },
        Table {
            name: "settings",
            columns: &["id", "name", "value"],
            rows: settings,
        },
        Table {
            name: "users",
            columns: &["id", "name", "email", "role", "password", "last_login_at"],
            rows: users,
        },
    ]
}

/// `CREATE TABLE` for `table`, as MySQL prints it.
pub fn create_table(table: &Table) -> String {
    let mut out = format!("CREATE TABLE `{}` (\n", table.name);
    for column in table.columns {
        let kind = match *column {
            "id" => "int(10) unsigned NOT NULL AUTO_INCREMENT",
            "total" => "decimal(10,2) NOT NULL",
            c if c.ends_with("_at") => "timestamp NULL DEFAULT NULL",
            _ => "varchar(255) NOT NULL",
        };
        out.push_str(&format!("  `{column}` {kind},\n"));
    }
    out + "  PRIMARY KEY (`id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8"
}

/// The database as an export file.
pub fn sql_dump(tables: &[Table]) -> String {
    let mut out = format!(
        "-- MySQL dump 10.13  Distrib 5.7.42, for Linux (x86_64)\n--\n\
         -- Host: 127.0.0.1    Database: {DATABASE}\n\
         -- ------------------------------------------------------\n\
         -- Server version\t5.7.42\n\n"
    );
    for table in tables {
        out.push_str(&format!(
            "DROP TABLE IF EXISTS `{}`;\n{};\n\nINSERT INTO `{}` VALUES ",
            table.name,
            create_table(table),
            table.name
        ));
        for (i, row) in table.rows.iter().enumerate() {
            out.push_str(if i == 0 { "(" } else { ",(" });
            for (j, cell) in row.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                match cell {
                    Some(v) if j == 0 => out.push_str(v),
                    Some(v) => out.push_str(&format!("'{v}'")),
                    None => out.push_str("NULL"),
                }
            }
            out.push(')');
        }
        out.push_str(";\n\n");
    }
    out.push_str(&format!(
        "-- Dump completed on {}\n",
        stamp(on_day(Utc::now(), 1, "backup"))
    ));
    out
}

/// The cache's keys and values: what the portal would keep in Redis.
pub fn cache(reader: IpAddr) -> Vec<(String, String)> {
    let mut keys = vec![(
        "portal_cache:settings".to_string(),
        serde_json::json!({
            "mail_host": "127.0.0.1",
            "mail_username": "deploy",
            "mail_password": canary::active()
                .map_or_else(String::new, |c| c.password(Place::RedisCache, reader)),
        })
        .to_string(),
    )];
    for i in 0..5 {
        let id: String = (0..3)
            .map(|n| format!("{:016x}", pick("session", i << 4 | n)))
            .collect();
        keys.push((
            format!("portal_session:{}", &id[..40]),
            serde_json::json!({ "user_id": pick("session-user", i) % 12 + 1 }).to_string(),
        ));
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_data_is_stable_whole_and_names_nobody_real() {
        let reader = "203.0.113.5".parse().unwrap();
        let (a, b) = (
            tables(reader, Place::Database),
            tables(reader, Place::Database),
        );
        for (x, y) in a.iter().zip(&b) {
            assert_eq!(x.rows[0], y.rows[0], "{}", x.name);
            for row in &x.rows {
                assert_eq!(row.len(), x.columns.len(), "{}", x.name);
                // The dump quotes without escaping.
                assert!(row.iter().flatten().all(|v| !v.contains(['\'', '\\'])));
            }
        }
        let users = &a[2];
        let mut emails: Vec<_> = users.rows.iter().map(|r| r[2].clone().unwrap()).collect();
        assert!(emails.iter().all(|e| e.ends_with("@portal.internal")));
        emails.sort();
        emails.dedup();
        assert_eq!(emails.len(), users.rows.len());
        assert_eq!(users.rows[0][4].as_ref().unwrap().len(), 60);
        // Nothing is dated in the future, and the orders run in order.
        let now = stamp(Utc::now());
        let dates: Vec<_> = a[0].rows.iter().map(|r| r[4].clone().unwrap()).collect();
        assert!(dates.iter().all(|d| *d <= now) && dates.is_sorted());
    }
}
