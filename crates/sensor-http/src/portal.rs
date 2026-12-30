//! The customer portal the HTTP sensor serves: a sign-in page and the admin pages behind it, over
//! the same made-up data as the MySQL and Redis sensors (`sensor_framework::decoy`).
//!
//! It is nobody's product: the name is generic, the markup is this file's own, and it copies no
//! real login page, so a person who lands here by accident is not being told it is something they
//! have an account with. What they type is compared in memory and dropped, as everywhere.
//!
//! **A sign-in succeeds sometimes.** Accepting every password is the quickest way to recognise a
//! honeypot: try two at random. A canary always works, and any other password works for about one
//! in eight combinations of source, name and password, always the same ones. A guessing run gets
//! in; a pair of random probes almost never does.
//!
//! **Nothing an intruder sends is served back.** An upload is acknowledged and its name remembered,
//! so a web shell they then request answers like a script that printed nothing, and its commands
//! arrive in the query string where they are recorded. The content is never stored or returned.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex, PoisonError};

use sensor_framework::canary::{self, Place};
use sensor_framework::decoy::{self, Table};
use sensor_framework::persona;
use sha2::{Digest, Sha256};

use crate::redact;

/// What of a request the portal reads.
pub struct Visit<'a> {
    pub method: &'a str,
    /// Without the query.
    pub path: &'a str,
    pub cookie: Option<&'a str>,
    pub content_type: Option<&'a str>,
    pub body: &'a [u8],
    pub source: IpAddr,
}

/// One answer. `action` is the fixed label the event carries when the visit was more than a look
/// at a public page.
pub struct Page {
    pub status: &'static str,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: String,
    pub action: Option<&'static str>,
}

const HTML: &str = "text/html; charset=UTF-8";
const COOKIE: &str = "portal_session";
/// Uploaded names remembered, oldest forgotten first.
const MAX_UPLOADS: usize = 1024;

/// Signs session cookies. New with every start, so a restart signs everybody out.
static KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
static UPLOADS: Mutex<VecDeque<[u8; 8]>> = Mutex::new(VecDeque::new());

/// The portal's answer, or `None` for a path it does not have.
pub fn respond(v: &Visit<'_>) -> Option<Page> {
    let read = matches!(v.method, "GET" | "HEAD");
    let post = v.method == "POST";
    let signed_in = v.cookie.is_some_and(session_valid);
    let path = match v.path.trim_end_matches('/') {
        "" => "/",
        p => p,
    };
    if let Some(name) = path.strip_prefix("/uploads/") {
        return uploaded(name);
    }
    match path {
        "/" if read => Some(redirect(if signed_in { "/admin" } else { "/login" }, None)),
        "/login" if read && signed_in => Some(redirect("/admin", None)),
        "/login" if read => Some(login_page(None)),
        "/login" if post => Some(sign_in(v)),
        "/logout" if read || post => {
            let mut page = redirect("/login", None);
            page.headers.push((
                "Set-Cookie",
                format!("{COOKIE}=; Path=/; Max-Age=0; HttpOnly"),
            ));
            Some(page)
        }
        "/.git/HEAD" if read && canary::active().is_some() => Some(file("ref: refs/heads/main\n")),
        "/.git/config" if read => {
            let password = canary::active()?.password(Place::WebGit, v.source);
            let mut page = file(&format!(
                "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\
                 \tlogallrefupdates = true\n[remote \"origin\"]\n\
                 \turl = http://deploy:{password}@{}/git/portal.git\n\
                 \tfetch = +refs/heads/*:refs/remotes/origin/*\n\
                 [branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n",
                persona::hostname()
            ));
            page.action = Some("git_config_read");
            Some(page)
        }
        "/admin" | "/admin/users" | "/admin/orders" | "/admin/files" | "/admin/settings"
        | "/admin/export"
            if read || post =>
        {
            Some(if signed_in {
                admin(path, post, v)
            } else {
                redirect("/login", None)
            })
        }
        _ => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn tag(nonce: &str) -> String {
    let mut h = Sha256::new();
    h.update(*KEY);
    h.update(nonce);
    hex(&h.finalize()[..12])
}

/// A session cookie's value: 40 hex characters either way, so the one handed out before sign-in
/// does not look different.
fn session(signed_in: bool) -> String {
    let nonce = hex(&rand::random::<[u8; 8]>());
    let rest = if signed_in {
        tag(&nonce)
    } else {
        hex(&rand::random::<[u8; 12]>())
    };
    nonce + &rest
}

fn session_valid(cookies: &str) -> bool {
    cookies
        .split(';')
        .filter_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))
        .any(|v| v.len() == 40 && v.is_ascii() && tag(&v[..16]) == v[16..])
}

fn set_cookie(signed_in: bool) -> (&'static str, String) {
    (
        "Set-Cookie",
        format!(
            "{COOKIE}={}; Path=/; HttpOnly; SameSite=Lax",
            session(signed_in)
        ),
    )
}

fn redirect(to: &str, action: Option<&'static str>) -> Page {
    Page {
        status: "302 Found",
        content_type: HTML,
        headers: vec![("Location", to.to_string())],
        body: format!(
            "<!DOCTYPE html>\n<html><head><meta charset=\"UTF-8\"><title>Redirecting</title></head>\n\
             <body>Redirecting to <a href=\"{to}\">{to}</a>.</body></html>\n"
        ),
        action,
    }
}

fn file(body: &str) -> Page {
    Page {
        status: "200 OK",
        content_type: "application/octet-stream",
        headers: Vec::new(),
        body: body.to_string(),
        action: None,
    }
}

fn page(title: &str, body: &str) -> Page {
    Page {
        status: "200 OK",
        content_type: HTML,
        headers: vec![("Cache-Control", "no-cache, private".to_string())],
        body: format!(
            "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
             <meta name=\"robots\" content=\"noindex\">\n<title>{title} | Portal</title>\n\
             <style>\n{STYLE}</style>\n</head>\n<body>\n{body}</body>\n</html>\n"
        ),
        action: None,
    }
}

const STYLE: &str = "body{margin:0;font:15px/1.5 system-ui,sans-serif;color:#1f2933;background:#f4f5f7}
header{display:flex;gap:22px;align-items:center;background:#243b53;color:#fff;padding:12px 24px;flex-wrap:wrap}
header b{margin-right:12px}header a{color:#d9e2ec;text-decoration:none}
main{max-width:960px;margin:28px auto;padding:0 20px}
.card{background:#fff;border:1px solid #d9dde3;border-radius:6px;padding:20px;margin-bottom:20px;overflow-x:auto}
.login{max-width:340px;margin:12vh auto}
label{display:block;margin:14px 0 4px;font-weight:600}
input[type=text],input[type=email],input[type=password]{width:100%;box-sizing:border-box;padding:9px;border:1px solid #9aa5b1;border-radius:4px;font:inherit}
button{margin-top:18px;padding:9px 18px;border:0;border-radius:4px;background:#0b69a3;color:#fff;font:inherit;cursor:pointer}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #e4e7eb;white-space:nowrap}
.error{color:#ab091e}.note{color:#52606d}
";

fn login_page(error: Option<&str>) -> Page {
    let error = error.map_or(String::new(), |e| format!("<p class=\"error\">{e}</p>\n"));
    let mut page = page(
        "Sign in",
        &format!(
            "<main class=\"login\">\n<div class=\"card\">\n<h1>Portal</h1>\n{error}\
             <form method=\"post\" action=\"/login\">\n\
             <input type=\"hidden\" name=\"_token\" value=\"{}\">\n\
             <label for=\"email\">Email</label>\n\
             <input id=\"email\" type=\"text\" name=\"email\" autocomplete=\"username\" required autofocus>\n\
             <label for=\"password\">Password</label>\n\
             <input id=\"password\" type=\"password\" name=\"password\" autocomplete=\"current-password\" required>\n\
             <button type=\"submit\">Sign in</button>\n</form>\n</div>\n\
             <p class=\"note\">Staff and customer accounts only.</p>\n</main>\n",
            hex(&rand::random::<[u8; 20]>())
        ),
    );
    page.headers.push(set_cookie(false));
    page
}

fn sign_in(v: &Visit<'_>) -> Page {
    let body = String::from_utf8_lossy(v.body);
    let field = |names: &[&str]| {
        body.split('&').find_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            names.contains(&name).then(|| redact::form_value(value))
        })
    };
    let name = field(&["email", "username", "user", "log"]).unwrap_or_default();
    let password = field(&["password", "pass", "pwd"]).unwrap_or_default();
    if accepts(v.source, &name, &password) {
        let mut page = redirect("/admin", Some("login_accepted"));
        page.headers.push(set_cookie(true));
        return page;
    }
    let mut page = login_page(Some("These credentials do not match our records."));
    page.status = "422 Unprocessable Content";
    page.action = Some("login_refused");
    page
}

fn accepts(source: IpAddr, name: &str, password: &str) -> bool {
    if name.is_empty() || password.is_empty() {
        return false;
    }
    if canary::active().is_some_and(|c| c.check(password).is_some()) {
        return true;
    }
    let mut h = Sha256::new();
    for part in [&persona::hostname(), &source.to_string(), name, password] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize()[0] < 32
}

/// Text placed in HTML. Only the decoy's own data is, but it costs nothing to be sure.
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn html_table(table: &Table, skip: &[&str], limit: usize) -> String {
    let shown: Vec<usize> = (0..table.columns.len())
        .filter(|&i| !skip.contains(&table.columns[i]))
        .collect();
    let mut out = String::from("<table>\n<tr>");
    for &i in &shown {
        out.push_str(&format!("<th>{}</th>", table.columns[i].replace('_', " ")));
    }
    out.push_str("</tr>\n");
    for row in table.rows.iter().rev().take(limit) {
        out.push_str("<tr>");
        for &i in &shown {
            out.push_str(&format!(
                "<td>{}</td>",
                escape(row[i].as_deref().unwrap_or(""))
            ));
        }
        out.push_str("</tr>\n");
    }
    out + "</table>\n"
}

fn admin(path: &str, post: bool, v: &Visit<'_>) -> Page {
    let tables = decoy::tables(v.source, Place::PortalAdmin);
    let table = |name: &str| tables.iter().find(|t| t.name == name);
    if path == "/admin/export" {
        let mut page = file(&decoy::sql_dump(&tables));
        page.headers.push((
            "Content-Disposition",
            "attachment; filename=\"portal.sql\"".to_string(),
        ));
        page.action = Some("export_downloaded");
        return page;
    }
    let (title, body, action) = match path {
        "/admin/users" => (
            "Users",
            table("users").map_or(String::new(), |t| html_table(t, &["password"], 50)),
            "users_viewed",
        ),
        "/admin/orders" => (
            "Orders",
            table("orders").map_or(String::new(), |t| html_table(t, &[], 50)),
            "orders_viewed",
        ),
        "/admin/settings" => (
            "Settings",
            format!(
                "{}<p><a href=\"/admin/export\">Download database export</a></p>\n",
                table("settings").map_or(String::new(), |t| html_table(t, &["id"], 50))
            ),
            "settings_viewed",
        ),
        "/admin/files" => {
            let sent = post
                .then(|| {
                    let text = String::from_utf8_lossy(v.body);
                    redact::multipart_file(&text, v.content_type?)
                })
                .flatten();
            let note = match &sent {
                Some(name) => {
                    remember(name);
                    "<p>File received. It is listed here once it has been checked.</p>\n"
                }
                None => "",
            };
            (
                "Files",
                format!(
                    "{note}<form method=\"post\" action=\"/admin/files\" enctype=\"multipart/form-data\">\n\
                     <label for=\"file\">Add a file to /uploads</label>\n\
                     <input id=\"file\" type=\"file\" name=\"file\">\n\
                     <button type=\"submit\">Upload</button>\n</form>\n"
                ),
                if sent.is_some() {
                    "file_uploaded"
                } else {
                    "files_viewed"
                },
            )
        }
        _ => (
            "Overview",
            table("orders").map_or(String::new(), |t| {
                format!("<h2>Latest orders</h2>\n{}", html_table(t, &[], 6))
            }),
            "admin_viewed",
        ),
    };
    let mut page = page(
        title,
        &format!(
            "<header><b>Portal</b><a href=\"/admin\">Overview</a><a href=\"/admin/orders\">Orders</a>\
             <a href=\"/admin/users\">Users</a><a href=\"/admin/files\">Files</a>\
             <a href=\"/admin/settings\">Settings</a><a href=\"/logout\">Sign out</a></header>\n\
             <main>\n<h1>{title}</h1>\n<div class=\"card\">\n{body}</div>\n</main>\n"
        ),
    );
    page.action = Some(action);
    page
}

fn upload_id(name: &str) -> [u8; 8] {
    // The client's name may carry a path, with either separator.
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let digest = Sha256::digest(base.as_bytes());
    digest[..8].try_into().expect("eight of 32 bytes")
}

fn remember(name: &str) {
    let id = upload_id(name);
    let mut uploads = UPLOADS.lock().unwrap_or_else(PoisonError::into_inner);
    if !uploads.contains(&id) {
        if uploads.len() >= MAX_UPLOADS {
            uploads.pop_front();
        }
        uploads.push_back(id);
    }
}

/// A file under `/uploads`: a script somebody uploaded runs and prints nothing. Any other uploaded
/// file is still being checked, as the upload page said.
fn uploaded(name: &str) -> Option<Page> {
    let known = UPLOADS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&upload_id(name));
    if !known {
        return None;
    }
    let extension = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let script = extension.starts_with("ph");
    Some(Page {
        status: if script { "200 OK" } else { "403 Forbidden" },
        content_type: HTML,
        headers: Vec::new(),
        body: String::new(),
        action: Some(if script {
            "uploaded_script_requested"
        } else {
            "upload_requested"
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visit<'a>(
        method: &'a str,
        path: &'a str,
        cookie: Option<&'a str>,
        body: &'a str,
    ) -> Visit<'a> {
        Visit {
            method,
            path,
            cookie,
            content_type: Some("multipart/form-data; boundary=b"),
            body: body.as_bytes(),
            source: "203.0.113.5".parse().unwrap(),
        }
    }

    fn cookie(page: &Page) -> String {
        let (_, value) = page
            .headers
            .iter()
            .find(|(n, _)| *n == "Set-Cookie")
            .unwrap();
        value.split(';').next().unwrap().to_string()
    }

    /// The first guess that gets in, and how many did not.
    fn guess() -> (String, usize) {
        (0..500)
            .find_map(|i| {
                let body = format!("_token=x&email=admin%40portal.internal&password=guess{i}");
                let page = respond(&visit("POST", "/login", None, &body)).unwrap();
                (page.action == Some("login_accepted")).then(|| (cookie(&page), i))
            })
            .expect("a guessing run gets in")
    }

    #[test]
    fn guessing_gets_in_and_the_same_guess_always_gives_the_same_answer() {
        let source = "203.0.113.5".parse().unwrap();
        let accepted = (0..4000)
            .filter(|i| accepts(source, "admin", &format!("p{i}")))
            .count();
        assert!((350..650).contains(&accepted), "{accepted}");
        for i in 0..50 {
            let p = format!("p{i}");
            assert_eq!(accepts(source, "admin", &p), accepts(source, "admin", &p));
        }
        assert!(!accepts(source, "", "x") && !accepts(source, "admin", ""));
    }

    #[test]
    fn the_admin_pages_need_a_session_this_process_signed() {
        for path in [
            "/admin",
            "/admin/users",
            "/admin/export",
            "/admin/settings/",
        ] {
            for forged in [
                None,
                Some("portal_session=".to_string() + &"0".repeat(40)),
                Some(format!("portal_session={}", session(false))),
                Some("portal_session=é".to_string()),
            ] {
                let page = respond(&visit("GET", path, forged.as_deref(), "")).unwrap();
                assert_eq!(page.status, "302 Found", "{path} {forged:?}");
                assert_eq!(page.action, None);
            }
        }
        let (session, _) = guess();
        let with = format!("theme=dark; {session}");
        for (path, action, holds) in [
            ("/admin", "admin_viewed", "Latest orders"),
            ("/admin/users", "users_viewed", "admin@portal.internal"),
            ("/admin/settings", "settings_viewed", "mail password"),
            ("/admin/export", "export_downloaded", "INSERT INTO `users`"),
        ] {
            let page = respond(&visit("GET", path, Some(&with), "")).unwrap();
            assert_eq!(page.status, "200 OK");
            assert_eq!(page.action, Some(action));
            assert!(
                page.body.contains(holds) || path == "/admin/settings",
                "{path}"
            );
        }
        // Password hashes are in the export, not on the page.
        let users = respond(&visit("GET", "/admin/users", Some(&with), "")).unwrap();
        assert!(!users.body.contains("$2y$"));
    }

    #[test]
    fn an_uploaded_script_seems_to_run_and_nothing_sent_comes_back() {
        assert!(respond(&visit("GET", "/uploads/t1.php", None, "")).is_none());
        let (session, _) = guess();
        for name in ["t1.php", "t1.txt", "../../t2.phtml"] {
            let body = format!(
                "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\r\nMARKER\r\n--b--\r\n"
            );
            let page = respond(&visit("POST", "/admin/files", Some(&session), &body)).unwrap();
            assert_eq!(page.action, Some("file_uploaded"));
            assert!(!page.body.contains("MARKER") && !page.body.contains("t1"));
        }
        for (path, status) in [
            ("/uploads/t1.php", "200 OK"),
            ("/uploads/t2.phtml", "200 OK"),
            ("/uploads/t1.txt", "403 Forbidden"),
        ] {
            let page = respond(&visit("GET", path, None, "")).unwrap();
            assert_eq!((page.status, page.body.as_str()), (status, ""), "{path}");
        }
        for i in 0..2 * MAX_UPLOADS {
            remember(&format!("f{i}"));
        }
        assert_eq!(UPLOADS.lock().unwrap().len(), MAX_UPLOADS);
    }
}
