use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt};

use sensor_framework::decoy_pg::{self, Block, Column, Failure, Reply, Row, Session, type_oid};
use sensor_framework::listener::normalize_dual_stack;
use sensor_framework::returning;
use sensor_framework::sanitize_value;
use sensor_framework::{
    ConnectionBounds, EventEmitter, MaybeTlsStream, TlsServer, Uuid, WanResolver,
};
use sensor_wire::{
    PROTO_TCP, SIGNAL_HONEYPOT_COMMAND_EXEC, SIGNAL_HONEYPOT_CONNECTION,
    SIGNAL_HONEYPOT_LOGIN_ATTEMPT, SensorEvent, WIRE_VERSION,
};

use crate::{with_tls, write_flush};

const PROTOCOL_LABEL: &str = "postgresql";
const MAX_STARTUP_MSG: usize = 65536;
const SSL_REQUEST_CODE: i32 = 80_877_103;
/// Sent first by libpq with `gssencmode=prefer` (its default) when built with GSSAPI, then
/// followed by an SSLRequest or a plain StartupMessage on the same connection.
const GSSENC_REQUEST_CODE: i32 = 80_877_104;

// PostgreSQL message types (server -> client)
const AUTH_MD5_PASSWORD: i32 = 5;
const AUTH_OK: i32 = 0;

/// `starttls` set: an SSLRequest is answered `S` and the session continues over TLS on this same
/// socket, as a real server with `ssl = on` does. `None`: answered `N`, as before.
#[allow(clippy::too_many_arguments)]
pub async fn handle_connection(
    mut stream: MaybeTlsStream,
    peer_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    session_id: Uuid,
    emitter: Arc<EventEmitter>,
    wan_resolver: Arc<WanResolver>,
    bounds: ConnectionBounds,
    starttls: Option<TlsServer>,
) {
    let norm_peer = normalize_dual_stack(peer_addr);
    let source_ip: IpAddr = norm_peer.ip();
    let wan_ip = local_addr
        .map(normalize_dual_stack)
        .and_then(|local| wan_resolver.resolve(local.ip()));

    let _ = emitter
        .append(&connection_event(source_ip, wan_ip, session_id))
        .await;

    let timeout = bounds.read_timeout;

    // 1. Read the StartupMessage (no message type byte - just length + protocol + params), after
    // any SSLRequest or GSSENCRequest a driver sends first. Like PostgreSQL's own
    // ProcessStartupPacket, each negotiation request is honoured at most once per connection and
    // not at all inside TLS, so at most two precede the real startup (GSSENCRequest, then
    // SSLRequest) and a client that keeps negotiating is closed rather than looped forever.
    let mut ssl_done = false;
    let mut gss_done = false;
    let body = loop {
        let mut len_buf = [0u8; 4];
        if timed_read_exact(&mut stream, &mut len_buf, timeout)
            .await
            .is_err()
        {
            return;
        }
        let msg_len = i32::from_be_bytes(len_buf) as usize;
        if !(8..=MAX_STARTUP_MSG).contains(&msg_len) {
            return;
        }

        let mut body = vec![0u8; msg_len - 4];
        if timed_read_exact(&mut stream, &mut body, timeout)
            .await
            .is_err()
        {
            return;
        }

        // `msg_len >= 8` makes the 4-byte protocol code always present. Protocol 3.0 is 196608.
        let protocol = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        match protocol {
            SSL_REQUEST_CODE if !ssl_done && !stream.is_tls() => {
                ssl_done = true;
                match starttls.as_ref() {
                    Some(tls) => {
                        if write_flush(&mut stream, b"S").await.is_err() {
                            return;
                        }
                        // Every read above is an exact-length read on the raw socket with no
                        // user-space buffer, so no plaintext sent after the SSLRequest can be
                        // replayed into the TLS session: a server that reads bytes buffered
                        // behind the SSLRequest as if they had arrived inside TLS lets an
                        // on-path party inject commands ahead of the handshake. After `S` there
                        // is no plaintext fallback.
                        stream = match stream.upgrade(tls, timeout).await {
                            Ok(upgraded) => upgraded,
                            Err(_) => return,
                        };
                    }
                    None => {
                        if write_flush(&mut stream, b"N").await.is_err() {
                            return;
                        }
                    }
                }
            }
            GSSENC_REQUEST_CODE if !gss_done && !stream.is_tls() => {
                // A server without GSSAPI answers a single `N` and keeps reading: the client then
                // sends an SSLRequest or a plain StartupMessage.
                gss_done = true;
                if write_flush(&mut stream, b"N").await.is_err() {
                    return;
                }
            }
            // A repeated request, or any request inside TLS, is not a startup message; a real
            // server refuses it.
            SSL_REQUEST_CODE | GSSENC_REQUEST_CODE => return,
            _ => break body,
        }
    };
    let tls = stream.is_tls();

    // Parse key=value pairs from startup message (after 4-byte protocol version)
    let username = parse_startup_params(&body[4..], "user");
    let username = sanitize_value(&username, 255);
    let database = sanitize_value(&parse_startup_params(&body[4..], "database"), 63);

    // 2. Send AuthenticationMD5Password challenge
    let salt: [u8; 4] = rand::random(); // per-connection random MD5 salt (a constant salt is a
    // one-packet tell and lets the challenge-response be replayed)
    let mut auth_msg = Vec::new();
    auth_msg.push(b'R'); // Authentication message type
    let body_len: i32 = 4 + 4 + 4; // length + auth_type + salt
    auth_msg.extend_from_slice(&body_len.to_be_bytes());
    auth_msg.extend_from_slice(&AUTH_MD5_PASSWORD.to_be_bytes());
    auth_msg.extend_from_slice(&salt);
    if write_flush(&mut stream, &auth_msg).await.is_err() {
        return;
    }

    // 3. Read PasswordMessage ('p' + length + md5hash)
    let mut type_buf = [0u8; 1];
    if timed_read_exact(&mut stream, &mut type_buf, timeout)
        .await
        .is_err()
    {
        return;
    }
    if type_buf[0] != b'p' {
        return;
    }

    let mut pw_len = [0u8; 4];
    if timed_read_exact(&mut stream, &mut pw_len, timeout)
        .await
        .is_err()
    {
        return;
    }
    let pw_body_len = i32::from_be_bytes(pw_len) as usize;
    if !(4..=1024).contains(&pw_body_len) {
        return;
    }
    let mut _pw_body = vec![0u8; pw_body_len - 4];
    if timed_read_exact(&mut stream, &mut _pw_body, timeout)
        .await
        .is_err()
    {
        return;
    }
    // Password hash is read only to advance the protocol; discarded.

    let _ = emitter
        .append(&with_tls(
            login_event(source_ip, wan_ip, &username, session_id),
            tls,
        ))
        .await;

    // 4. Send AuthenticationOk, then what a real server sends before it will take a query:
    // its ParameterStatus set, BackendKeyData, and ReadyForQuery. Closing right after
    // AuthenticationOk, as this handler used to, ended the session before the client could send
    // anything, so whatever the attacker intended to run was never observed.
    let mut ok_msg = Vec::new();
    ok_msg.push(b'R');
    ok_msg.extend_from_slice(&8i32.to_be_bytes()); // length
    ok_msg.extend_from_slice(&AUTH_OK.to_be_bytes());
    for (name, value) in SERVER_PARAMETERS {
        ok_msg.extend_from_slice(&parameter_status(name, value));
    }
    let pid: u32 = 1000 + (rand::random::<u32>() % 60000);
    ok_msg.extend_from_slice(&backend_key_data(pid));
    ok_msg.extend_from_slice(&ready(Block::Idle));
    if write_flush(&mut stream, &ok_msg).await.is_err() {
        return;
    }

    // 5. Query loop: record every statement as a command event and answer it from the made-up
    // database (`sensor_framework::decoy_pg`), then go back to ReadyForQuery.
    let mut session = match returning::left_postgres(source_ip) {
        Some(left) => left.reconnected(&username, &database),
        None => Session::new(source_ip, &username, &database, pid),
    };
    let mut kept = session.changes();
    let mut total_read: u64 = 0;
    let mut messages = 0usize;
    // Extended-protocol error state: after an error a real server discards everything until the
    // client's Sync, then answers ReadyForQuery.
    let mut skip_until_sync = false;
    let mut statements: HashMap<Vec<u8>, Statement> = HashMap::new();
    let mut portals: HashMap<Vec<u8>, Portal> = HashMap::new();
    // A `COPY ... FROM STDIN` under way: its table, the rows so far (bounded by the session's byte
    // budget), and whether a simple Query began it.
    let mut copying: Option<(String, Vec<u8>, bool)> = None;
    loop {
        let mut type_buf = [0u8; 1];
        if timed_read_exact(&mut stream, &mut type_buf, bounds.idle_timeout)
            .await
            .is_err()
        {
            return;
        }
        let mut len_buf = [0u8; 4];
        if timed_read_exact(&mut stream, &mut len_buf, bounds.idle_timeout)
            .await
            .is_err()
        {
            return;
        }
        let msg_len = i32::from_be_bytes(len_buf);
        if !(4..=MAX_QUERY_MSG).contains(&msg_len) {
            return;
        }
        let mut body = vec![0u8; msg_len as usize - 4];
        if timed_read_exact(&mut stream, &mut body, bounds.idle_timeout)
            .await
            .is_err()
        {
            return;
        }
        total_read += 5 + body.len() as u64;
        messages += 1;
        if total_read >= bounds.max_captured_bytes || messages > MAX_QUERY_MESSAGES {
            return;
        }
        let mut reply = Vec::new();
        match type_buf[0] {
            // Terminate.
            b'X' => return,
            b'd' if copying.is_some() => {
                if let Some((_, rows, _)) = &mut copying {
                    rows.extend_from_slice(&body);
                }
            }
            b'c' | b'f' if copying.is_some() => {
                let (table, rows, simple) = copying.take().unwrap_or_default();
                if type_buf[0] == b'c' {
                    let rows = session.copied(&table, &String::from_utf8_lossy(&rows));
                    reply = command_complete(&format!("COPY {rows}"));
                } else {
                    let why = String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body));
                    let text = format!("COPY from stdin failed: {}", sanitize_value(&why, 200));
                    reply = error_response("57014", &text, None);
                    skip_until_sync = !simple;
                }
                if simple {
                    reply.extend_from_slice(&ready(session.block));
                }
            }
            _ if copying.is_some() => {}
            // Extended-protocol Sync ends the error state and the client waits for ReadyForQuery.
            b'S' => {
                skip_until_sync = false;
                reply.extend_from_slice(&ready(session.block));
            }
            // After an error a real server discards everything, a simple Query included, until
            // Sync; this guard therefore sits ahead of every other arm.
            _ if skip_until_sync => {}
            // Simple query: the statement text, NUL-terminated.
            b'Q' => {
                let sql = String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body));
                let _ = emitter
                    .append(&with_tls(
                        query_event(source_ip, wan_ip, &sql, session_id),
                        tls,
                    ))
                    .await;
                for answer in session.run(&sql) {
                    if let Reply::Rows { columns, .. } = &answer {
                        reply.extend_from_slice(&row_description(columns, &[]));
                    }
                    if let Reply::CopyIn { table, .. } = &answer {
                        copying = Some((table.clone(), Vec::new(), true));
                    }
                    reply.extend_from_slice(&answered(&sql, &answer, &[]));
                    if copying.is_some() {
                        break;
                    }
                }
                if copying.is_none() {
                    reply.extend_from_slice(&ready(session.block));
                }
            }
            // The extended protocol. A client library (psycopg, JDBC, Go's pq) sends Parse /
            // Bind / Describe / Execute / Sync rather than a simple Query, and each step expects
            // its completion message before the next. The statement text is in Parse, so that is
            // where it is recorded, and where a statement that cannot run is refused.
            b'P' => {
                // statement name NUL, query NUL, i16 parameter-type count, i32 OIDs...
                let mut parts = body.split(|&b| b == 0);
                let name = parts.next().unwrap_or(&[]).to_vec();
                let sql_bytes = parts.next().unwrap_or(&[]);
                let sql = String::from_utf8_lossy(sql_bytes).into_owned();
                let types_at = name.len() + 1 + sql_bytes.len() + 1;
                let params = parameter_types(&sql, body.get(types_at..).unwrap_or(&[]));
                let _ = emitter
                    .append(&with_tls(
                        query_event(source_ip, wan_ip, &sql, session_id),
                        tls,
                    ))
                    .await;
                match session.describe(&sql, params.len()) {
                    Ok(columns) => {
                        if statements.len() >= MAX_STATEMENTS {
                            statements.clear();
                        }
                        statements.insert(
                            name,
                            Statement {
                                sql,
                                params,
                                columns,
                            },
                        );
                        reply.extend_from_slice(&PARSE_COMPLETE);
                    }
                    Err(e) => {
                        skip_until_sync = true;
                        session.fail();
                        reply = failed(&sql, &e);
                    }
                }
            }
            b'B' => match bind(&body, &statements) {
                Ok((name, portal)) => {
                    if portals.len() >= MAX_STATEMENTS {
                        portals.clear();
                    }
                    portals.insert(name, portal);
                    reply.extend_from_slice(&BIND_COMPLETE);
                }
                Err(e) => {
                    skip_until_sync = true;
                    session.fail();
                    reply = failed("", &e);
                }
            },
            // Describe: a statement ('S') is answered with its parameter list before the row
            // description; a portal ('P') with the row description alone.
            b'D' => {
                let name = body.get(1..).unwrap_or(&[]);
                let name = name.strip_suffix(&[0]).unwrap_or(name);
                let columns = if body.first() == Some(&b'S') {
                    let found = statements.get(name);
                    let params = found.map_or(&[][..], |s| &s.params);
                    reply.extend_from_slice(&parameter_description(params));
                    found.and_then(|s| Some((s.columns.as_ref()?, &[][..])))
                } else {
                    portals
                        .get(name)
                        .and_then(|p| Some((p.columns.as_ref()?, &p.formats[..])))
                };
                match columns {
                    Some((columns, formats)) => {
                        reply.extend_from_slice(&row_description(columns, formats));
                    }
                    None => reply.extend_from_slice(&NO_DATA),
                }
            }
            b'C' => {
                let name = body.get(1..).unwrap_or(&[]);
                let name = name.strip_suffix(&[0]).unwrap_or(name);
                if body.first() == Some(&b'S') {
                    statements.remove(name);
                } else {
                    portals.remove(name);
                }
                reply.extend_from_slice(&CLOSE_COMPLETE);
            }
            b'E' => {
                let name = body.split(|&b| b == 0).next().unwrap_or(&[]);
                match portals.get(name) {
                    Some(portal) => {
                        let answer = session
                            .run_with(&portal.sql, &portal.values)
                            .pop()
                            .unwrap_or(Reply::Empty);
                        skip_until_sync = matches!(answer, Reply::Failed(_));
                        if let Reply::CopyIn { table, .. } = &answer {
                            copying = Some((table.clone(), Vec::new(), false));
                        }
                        reply = answered(&portal.sql, &answer, &portal.formats);
                    }
                    None => {
                        skip_until_sync = true;
                        let name = sanitize_value(&String::from_utf8_lossy(name), 63);
                        let text = format!("portal \"{name}\" does not exist");
                        reply = error_response("34000", &text, None);
                    }
                }
            }
            // Flush: every reply is written as it is made, so nothing is pending.
            _ => {}
        }
        // Kept before the reply: a client that has read it may be back at once.
        let now = session.changes();
        if now.is_some() && now != kept {
            returning::keep_postgres(source_ip, &session);
            kept = now;
        }
        if !reply.is_empty() && write_flush(&mut stream, &reply).await.is_err() {
            return;
        }
    }
}

/// A prepared statement: its text, its parameters' types, and the columns it returns.
struct Statement {
    sql: String,
    params: Vec<u32>,
    columns: Option<Vec<Column>>,
}

/// A statement with its parameters' values and the formats the client wants its columns in.
struct Portal {
    sql: String,
    values: Vec<Option<String>>,
    columns: Option<Vec<Column>>,
    formats: Vec<i16>,
}

/// Bind: portal NUL, statement NUL, then three counted lists: parameter formats, parameter
/// values, result formats.
fn bind(
    body: &[u8],
    statements: &HashMap<Vec<u8>, Statement>,
) -> Result<(Vec<u8>, Portal), Failure> {
    let broken = || Failure {
        code: "08P01",
        text: "invalid message format".to_string(),
        at: None,
    };
    let mut rest = body;
    let mut take = |n: usize| -> Option<&[u8]> {
        let (head, tail) = rest.split_at_checked(n)?;
        rest = tail;
        Some(head)
    };
    let mut names = body.split(|&b| b == 0);
    let portal = names.next().unwrap_or(&[]).to_vec();
    let name = names.next().unwrap_or(&[]);
    take(portal.len() + name.len() + 2).ok_or_else(broken)?;
    let statement = statements.get(name).ok_or_else(|| Failure {
        code: "26000",
        text: format!(
            "prepared statement \"{}\" does not exist",
            sanitize_value(&String::from_utf8_lossy(name), 63)
        ),
        at: None,
    })?;
    let int = |b: &[u8]| usize::from(u16::from_be_bytes([b[0], b[1]]));
    let count = int(take(2).ok_or_else(broken)?);
    let formats: Vec<usize> = take(2 * count)
        .ok_or_else(broken)?
        .chunks_exact(2)
        .map(int)
        .collect();
    let count = int(take(2).ok_or_else(broken)?);
    let mut values = Vec::new();
    for i in 0..count {
        let len = take(4).ok_or_else(broken)?;
        let len = i32::from_be_bytes([len[0], len[1], len[2], len[3]]);
        let value = match usize::try_from(len) {
            Ok(len) => Some(take(len).ok_or_else(broken)?),
            Err(_) => None,
        };
        // One format for all, or one each.
        let binary = formats.get(i).or(match &formats[..] {
            [all] => Some(all),
            _ => None,
        }) == Some(&1);
        let kind = statement.params.get(i).copied().unwrap_or(OID_TEXT);
        values.push(value.map(|v| match v.len() {
            1 if binary && kind == decoy_pg::BOOL => if v[0] == 0 { "f" } else { "t" }.to_string(),
            2 | 4 | 8
                if binary
                    && matches!(
                        kind,
                        decoy_pg::INT2 | decoy_pg::INT4 | decoy_pg::INT8 | decoy_pg::OID
                    ) =>
            {
                let sign = if v[0] >= 0x80 { -1i64 } else { 0 };
                v.iter()
                    .fold(sign, |n, &b| (n << 8) | i64::from(b))
                    .to_string()
            }
            _ => String::from_utf8_lossy(v).into_owned(),
        }));
    }
    let count = int(take(2).ok_or_else(broken)?);
    let wanted = take(2 * count)
        .ok_or_else(broken)?
        .chunks_exact(2)
        .map(|b| i16::from_be_bytes([b[0], b[1]]))
        .collect();
    let portal_of = Portal {
        sql: statement.sql.clone(),
        values,
        columns: statement.columns.clone(),
        formats: wanted,
    };
    Ok((portal, portal_of))
}

/// A message: its type, its length and its body.
fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut msg = vec![kind];
    msg.extend_from_slice(&((4 + body.len()) as i32).to_be_bytes());
    msg.extend_from_slice(body);
    msg
}

/// ReadyForQuery with the transaction's status.
fn ready(block: Block) -> Vec<u8> {
    message(
        b'Z',
        match block {
            Block::Idle => b"I",
            Block::Open => b"T",
            Block::Failed => b"E",
        },
    )
}

fn command_complete(tag: &str) -> Vec<u8> {
    let mut body = tag.as_bytes().to_vec();
    body.push(0);
    message(b'C', &body)
}

/// The format of column `i`: one for all, one each, or text.
fn format_of(formats: &[i16], i: usize) -> i16 {
    match formats {
        [all] => *all,
        each => each.get(i).copied().unwrap_or(0),
    }
}

fn row_description(columns: &[Column], formats: &[i16]) -> Vec<u8> {
    let mut body = (columns.len() as i16).to_be_bytes().to_vec();
    for (i, c) in columns.iter().enumerate() {
        body.extend_from_slice(c.name.as_bytes());
        body.push(0);
        body.extend_from_slice(&[0; 6]); // no table, no column of one
        body.extend_from_slice(&c.kind.to_be_bytes());
        let size: i16 = match c.kind {
            decoy_pg::BOOL => 1,
            decoy_pg::INT2 => 2,
            decoy_pg::INT4 | decoy_pg::OID | OID_DATE => 4,
            decoy_pg::INT8 | decoy_pg::TIMESTAMP | decoy_pg::TIMESTAMPTZ | decoy_pg::FLOAT8 => 8,
            decoy_pg::NAME => 64,
            _ => -1,
        };
        body.extend_from_slice(&size.to_be_bytes());
        body.extend_from_slice(&(-1i32).to_be_bytes());
        body.extend_from_slice(&format_of(formats, i).to_be_bytes());
    }
    message(b'T', &body)
}

fn data_row(row: &Row, columns: &[Column], formats: &[i16]) -> Vec<u8> {
    let mut body = (row.len() as i16).to_be_bytes().to_vec();
    for (i, cell) in row.iter().enumerate() {
        let Some(text) = cell else {
            body.extend_from_slice(&(-1i32).to_be_bytes());
            continue;
        };
        let bytes = match columns.get(i) {
            Some(c) if format_of(formats, i) == 1 => binary(text, c.kind),
            _ => text.as_bytes().to_vec(),
        };
        body.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
        body.extend_from_slice(&bytes);
    }
    message(b'D', &body)
}

const OID_DATE: u32 = 1082;

/// A value as the type's binary format has it; text and the types that send text are themselves.
fn binary(text: &str, kind: u32) -> Vec<u8> {
    let number = text.parse::<i64>().unwrap_or(0);
    let since_2000 = || {
        let text = text.trim_end_matches("+00");
        let at = chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.f")
            .map_or(0, |t| t.and_utc().timestamp_micros());
        at - 946_684_800_000_000
    };
    match kind {
        decoy_pg::BOOL => vec![u8::from(text == "t")],
        decoy_pg::INT2 => (number as i16).to_be_bytes().to_vec(),
        decoy_pg::INT4 => (number as i32).to_be_bytes().to_vec(),
        decoy_pg::OID => (number as u32).to_be_bytes().to_vec(),
        decoy_pg::INT8 => number.to_be_bytes().to_vec(),
        decoy_pg::FLOAT8 => text.parse::<f64>().unwrap_or(0.0).to_be_bytes().to_vec(),
        decoy_pg::TIMESTAMP | decoy_pg::TIMESTAMPTZ => since_2000().to_be_bytes().to_vec(),
        OID_DATE => {
            let day = chrono::NaiveDate::parse_from_str(text, "%Y-%m-%d").unwrap_or_default();
            let epoch = chrono::NaiveDate::from_ymd_opt(2000, 1, 1).unwrap_or_default();
            ((day - epoch).num_days() as i32).to_be_bytes().to_vec()
        }
        decoy_pg::NUMERIC => numeric(text),
        _ => text.as_bytes().to_vec(),
    }
}

/// `numeric`: groups of four decimal digits, with how many stand before the point.
fn numeric(text: &str) -> Vec<u8> {
    let (sign, text) = match text.strip_prefix('-') {
        Some(rest) => (0x4000u16, rest),
        None => (0, text),
    };
    let (whole, part) = text.split_once('.').unwrap_or((text, ""));
    let scale = part.len() as u16;
    let mut digits = "0".repeat((4 - whole.len() % 4) % 4) + whole;
    let before = digits.len() / 4;
    digits.push_str(part);
    digits.push_str(&"0".repeat((4 - part.len() % 4) % 4));
    let groups: Vec<u16> = digits
        .as_bytes()
        .chunks(4)
        .map(|g| {
            g.iter()
                .fold(0, |n, b| n * 10 + u16::from(b.wrapping_sub(b'0') % 10))
        })
        .collect();
    let mut out = Vec::new();
    for n in [groups.len() as u16, before as u16, sign, scale] {
        out.extend_from_slice(&n.to_be_bytes());
    }
    // The second field is the first group's weight, one less than the groups before the point.
    out[2..4].copy_from_slice(&(before as i16 - 1).to_be_bytes());
    for group in groups {
        out.extend_from_slice(&group.to_be_bytes());
    }
    out
}

/// The messages that answer one statement, after any row description.
fn answered(sql: &str, reply: &Reply, formats: &[i16]) -> Vec<u8> {
    let copy = |kind: u8, columns: usize| {
        let mut body = vec![0];
        body.extend_from_slice(&(columns as i16).to_be_bytes());
        body.resize(3 + 2 * columns, 0);
        message(kind, &body)
    };
    match reply {
        Reply::Done { tag, notice } => {
            let mut out = Vec::new();
            if let Some(notice) = notice {
                out = report(b'N', "NOTICE", "00000", notice, None);
            }
            out.extend_from_slice(&command_complete(tag));
            out
        }
        Reply::Rows { columns, rows, tag } => {
            let mut out = Vec::new();
            for row in rows {
                out.extend_from_slice(&data_row(row, columns, formats));
            }
            out.extend_from_slice(&command_complete(tag));
            out
        }
        Reply::CopyOut { columns, rows } => {
            let mut out = copy(b'H', *columns);
            for row in rows {
                out.extend_from_slice(&message(b'd', decoy_pg::copy_line(row).as_bytes()));
            }
            out.extend_from_slice(&message(b'c', &[]));
            out.extend_from_slice(&command_complete(&format!("COPY {}", rows.len())));
            out
        }
        Reply::CopyIn { columns, .. } => copy(b'G', *columns),
        Reply::Empty => message(b'I', &[]),
        Reply::Failed(e) => failed(sql, e),
    }
}

fn failed(sql: &str, e: &Failure) -> Vec<u8> {
    // The client is told a character, counted from one.
    let at =
        e.at.and_then(|at| sql.get(..at))
            .map(|before| before.chars().count() + 1);
    error_response(e.code, &e.text, at)
}

const PARSE_COMPLETE: [u8; 5] = [b'1', 0, 0, 0, 4];
const BIND_COMPLETE: [u8; 5] = [b'2', 0, 0, 0, 4];
const CLOSE_COMPLETE: [u8; 5] = [b'3', 0, 0, 0, 4];
const NO_DATA: [u8; 5] = [b'n', 0, 0, 0, 4];
/// Prepared statements one session may hold; the map is cleared past this, as a bound.
const MAX_STATEMENTS: usize = 64;
/// Placeholders one statement may declare; a real server allows 65535.
const MAX_PARAMETERS: usize = 256;

/// ParameterDescription: i16 count then one i32 type OID per parameter.
fn parameter_description(oids: &[u32]) -> Vec<u8> {
    let mut msg = vec![b't'];
    msg.extend_from_slice(&((4 + 2 + 4 * oids.len()) as i32).to_be_bytes());
    msg.extend_from_slice(&(oids.len() as i16).to_be_bytes());
    for oid in oids {
        msg.extend_from_slice(&oid.to_be_bytes());
    }
    msg
}

/// The parameter types a statement resolves to. Parse may declare them; an undeclared (OID 0)
/// or undeclared-by-count placeholder is resolved from an explicit `$n::type` cast in the SQL,
/// else to `text`, the type a real server gives an otherwise unconstrained literal. A real
/// server infers from column types too; this box has no columns, so `text` is its answer.
fn parameter_types(sql: &str, declared: &[u8]) -> Vec<u32> {
    let count = declared
        .get(..2)
        .map(|b| i16::from_be_bytes([b[0], b[1]]).max(0) as usize)
        .unwrap_or(0);
    let mut oids: Vec<u32> = (0..count)
        .map(|i| {
            declared
                .get(2 + 4 * i..6 + 4 * i)
                .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
                .unwrap_or(0)
        })
        .collect();
    let placeholders = placeholder_count(sql).min(MAX_PARAMETERS);
    if oids.len() < placeholders {
        oids.resize(placeholders, 0);
    }
    oids.truncate(MAX_PARAMETERS);
    for (i, oid) in oids.iter_mut().enumerate() {
        if *oid == 0 {
            *oid = cast_type(sql, i + 1).unwrap_or(OID_TEXT);
        }
    }
    oids
}

const OID_TEXT: u32 = 25;

/// The highest `$n` in the statement.
fn placeholder_count(sql: &str) -> usize {
    let mut max = 0usize;
    let bytes = sql.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && end - start < 5 && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start
                && let Ok(n) = sql[start..end].parse::<usize>()
            {
                max = max.max(n);
            }
            i = end.max(i + 1);
        } else {
            i += 1;
        }
    }
    max
}

/// The type OID of an explicit `$n::type` cast in the statement, for the common names.
fn cast_type(sql: &str, n: usize) -> Option<u32> {
    let marker = format!("${n}::");
    let rest = &sql[sql.find(&marker)? + marker.len()..];
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    type_oid(&name)
}

/// Largest message accepted in the query phase; a statement is text, not a bulk transfer.
const MAX_QUERY_MSG: i32 = 65536;
/// Statements one session may send before it is closed; enough for any tool, a bound on a loop.
const MAX_QUERY_MESSAGES: usize = 200;
/// The ParameterStatus set a stock PostgreSQL 14 on Ubuntu 22.04 reports after AuthenticationOk.
/// A client library reads several of these before it will send anything.
const SERVER_PARAMETERS: [(&str, &str); 9] = [
    ("in_hot_standby", "off"),
    ("integer_datetimes", "on"),
    ("TimeZone", "Etc/UTC"),
    ("IntervalStyle", "postgres"),
    ("is_superuser", "on"),
    ("client_encoding", "UTF8"),
    ("server_encoding", "UTF8"),
    ("server_version", decoy_pg::VERSION),
    ("standard_conforming_strings", "on"),
];

fn parameter_status(name: &str, value: &str) -> Vec<u8> {
    let mut msg = vec![b'S'];
    let len = 4 + name.len() + 1 + value.len() + 1;
    msg.extend_from_slice(&(len as i32).to_be_bytes());
    msg.extend_from_slice(name.as_bytes());
    msg.push(0);
    msg.extend_from_slice(value.as_bytes());
    msg.push(0);
    msg
}

/// BackendKeyData with a random process id and cancel key; a fixed pair would be a tell.
fn backend_key_data(pid: u32) -> Vec<u8> {
    let key: u32 = rand::random();
    let mut msg = vec![b'K'];
    msg.extend_from_slice(&12i32.to_be_bytes());
    msg.extend_from_slice(&pid.to_be_bytes());
    msg.extend_from_slice(&key.to_be_bytes());
    msg
}

fn error_response(sqlstate: &str, text: &str, at: Option<usize>) -> Vec<u8> {
    report(b'E', "ERROR", sqlstate, text, at)
}

/// ErrorResponse or NoticeResponse with the fields a client displays: severity, SQLSTATE, message
/// and the character of the statement it is about.
fn report(kind: u8, severity: &str, sqlstate: &str, text: &str, at: Option<usize>) -> Vec<u8> {
    let mut fields = Vec::new();
    let at = at.map(|at| at.to_string());
    for (tag, value) in [
        (b'S', Some(severity)),
        (b'V', Some(severity)),
        (b'C', Some(sqlstate)),
        (b'M', Some(text)),
        (b'P', at.as_deref()),
    ] {
        if let Some(value) = value {
            fields.push(tag);
            fields.extend(value.bytes().filter(|&b| b != 0));
            fields.push(0);
        }
    }
    fields.push(0);
    message(kind, &fields)
}

fn query_event(
    source_ip: IpAddr,
    wan_ip: Option<IpAddr>,
    sql: &str,
    session_id: Uuid,
) -> SensorEvent {
    SensorEvent {
        v: WIRE_VERSION,
        source_ip,
        wan_ip,
        sensor: PROTOCOL_LABEL.to_string(),
        signal_type: SIGNAL_HONEYPOT_COMMAND_EXEC.to_string(),
        protocol: PROTO_TCP.to_string(),
        authenticated: true,
        observed_at: chrono::Utc::now(),
        metadata: serde_json::json!({
            "protocol_label": PROTOCOL_LABEL,
            "command": sanitize_value(sql, MAX_QUERY_LEN),
        }),
        sample: None,
        session_id: Some(session_id),
        occurrence_id: None,
        reply: None,
    }
}

/// Statement text kept in the event; a longer one is cut, the whole of it never was evidence.
const MAX_QUERY_LEN: usize = 4096;

fn parse_startup_params(data: &[u8], key: &str) -> String {
    let mut i = 0;
    while i < data.len() {
        let k_start = i;
        while i < data.len() && data[i] != 0 {
            i += 1;
        }
        if i >= data.len() {
            break;
        }
        let k = &data[k_start..i];
        i += 1; // skip NUL

        let v_start = i;
        while i < data.len() && data[i] != 0 {
            i += 1;
        }
        let v = &data[v_start..i];
        if i < data.len() {
            i += 1; // skip NUL
        }

        if k == key.as_bytes() {
            return String::from_utf8_lossy(v).into_owned();
        }

        // Empty key signals end of params
        if k.is_empty() {
            break;
        }
    }
    String::new()
}

fn connection_event(source_ip: IpAddr, wan_ip: Option<IpAddr>, session_id: Uuid) -> SensorEvent {
    SensorEvent {
        v: WIRE_VERSION,
        source_ip,
        wan_ip,
        sensor: PROTOCOL_LABEL.to_string(),
        signal_type: SIGNAL_HONEYPOT_CONNECTION.to_string(),
        protocol: PROTO_TCP.to_string(),
        authenticated: false,
        observed_at: chrono::Utc::now(),
        metadata: serde_json::json!({ "protocol_label": PROTOCOL_LABEL }),
        sample: None,
        session_id: Some(session_id),
        occurrence_id: None,
        reply: None,
    }
}

fn login_event(
    source_ip: IpAddr,
    wan_ip: Option<IpAddr>,
    username: &str,
    session_id: Uuid,
) -> SensorEvent {
    SensorEvent {
        v: WIRE_VERSION,
        source_ip,
        wan_ip,
        sensor: PROTOCOL_LABEL.to_string(),
        signal_type: SIGNAL_HONEYPOT_LOGIN_ATTEMPT.to_string(),
        protocol: PROTO_TCP.to_string(),
        authenticated: true,
        observed_at: chrono::Utc::now(),
        metadata: serde_json::json!({
            "protocol_label": PROTOCOL_LABEL,
            "username": username,
        }),
        sample: None,
        session_id: Some(session_id),
        occurrence_id: None,
        reply: None,
    }
}

async fn timed_read_exact<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut [u8],
    timeout: std::time::Duration,
) -> Result<(), ()> {
    tokio::time::timeout(timeout, stream.read_exact(buf))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_startup_params_extracts_user() {
        let mut data = Vec::new();
        data.extend_from_slice(b"user\0postgres\0database\0mydb\0\0");
        assert_eq!(parse_startup_params(&data, "user"), "postgres");
        assert_eq!(parse_startup_params(&data, "database"), "mydb");
        assert_eq!(parse_startup_params(&data, "missing"), "");
    }

    #[test]
    fn parameter_types_come_from_declaration_cast_or_default_to_text() {
        // Declared int4 for $1, nothing for $2: $2 is resolved from its cast.
        let mut declared = 1i16.to_be_bytes().to_vec();
        declared.extend_from_slice(&23u32.to_be_bytes());
        assert_eq!(
            parameter_types("SELECT $1, $2::bigint", &declared),
            vec![23, 20]
        );
        // Undeclared and uncast: text.
        assert_eq!(parameter_types("SELECT $1", &[]), vec![25]);
        // Declared as unspecified (0) with a cast: the cast wins.
        let mut unspecified = 1i16.to_be_bytes().to_vec();
        unspecified.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            parameter_types("SELECT $1::integer", &unspecified),
            vec![23]
        );
        assert_eq!(parameter_types("SELECT 1", &[]), Vec::<u32>::new());
        let msg = parameter_description(&[23, 20]);
        assert_eq!(&msg[..7], &[b't', 0, 0, 0, 14, 0, 2]);
        assert_eq!(&msg[7..11], &23u32.to_be_bytes());
    }

    #[test]
    fn parse_startup_params_empty() {
        assert_eq!(parse_startup_params(&[], "user"), "");
        assert_eq!(parse_startup_params(&[0], "user"), "");
    }
}
