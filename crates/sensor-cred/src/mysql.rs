use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt};

use sensor_framework::decoy_sql::{Answer, Session, VERSION};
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

const PROTOCOL_LABEL: &str = "mysql";
const MAX_PACKET_SIZE: usize = 65536;
const CLIENT_SSL: u32 = 0x0000_0800;
const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
/// Commands one session may send, as for the PostgreSQL listener. Higher than there: a client that
/// completes names sends one command per table.
const MAX_COMMANDS: usize = 500;
/// Statement text kept in the event.
const MAX_QUERY_LEN: usize = 4096;
/// The capability flags advertised without TLS (CLIENT_SSL clear).
const SERVER_CAPABILITIES: u32 = 0x0200_f7ff;

/// `starttls` set: the greeting advertises CLIENT_SSL and a client SSLRequest packet switches the
/// session to TLS on this same socket before its HandshakeResponse. `None`: as before.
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

    // Send MySQL greeting packet
    let connection_id: u32 = (rand::random::<u32>() % 50_000) + 1000;
    let greeting = build_greeting(starttls.is_some(), connection_id);
    if write_flush(&mut stream, &greeting).await.is_err() {
        return;
    }

    // Read client HandshakeResponse, or an SSLRequest followed by it over TLS.
    let Some(first) = read_mysql_packet(&mut stream, timeout).await else {
        return;
    };
    let (response, ok_seq) = match starttls.as_ref() {
        Some(tls) if is_ssl_request(&first) => {
            // read_mysql_packet reads exact lengths with no user-space buffer, so nothing sent
            // after the SSLRequest in plaintext can be replayed into the TLS session.
            stream = match stream.upgrade(tls, timeout).await {
                Ok(upgraded) => upgraded,
                Err(_) => return,
            };
            // Sequence: greeting 0, SSLRequest 1, HandshakeResponse 2 (over TLS), OK 3.
            let Some(response) = read_mysql_packet(&mut stream, timeout).await else {
                return;
            };
            (response, 3u8)
        }
        _ => (first, 2u8),
    };
    let tls = stream.is_tls();

    // Parse username from HandshakeResponse41
    // Layout after 4-byte header: cap_flags(4) + max_packet(4) + charset(1) + reserved(23) + username(NUL)
    if response.len() < 36 {
        return;
    }
    let username_start = 32; // 4 + 4 + 1 + 23
    let username = extract_nul_string(&response[username_start..]);
    let username = sanitize_value(&username, 255);

    let _ = emitter
        .append(&with_tls(
            login_event(source_ip, wan_ip, &username, session_id),
            tls,
        ))
        .await;

    let mut session = match returning::left_mysql(source_ip) {
        Some(left) => left.reconnected(&username),
        None => Session::new(source_ip, &username, connection_id),
    };
    let first = match requested_database(&response) {
        Some(name) => session.use_database(&name),
        None => Answer::Ok { affected: 0 },
    };
    if write_flush(&mut stream, &encode(ok_seq, &first))
        .await
        .is_err()
        || matches!(first, Answer::Error { .. })
    {
        return;
    }

    // The command phase. Closing after the login's OK, as this handler used to, ended the session
    // before the client could say what it came for.
    let mut read: u64 = 0;
    for _ in 0..MAX_COMMANDS {
        let Some(command) = read_mysql_packet(&mut stream, bounds.idle_timeout).await else {
            return;
        };
        read += 4 + command.len() as u64;
        if read >= bounds.max_captured_bytes {
            return;
        }
        let Some((&code, body)) = command.split_first() else {
            return;
        };
        let text = String::from_utf8_lossy(body);
        let reply = match code {
            COM_QUIT => return,
            COM_INIT_DB => encode(1, &session.use_database(&text)),
            COM_QUERY => {
                let _ = emitter
                    .append(&with_tls(
                        query_event(source_ip, wan_ip, &text, session_id),
                        tls,
                    ))
                    .await;
                let before = session.changes();
                let answer = session.run(&text);
                if session.changes() != before {
                    returning::keep_mysql(source_ip, &session);
                }
                encode(1, &answer)
            }
            COM_FIELD_LIST => {
                let table = extract_nul_string(body);
                encode_field_list(&table, &session.columns(&table))
            }
            COM_PING | COM_RESET_CONNECTION => encode(1, &Answer::Ok { affected: 0 }),
            COM_STATISTICS => wrap_packet(
                1,
                b"Uptime: 1893204  Threads: 2  Questions: 88120  Slow queries: 0  Opens: 148  Flush tables: 1  Open tables: 141  Queries per second avg: 0.046",
            ),
            // Prepared statements among them: a client that uses them falls back or reports it.
            _ => encode(
                1,
                &Answer::Error {
                    code: 1047,
                    state: "08S01",
                    text: "Unknown command".to_string(),
                },
            ),
        };
        if write_flush(&mut stream, &reply).await.is_err() {
            return;
        }
    }
}

const COM_QUIT: u8 = 0x01;
const COM_INIT_DB: u8 = 0x02;
const COM_QUERY: u8 = 0x03;
const COM_FIELD_LIST: u8 = 0x04;
const COM_STATISTICS: u8 = 0x09;
const COM_PING: u8 = 0x0e;
const COM_RESET_CONNECTION: u8 = 0x1f;

/// The database a HandshakeResponse41 asks for: after the username's NUL, a length byte and that
/// much auth data.
fn requested_database(response: &[u8]) -> Option<String> {
    let caps = u32::from_le_bytes(response.get(..4)?.try_into().ok()?);
    if caps & CLIENT_CONNECT_WITH_DB == 0 {
        return None;
    }
    let after_name = 32 + response.get(32..)?.iter().position(|&b| b == 0)? + 1;
    let auth = usize::from(*response.get(after_name)?);
    let name = extract_nul_string(response.get(after_name + 1 + auth..)?);
    (!name.is_empty()).then_some(name)
}

/// The packets of one answer, the first numbered `seq`.
fn encode(seq: u8, answer: &Answer) -> Vec<u8> {
    match answer {
        Answer::Ok { affected } => {
            let mut payload = vec![0x00];
            put_length(&mut payload, *affected);
            // No insert id, autocommit status, no warnings.
            payload.extend_from_slice(&[0x00, 0x02, 0x00, 0x00, 0x00]);
            wrap_packet(seq, &payload)
        }
        Answer::Error { code, state, text } => {
            let mut payload = vec![0xff];
            payload.extend_from_slice(&code.to_le_bytes());
            payload.push(b'#');
            payload.extend_from_slice(state.as_bytes());
            payload.extend_from_slice(text.as_bytes());
            wrap_packet(seq, &payload)
        }
        Answer::Rows { columns, rows } => {
            let mut seq = seq;
            let mut out = Vec::new();
            let mut send = |payload: &[u8]| {
                out.extend_from_slice(&wrap_packet(seq, payload));
                seq = seq.wrapping_add(1);
            };
            let mut count = Vec::new();
            put_length(&mut count, columns.len() as u64);
            send(&count);
            for (i, name) in columns.iter().enumerate() {
                // A column of whole numbers is sent as one, or a client quotes the values.
                let mut cells = rows.iter().filter_map(|r| r[i].as_deref()).peekable();
                let number = cells.peek().is_some() && cells.all(|v| v.parse::<i64>().is_ok());
                let kind = if number { LONGLONG } else { VAR_STRING };
                send(&column_definition("", name, kind));
            }
            send(&EOF);
            for row in rows {
                let mut payload = Vec::new();
                for cell in row {
                    match cell {
                        Some(v) => put_string(&mut payload, v),
                        None => payload.push(0xfb),
                    }
                }
                send(&payload);
            }
            send(&EOF);
            out
        }
    }
}

/// The answer to COM_FIELD_LIST: definitions alone, each with a default value (NULL).
fn encode_field_list(table: &str, columns: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut seq = 1u8;
    for name in columns {
        let mut payload = column_definition(table, name, VAR_STRING);
        payload.push(0xfb);
        out.extend_from_slice(&wrap_packet(seq, &payload));
        seq = seq.wrapping_add(1);
    }
    out.extend_from_slice(&wrap_packet(seq, &EOF));
    out
}

/// End of a list: no warnings, autocommit status.
const EOF: [u8; 5] = [0xfe, 0x00, 0x00, 0x02, 0x00];

const LONGLONG: u8 = 0x08;
const VAR_STRING: u8 = 0xfd;

fn column_definition(table: &str, name: &str, kind: u8) -> Vec<u8> {
    let mut p = Vec::new();
    for part in ["def", "", table, table, name, name] {
        put_string(&mut p, part);
    }
    p.push(0x0c);
    // utf8_general_ci for text, binary for numbers.
    let charset: u16 = if kind == LONGLONG { 0x3f } else { 0x21 };
    p.extend_from_slice(&charset.to_le_bytes());
    p.extend_from_slice(&1024u32.to_le_bytes()); // widest value
    p.push(kind);
    p.extend_from_slice(&[0, 0, 0, 0, 0]); // flags, decimals, filler
    p
}

/// A length-encoded integer.
fn put_length(out: &mut Vec<u8>, n: u64) {
    match n {
        0..=250 => out.push(n as u8),
        251..=0xffff => {
            out.push(0xfc);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        _ => {
            out.push(0xfe);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

fn put_string(out: &mut Vec<u8>, s: &str) {
    put_length(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn query_event(
    source_ip: IpAddr,
    wan_ip: Option<IpAddr>,
    sql: &str,
    session_id: Uuid,
) -> SensorEvent {
    SensorEvent {
        signal_type: SIGNAL_HONEYPOT_COMMAND_EXEC.to_string(),
        authenticated: true,
        metadata: serde_json::json!({
            "protocol_label": PROTOCOL_LABEL,
            "command": sanitize_value(sql, MAX_QUERY_LEN),
        }),
        ..connection_event(source_ip, wan_ip, session_id)
    }
}

/// An SSLRequest is the 32-byte prefix of a HandshakeResponse41 (caps, max packet, charset,
/// 23 reserved) with CLIENT_SSL set and nothing after it.
fn is_ssl_request(payload: &[u8]) -> bool {
    payload.len() == 32
        && u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) & CLIENT_SSL != 0
}

fn build_greeting(tls: bool, conn_id: u32) -> Vec<u8> {
    let caps = if tls {
        SERVER_CAPABILITIES | CLIENT_SSL
    } else {
        SERVER_CAPABILITIES
    };
    // Per-connection random scramble, beside the caller's random thread id. A real MySQL server varies both on every
    // connection; the old constants (id 1, an all-0x42 scramble) were a one-packet honeypot tell
    // and made the challenge-response replayable.
    let scramble: [u8; 20] = rand::random();

    let mut payload = Vec::new();
    payload.push(0x0a); // protocol version 10
    payload.extend_from_slice(VERSION.as_bytes()); // server version (never embed the project name here - a
    // banner that names the honeypot lets a scanner find every node by searching for it)
    payload.push(0);
    payload.extend_from_slice(&conn_id.to_le_bytes()); // connection id
    payload.extend_from_slice(&scramble[..8]); // auth-plugin-data part 1
    payload.push(0x00); // filler
    // capability flags lower: CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION
    payload.extend_from_slice(&caps.to_le_bytes()[..2]);
    payload.push(0x21); // character set (utf8_general_ci)
    payload.extend_from_slice(&0x0002u16.to_le_bytes()); // status flags
    // capability flags upper
    payload.extend_from_slice(&caps.to_le_bytes()[2..4]);
    payload.push(21); // auth-plugin-data length
    payload.extend_from_slice(&[0x00; 10]); // reserved
    payload.extend_from_slice(&scramble[8..20]); // auth-plugin-data part 2 (12 bytes)
    payload.push(0x00); // NUL terminator for auth-plugin-data
    payload.extend_from_slice(b"mysql_native_password\0");

    wrap_packet(0, &payload)
}

fn wrap_packet(seq: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut packet = Vec::with_capacity(4 + payload.len());
    packet.extend_from_slice(&len.to_le_bytes()[..3]);
    packet.push(seq);
    packet.extend_from_slice(payload);
    packet
}

async fn read_mysql_packet<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: std::time::Duration,
) -> Option<Vec<u8>> {
    let mut header = [0u8; 4];
    tokio::time::timeout(timeout, stream.read_exact(&mut header))
        .await
        .ok()?
        .ok()?;

    let length = (header[0] as usize) | ((header[1] as usize) << 8) | ((header[2] as usize) << 16);
    if length > MAX_PACKET_SIZE {
        return None;
    }

    let mut payload = vec![0u8; length];
    tokio::time::timeout(timeout, stream.read_exact(&mut payload))
        .await
        .ok()?
        .ok()?;

    Some(payload)
}

fn extract_nul_string(data: &[u8]) -> String {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    String::from_utf8_lossy(&data[..end]).into_owned()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greeting_packet_has_valid_structure() {
        let pkt = build_greeting(false, 1000);
        assert!(pkt.len() > 4);
        let payload_len = (pkt[0] as usize) | ((pkt[1] as usize) << 8) | ((pkt[2] as usize) << 16);
        assert_eq!(payload_len, pkt.len() - 4);
        assert_eq!(pkt[3], 0); // seq 0
        assert_eq!(pkt[4], 0x0a); // protocol version 10
    }

    #[test]
    fn extract_nul_string_works() {
        assert_eq!(extract_nul_string(b"root\0extra"), "root");
        assert_eq!(extract_nul_string(b"admin"), "admin");
        assert_eq!(extract_nul_string(b"\0"), "");
    }

    #[test]
    fn greeting_randomizes_per_connection() {
        // With the old constant thread id and all-0x42 scramble every greeting was byte-identical,
        // a one-packet honeypot tell and a replayable auth challenge. Two greetings must now differ.
        assert_ne!(
            build_greeting(false, 1000),
            build_greeting(false, 1000),
            "greeting must vary per connection (random scramble)"
        );
    }

    #[test]
    fn greeting_advertises_client_ssl_only_when_enabled() {
        // Payload offsets: proto 1, version 7, id 4, scramble 8, filler 1 -> caps low at 21..23;
        // charset 1, status 2 -> caps high at 26..28.
        let caps_low = |pkt: &[u8]| u16::from_le_bytes([pkt[4 + 21], pkt[4 + 22]]);
        let caps_high = |pkt: &[u8]| u16::from_le_bytes([pkt[4 + 26], pkt[4 + 27]]);
        let (on, off) = (build_greeting(true, 1000), build_greeting(false, 1000));
        assert_ne!(caps_low(&on) & 0x0800, 0);
        assert_eq!(caps_low(&off) & 0x0800, 0);
        assert_eq!(caps_low(&on) & !0x0800, caps_low(&off));
        assert_eq!(caps_high(&on), caps_high(&off));
        assert_eq!(caps_high(&off), 0x0200);
    }

    #[test]
    fn is_ssl_request_needs_32_bytes_and_flag() {
        let mut request = vec![0u8; 32];
        request[..4].copy_from_slice(&0x0000_8a00u32.to_le_bytes());
        assert!(is_ssl_request(&request));
        let mut no_flag = request.clone();
        no_flag[..4].copy_from_slice(&0x0000_8200u32.to_le_bytes());
        assert!(!is_ssl_request(&no_flag));
        let mut longer = request.clone();
        longer.extend_from_slice(b"ab\0\0");
        assert!(!is_ssl_request(&longer));
        assert!(!is_ssl_request(&[]));
    }
}
