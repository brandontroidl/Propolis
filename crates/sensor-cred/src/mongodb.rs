use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;

use sensor_framework::listener::normalize_dual_stack;
use sensor_framework::sanitize_value;
use sensor_framework::{ConnectionBounds, EventEmitter, TlsServer, Uuid, WanResolver};
use sensor_wire::{
    PROTO_TCP, SIGNAL_HONEYPOT_CONNECTION, SIGNAL_HONEYPOT_LOGIN_ATTEMPT, SensorEvent, WIRE_VERSION,
};

use crate::{with_tls, write_flush};

const PROTOCOL_LABEL: &str = "mongodb";
const MAX_MSG_SIZE: usize = 65536;

// MongoDB wire protocol opcodes
const OP_MSG: u32 = 2013;
const OP_REPLY: u32 = 1;
const OP_QUERY: u32 = 2004;

/// The version `buildInfo` reports. CVE-2025-14847 (MongoBleed, on CISA's exploited list) affects
/// 7.0.0 to 7.0.27, so a scanner that asks lists this host. [`MAX_WIRE_VERSION`] goes with it.
const SERVER_VERSION: &str = "7.0.14";
const MAX_WIRE_VERSION: i32 = 21;

/// The first two bytes of a TLS handshake record (a ClientHello): content type 0x16, then the
/// major byte of the record version, 0x03 for every SSL 3.0 to TLS 1.3 record. A MongoDB wire
/// message starts with its little-endian length instead. Byte 0 alone matches any plaintext
/// first message whose length is 0x16 modulo 256 (22, 278, 534, ...); also requiring byte 1 to be
/// 0x03 leaves only lengths of the form 0x..0316 (790, 66326, ...), and the 65536-byte message cap
/// rejects every such length past the first.
const TLS_RECORD_PREFIX: [u8; 2] = [0x16, 0x03];

/// While only one byte of a would-be ClientHello has arrived, how long to wait before peeking
/// again. `peek` does not consume, so the socket stays readable and an immediate re-peek would
/// spin; this only runs when byte 0 is 0x16 and byte 1 has not arrived yet.
const SNIFF_REPEEK: std::time::Duration = std::time::Duration::from_millis(10);

/// Whether the first bytes on `stream` are a TLS record header. Peeks (never consumes) until two
/// bytes are buffered, bounded by `limit`. A first byte other than 0x16 decides at once; fewer
/// than two bytes before the limit or EOF count as not TLS.
async fn starts_with_tls_record(stream: &TcpStream, limit: std::time::Duration) -> bool {
    let sniff = async {
        let mut head = [0u8; 2];
        loop {
            match stream.peek(&mut head).await {
                Ok(n) if n >= 2 => return head == TLS_RECORD_PREFIX,
                Ok(1) if head[0] == TLS_RECORD_PREFIX[0] => tokio::time::sleep(SNIFF_REPEEK).await,
                _ => return false,
            }
        }
    };
    tokio::time::timeout(limit, sniff).await.unwrap_or(false)
}

/// The plaintext mongodb port. With `sniff` set, a connection whose first two bytes are a TLS
/// record header is served over TLS on this same port, the way a mongod in `allowTLS` mode takes
/// both; anything else, and every connection when `sniff` is `None`, takes the plaintext path.
///
/// The connection event is emitted once the sniff has decided, BEFORE any TLS handshake, so a
/// client whose handshake fails or times out is still recorded (tagged `tls`), exactly as the same
/// client would be on a sensor without TLS configured.
#[allow(clippy::too_many_arguments)]
pub async fn handle_sniffed(
    stream: TcpStream,
    peer_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    session_id: Uuid,
    emitter: Arc<EventEmitter>,
    wan_resolver: Arc<WanResolver>,
    bounds: ConnectionBounds,
    sniff: Option<TlsServer>,
) {
    let source_ip: IpAddr = normalize_dual_stack(peer_addr).ip();
    let wan_ip = local_addr
        .map(normalize_dual_stack)
        .and_then(|local| wan_resolver.resolve(local.ip()));
    let timeout = bounds.read_timeout;

    let tls = match sniff {
        Some(tls) if starts_with_tls_record(&stream, timeout).await => tls,
        _ => {
            let _ = emitter
                .append(&connection_event(source_ip, wan_ip, session_id))
                .await;
            return handle_connection(
                stream, source_ip, wan_ip, session_id, emitter, timeout, false,
            )
            .await;
        }
    };
    let _ = emitter
        .append(&with_tls(
            connection_event(source_ip, wan_ip, session_id),
            true,
        ))
        .await;
    let secure = match tokio::time::timeout(timeout, tls.accept(stream)).await {
        Ok(Ok(secure)) => secure,
        Ok(Err(error)) => {
            tracing::debug!(peer = %peer_addr, %error, "mongodb tls handshake failed; dropping connection");
            return;
        }
        Err(_elapsed) => {
            tracing::debug!(peer = %peer_addr, "mongodb tls handshake timed out; dropping connection");
            return;
        }
    };
    handle_connection(
        secure, source_ip, wan_ip, session_id, emitter, timeout, true,
    )
    .await
}

/// One mongodb session after its connection event: answers isMaster/hello and records the
/// username from the first saslStart/authenticate.
async fn handle_connection<S>(
    mut stream: S,
    source_ip: IpAddr,
    wan_ip: Option<IpAddr>,
    session_id: Uuid,
    emitter: Arc<EventEmitter>,
    timeout: std::time::Duration,
    tls: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // Read messages until we see an authenticate command or the connection drops
    loop {
        let Some(msg) = read_mongo_msg(&mut stream, timeout).await else {
            return;
        };

        // Check if this is an OP_MSG (opcode 2013)
        // Drivers and scanners still open with a legacy OP_QUERY handshake. 7.0 answers that one
        // command there and refuses the rest.
        if msg.opcode == OP_QUERY {
            let reply = match query_command(&msg.body).as_deref() {
                Some(name) if is_handshake(name) => handshake_doc(name),
                name => unsupported_query_doc(name.unwrap_or_default()),
            };
            let _ = send_op_reply(&mut stream, msg.request_id, &reply).await;
            continue;
        }
        if msg.opcode != OP_MSG {
            // Send a generic error for legacy opcodes
            let _ = send_op_msg_reply(
                &mut stream,
                msg.request_id,
                r#"{"ok":0,"errmsg":"unsupported"}"#,
            )
            .await;
            continue;
        }

        // OP_MSG body: flagBits(4) + sections
        // Section kind 0: body BSON document
        if msg.body.len() < 5 {
            return;
        }

        // The command is the body document's first element, after flagBits and the section kind.
        if let Some(name) = first_key(&msg.body[5..]) {
            let doc = if is_handshake(&name) {
                Some(handshake_doc(&name))
            } else if name.eq_ignore_ascii_case("buildinfo") {
                Some(build_info_doc())
            } else {
                None
            };
            if let Some(doc) = doc {
                let _ = send_op_msg_doc(&mut stream, msg.request_id, &doc).await;
                continue;
            }
        }

        // Try to extract command name and username from the BSON-ish payload
        let payload_str = String::from_utf8_lossy(&msg.body[4..]);

        if payload_str.contains("saslStart") || payload_str.contains("authenticate") {
            // Extract username from SCRAM-SHA payload or authenticate command
            let username = extract_scram_username(&msg.body[4..])
                .or_else(|| extract_bson_string(&msg.body[4..], "user"));
            let username = sanitize_value(&username.unwrap_or_default(), 255);

            let _ = emitter
                .append(&with_tls(
                    login_event(source_ip, wan_ip, &username, session_id),
                    tls,
                ))
                .await;

            // Send a saslContinue-style response (the auth will fail, but we got the credential)
            let _ = send_op_msg_reply(
                &mut stream,
                msg.request_id,
                r#"{"ok":1,"conversationId":1,"done":false,"payload":{"$binary":{"base64":"","subType":"0"}}}"#,
            ).await;
            return;
        } else {
            let _ = send_op_msg_reply(&mut stream, msg.request_id, r#"{"ok":1}"#).await;
        }
    }
}

struct MongoMsg {
    request_id: i32,
    opcode: u32,
    body: Vec<u8>,
}

async fn read_mongo_msg<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: std::time::Duration,
) -> Option<MongoMsg> {
    // Standard header: messageLength(4) + requestID(4) + responseTo(4) + opCode(4)
    let mut header = [0u8; 16];
    tokio::time::timeout(timeout, stream.read_exact(&mut header))
        .await
        .ok()?
        .ok()?;

    let msg_length = i32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let request_id = i32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    let opcode = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);

    if !(16..=MAX_MSG_SIZE).contains(&msg_length) {
        return None;
    }

    let body_len = msg_length - 16;
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        tokio::time::timeout(timeout, stream.read_exact(&mut body))
            .await
            .ok()?
            .ok()?;
    }

    Some(MongoMsg {
        request_id,
        opcode,
        body,
    })
}

async fn send_op_msg_reply<S: AsyncWrite + Unpin>(
    stream: &mut S,
    request_id: i32,
    json: &str,
) -> Result<(), ()> {
    // Build a minimal BSON document from JSON-ish content
    // For simplicity, we'll build a raw BSON document with just enough to look right
    send_op_msg_doc(stream, request_id, &build_minimal_bson(json)).await
}

async fn send_op_msg_doc<S: AsyncWrite + Unpin>(
    stream: &mut S,
    request_id: i32,
    bson_doc: &[u8],
) -> Result<(), ()> {
    // OP_MSG: flagBits(4) + section kind 0 (1 byte) + BSON body
    let mut op_msg_body = Vec::new();
    op_msg_body.extend_from_slice(&0u32.to_le_bytes()); // flagBits
    op_msg_body.push(0); // section kind 0 (body)
    op_msg_body.extend_from_slice(bson_doc);

    send_packet(stream, request_id, OP_MSG, &op_msg_body).await
}

/// One document in the legacy reply an OP_QUERY gets.
async fn send_op_reply<S: AsyncWrite + Unpin>(
    stream: &mut S,
    request_id: i32,
    bson_doc: &[u8],
) -> Result<(), ()> {
    let mut body = Vec::with_capacity(20 + bson_doc.len());
    body.extend_from_slice(&8u32.to_le_bytes()); // responseFlags: AwaitCapable
    body.extend_from_slice(&0i64.to_le_bytes()); // cursorID
    body.extend_from_slice(&0i32.to_le_bytes()); // startingFrom
    body.extend_from_slice(&1i32.to_le_bytes()); // numberReturned
    body.extend_from_slice(bson_doc);
    send_packet(stream, request_id, OP_REPLY, &body).await
}

async fn send_packet<S: AsyncWrite + Unpin>(
    stream: &mut S,
    request_id: i32,
    opcode: u32,
    body: &[u8],
) -> Result<(), ()> {
    let mut packet = Vec::with_capacity(16 + body.len());
    packet.extend_from_slice(&((16 + body.len()) as i32).to_le_bytes());
    packet.extend_from_slice(&1i32.to_le_bytes()); // our requestID
    packet.extend_from_slice(&request_id.to_le_bytes()); // responseTo
    packet.extend_from_slice(&opcode.to_le_bytes());
    packet.extend_from_slice(body);
    write_flush(stream, &packet).await.map_err(|_| ())
}

/// The first key of the BSON document `doc` starts with: a command's name. At most 64 bytes of it
/// are looked at, which is longer than any command.
fn first_key(doc: &[u8]) -> Option<String> {
    let key = doc.get(5..)?;
    let end = key.iter().take(64).position(|&b| b == 0)?;
    (end > 0).then(|| String::from_utf8_lossy(&key[..end]).into_owned())
}

/// The command in an OP_QUERY body: flags(4), collection name, skip(4), limit(4), document.
fn query_command(body: &[u8]) -> Option<String> {
    let rest = body.get(4..)?;
    let end = rest.iter().take(256).position(|&b| b == 0)?;
    first_key(rest.get(end + 1 + 8..)?)
}

fn is_handshake(name: &str) -> bool {
    name == "hello" || name.eq_ignore_ascii_case("ismaster")
}

/// Just enough of a BSON writer for the fixed replies below.
struct Bson(Vec<u8>);

impl Bson {
    fn new() -> Self {
        Bson(vec![0; 4])
    }
    fn field(mut self, kind: u8, key: &str, value: &[u8]) -> Self {
        self.0.push(kind);
        self.0.extend_from_slice(key.as_bytes());
        self.0.push(0);
        self.0.extend_from_slice(value);
        self
    }
    fn int(self, key: &str, value: i32) -> Self {
        self.field(0x10, key, &value.to_le_bytes())
    }
    fn double(self, key: &str, value: f64) -> Self {
        self.field(0x01, key, &value.to_le_bytes())
    }
    fn boolean(self, key: &str, value: bool) -> Self {
        self.field(0x08, key, &[u8::from(value)])
    }
    fn string(self, key: &str, value: &str) -> Self {
        let mut v = (value.len() as i32 + 1).to_le_bytes().to_vec();
        v.extend_from_slice(value.as_bytes());
        v.push(0);
        self.field(0x02, key, &v)
    }
    fn ints(self, key: &str, values: &[i32]) -> Self {
        let array = values
            .iter()
            .enumerate()
            .fold(Bson::new(), |doc, (i, v)| doc.int(&i.to_string(), *v))
            .finish();
        self.field(0x04, key, &array)
    }
    fn finish(mut self) -> Vec<u8> {
        self.0.push(0);
        let len = (self.0.len() as i32).to_le_bytes();
        self.0[..4].copy_from_slice(&len);
        self.0
    }
}

/// The handshake reply. The wire versions are what a driver reads to decide it can talk to the
/// server at all: without them it takes the server for one older than it supports and hangs up
/// before it sends a credential.
fn handshake_doc(command: &str) -> Vec<u8> {
    let primary = if command == "hello" {
        "isWritablePrimary"
    } else {
        "ismaster"
    };
    Bson::new()
        .boolean(primary, true)
        .int("maxBsonObjectSize", 16_777_216)
        .int("maxMessageSizeBytes", 48_000_000)
        .int("maxWriteBatchSize", 100_000)
        .int("logicalSessionTimeoutMinutes", 30)
        .int("minWireVersion", 0)
        .int("maxWireVersion", MAX_WIRE_VERSION)
        .boolean("readOnly", false)
        .double("ok", 1.0)
        .finish()
}

fn build_info_doc() -> Vec<u8> {
    let parts: Vec<i32> = SERVER_VERSION
        .split('.')
        .filter_map(|p| p.parse().ok())
        .chain([0])
        .collect();
    Bson::new()
        .string("version", SERVER_VERSION)
        .ints("versionArray", &parts)
        .int("bits", 64)
        .boolean("debug", false)
        .int("maxBsonObjectSize", 16_777_216)
        .double("ok", 1.0)
        .finish()
}

/// The refusal for any other command sent as an OP_QUERY. The name is the client's, so it is
/// sanitized before it is echoed.
fn unsupported_query_doc(command: &str) -> Vec<u8> {
    let command = sanitize_value(command, 64);
    Bson::new()
        .double("ok", 0.0)
        .string(
            "errmsg",
            &format!(
                "Unsupported OP_QUERY command: {command}. The client driver may require an upgrade."
            ),
        )
        .int("code", 352)
        .string("codeName", "UnsupportedOpQueryCommand")
        .finish()
}

/// Build a minimal valid BSON document from a flat key-value shape. This is deliberately simple -
/// a honeypot response only needs to parse in MongoDB drivers, not represent arbitrary data.
fn build_minimal_bson(json: &str) -> Vec<u8> {
    // For the honeypot's canned responses we embed the JSON as a raw string.
    // Real BSON encoding would be needed for a full implementation, but for a credential-capture
    // honeypot that sends only ~3 different canned responses, we use pre-built BSON.

    // Use a minimal approach: build BSON with just {"ok": 1} or similar
    let mut doc = Vec::new();
    let placeholder_len = 4; // will be overwritten
    doc.extend_from_slice(&[0u8; 4]); // document length placeholder

    if json.contains("\"ok\":1") {
        // BSON double type (0x01) for "ok" = 1.0
        doc.push(0x01); // type: double
        doc.extend_from_slice(b"ok\0");
        doc.extend_from_slice(&1.0f64.to_le_bytes());

        if json.contains("conversationId") {
            doc.push(0x10); // int32
            doc.extend_from_slice(b"conversationId\0");
            doc.extend_from_slice(&1i32.to_le_bytes());

            doc.push(0x08); // boolean
            doc.extend_from_slice(b"done\0");
            doc.push(0x00); // false
        }
    } else {
        // error response
        doc.push(0x01);
        doc.extend_from_slice(b"ok\0");
        doc.extend_from_slice(&0.0f64.to_le_bytes());
    }

    doc.push(0x00); // document terminator

    let total_len = doc.len() as i32;
    doc[..placeholder_len].copy_from_slice(&total_len.to_le_bytes());
    doc
}

/// Extract username from a SCRAM-SHA-1/256 saslStart payload. The client's first message contains
/// `n,,n=<username>,r=<nonce>` base64-encoded in the BSON payload field.
fn extract_scram_username(data: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(data);
    // Look for the SCRAM pattern in the binary data
    // The username appears as n=<user>, in the saslStart payload
    if let Some(pos) = s.find("n=") {
        let after = &s[pos + 2..];
        let end = after.find(',').unwrap_or(after.len());
        let user = &after[..end];
        if !user.is_empty() && !user.contains('\0') {
            return Some(user.to_string());
        }
    }
    None
}

/// Extract a string value for a given key from BSON-ish binary data. This is a best-effort
/// search, not a full BSON parser - sufficient for extracting "user" from authenticate commands.
fn extract_bson_string(data: &[u8], key: &str) -> Option<String> {
    let key_with_nul = format!("{key}\0");
    let key_bytes = key_with_nul.as_bytes();

    for (i, window) in data.windows(key_bytes.len()).enumerate() {
        if window == key_bytes {
            // Check if preceded by type 0x02 (string)
            if i > 0 && data[i - 1] == 0x02 {
                let value_start = i + key_bytes.len();
                if value_start + 4 <= data.len() {
                    let str_len = i32::from_le_bytes([
                        data[value_start],
                        data[value_start + 1],
                        data[value_start + 2],
                        data[value_start + 3],
                    ]);
                    let str_start = value_start + 4;
                    // The BSON string length is a signed i32 that INCLUDES the trailing NUL, so a
                    // valid value is >= 1. Check the sign BEFORE casting to usize (a negative length
                    // cast to usize wraps to a huge value) and use checked_add, so a crafted length
                    // cannot produce a reversed or out-of-bounds slice range that panics the handler.
                    if str_len >= 1 {
                        let str_len = str_len as usize;
                        if let Some(end) = str_start.checked_add(str_len)
                            && end <= data.len()
                        {
                            let s = String::from_utf8_lossy(&data[str_start..end - 1]);
                            return Some(s.into_owned());
                        }
                    }
                }
            }
        }
    }
    None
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

    /// The value of a top-level key, as raw bytes after the key, in a document from [`Bson`].
    fn after_key<'a>(doc: &'a [u8], kind: u8, key: &str) -> &'a [u8] {
        let mut needle = vec![kind];
        needle.extend_from_slice(key.as_bytes());
        needle.push(0);
        let at = doc
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap_or_else(|| panic!("no {key}"));
        &doc[at + needle.len()..]
    }

    fn command_doc(name: &str) -> Vec<u8> {
        Bson::new().int(name, 1).string("$db", "admin").finish()
    }

    /// One request over a real session, and the opcode and body of what came back.
    async fn ask(opcode: u32, body: Vec<u8>) -> (u32, Vec<u8>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let dir = tempfile::tempdir().unwrap();
        let emitter = Arc::new(EventEmitter::new(dir.path().join("e.jsonl")));
        let session = tokio::spawn(handle_connection(
            server,
            "203.0.113.9".parse().unwrap(),
            None,
            Uuid::nil(),
            emitter,
            std::time::Duration::from_secs(5),
            false,
        ));
        send_packet(&mut client, 7, opcode, &body).await.unwrap();
        client.flush().await.unwrap();
        let mut head = [0u8; 16];
        client.read_exact(&mut head).await.unwrap();
        let len = i32::from_le_bytes(head[..4].try_into().unwrap()) as usize;
        assert_eq!(i32::from_le_bytes(head[8..12].try_into().unwrap()), 1);
        let mut reply = vec![0; len - 16];
        client.read_exact(&mut reply).await.unwrap();
        session.abort();
        (u32::from_le_bytes(head[12..].try_into().unwrap()), reply)
    }

    fn op_msg(doc: &[u8]) -> Vec<u8> {
        [&[0u8; 5][..], doc].concat()
    }

    fn op_query(doc: &[u8]) -> Vec<u8> {
        [&[0u8; 4][..], b"admin.$cmd\0", &[0; 8][..], doc].concat()
    }

    #[tokio::test]
    async fn build_info_reports_the_vulnerable_version() {
        for name in ["buildInfo", "buildinfo"] {
            let (opcode, reply) = ask(OP_MSG, op_msg(&command_doc(name))).await;
            assert_eq!(opcode, OP_MSG);
            let version = after_key(&reply, 0x02, "version");
            assert_eq!(&version[4..11], b"7.0.14\0");
            assert_eq!(after_key(&reply, 0x10, "2")[..4], 14i32.to_le_bytes());
        }
    }

    #[tokio::test]
    async fn the_handshake_carries_the_wire_version_over_both_opcodes() {
        for (name, primary) in [
            ("hello", "isWritablePrimary"),
            ("isMaster", "ismaster"),
            ("ismaster", "ismaster"),
        ] {
            for (opcode, body, want) in [
                (OP_MSG, op_msg(&command_doc(name)), OP_MSG),
                (OP_QUERY, op_query(&command_doc(name)), OP_REPLY),
            ] {
                let (got, reply) = ask(opcode, body).await;
                assert_eq!(got, want, "{name}");
                assert_eq!(after_key(&reply, 0x08, primary)[0], 1, "{name}");
                assert_eq!(
                    after_key(&reply, 0x10, "maxWireVersion")[..4],
                    MAX_WIRE_VERSION.to_le_bytes()
                );
            }
        }
    }

    #[tokio::test]
    async fn another_command_over_op_query_is_refused_as_that_release_refuses_it() {
        let (opcode, reply) = ask(OP_QUERY, op_query(&command_doc("buildinfo"))).await;
        assert_eq!(opcode, OP_REPLY);
        assert_eq!(after_key(&reply, 0x10, "code")[..4], 352i32.to_le_bytes());
        // Truncated and garbage bodies get the same refusal, never a panic.
        for body in [vec![], vec![0; 4], vec![0xFF; 40], op_query(&[1, 2])] {
            assert_eq!(ask(OP_QUERY, body).await.0, OP_REPLY);
        }
    }

    /// The server side of a loopback connection after the client wrote `chunks`, pausing between
    /// them, and then either half-closed (`eof`) or stayed open.
    async fn sniff_after(chunks: &[&[u8]], eof: bool, limit: std::time::Duration) -> bool {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let chunks: Vec<Vec<u8>> = chunks.iter().map(|c| c.to_vec()).collect();
        let client = tokio::spawn(async move {
            let mut conn = TcpStream::connect(addr).await.unwrap();
            for chunk in chunks {
                conn.write_all(&chunk).await.unwrap();
                conn.flush().await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            if eof {
                conn.shutdown().await.unwrap();
            }
            // Hold the socket open past the sniff limit.
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        });
        let (server, _) = listener.accept().await.unwrap();
        let verdict = starts_with_tls_record(&server, limit).await;
        client.abort();
        verdict
    }

    #[tokio::test]
    async fn sniff_needs_both_record_header_bytes() {
        let limit = std::time::Duration::from_secs(2);
        assert!(sniff_after(&[&[0x16, 0x03, 0x01]], false, limit).await);
        // byte 1 arriving in a later segment is still waited for
        assert!(sniff_after(&[&[0x16], &[0x03]], false, limit).await);
        // a plaintext message of length 278 (0x116) starts 0x16 0x01
        assert!(!sniff_after(&[&[0x16, 0x01, 0x00, 0x00]], false, limit).await);
        assert!(!sniff_after(&[&[0x3a, 0x00, 0x00, 0x00]], false, limit).await);
        // one byte then EOF, one byte then silence, and silence are plaintext once the limit ends
        let short = std::time::Duration::from_millis(200);
        assert!(!sniff_after(&[&[0x16]], true, short).await);
        assert!(!sniff_after(&[&[0x16]], false, short).await);
        assert!(!sniff_after(&[], false, short).await);
    }

    #[test]
    fn extract_scram_username_from_payload() {
        assert_eq!(
            extract_scram_username(b"n,,n=admin,r=some_nonce_value"),
            Some("admin".to_string())
        );
    }

    #[test]
    fn extract_scram_username_returns_none_on_garbage() {
        assert_eq!(extract_scram_username(b"garbage"), None);
    }

    #[test]
    fn build_minimal_bson_produces_valid_length() {
        let doc = build_minimal_bson(r#"{"ok":1}"#);
        let declared_len = i32::from_le_bytes([doc[0], doc[1], doc[2], doc[3]]) as usize;
        assert_eq!(declared_len, doc.len());
        assert_eq!(*doc.last().unwrap(), 0x00); // terminator
    }

    #[test]
    fn extract_bson_string_rejects_negative_length_without_panicking() {
        // A crafted BSON string field with a NEGATIVE i32 length: cast to usize this wraps huge, and
        // the old slice math produced a reversed / out-of-bounds range that panicked the connection
        // handler. It must now return None, not panic.
        let mut data = vec![0x02u8]; // string type marker
        data.extend_from_slice(b"user\0"); // key (BSON keys are NUL-terminated cstrings)
        data.extend_from_slice(&(-1i32).to_le_bytes()); // negative length
        data.extend_from_slice(b"junk");
        assert_eq!(extract_bson_string(&data, "user"), None);
    }

    #[test]
    fn extract_bson_string_reads_a_valid_value() {
        // Positive control: a well-formed field is still extracted (BSON length includes the NUL).
        let value = b"admin\0";
        let mut data = vec![0x02u8];
        data.extend_from_slice(b"user\0"); // NUL-terminated key
        data.extend_from_slice(&(value.len() as i32).to_le_bytes());
        data.extend_from_slice(value);
        assert_eq!(extract_bson_string(&data, "user").as_deref(), Some("admin"));
    }
}
