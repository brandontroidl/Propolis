//! `/etc/ssh` in the shell shows the key the port presents, and never the sensor's own secret.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use sensor_framework::{ConnectionBounds, WanResolver};
use sensor_ssh::hostkey::HostKey;

/// Accepts the key only if it is the expected one.
struct Pinned(String);

impl russh::client::Handler for Pinned {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
        Ok(key.to_openssh().unwrap().starts_with(&self.0))
    }
}

fn decoded(base64: &str) -> Vec<u8> {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut out, mut held, mut bits) = (Vec::new(), 0u32, 0);
    for b in base64.bytes() {
        let Some(digit) = DIGITS.iter().position(|d| *d == b) else {
            continue;
        };
        held = (held << 6) | digit as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits) as u8);
        }
    }
    out
}

async fn run(session: &russh::client::Handle<Pinned>, command: &str) -> String {
    let mut channel = session.channel_open_session().await.unwrap();
    channel.exec(true, command).await.unwrap();
    let mut out = Vec::new();
    while let Some(message) = channel.wait().await {
        if let russh::ChannelMsg::Data { data } = message {
            out.extend_from_slice(&data);
        }
    }
    String::from_utf8(out).unwrap()
}

#[tokio::test]
async fn the_shell_has_the_key_the_port_presents_and_not_its_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("host_key");
    let key = HostKey::generate();
    key.save(&path).unwrap();
    let secret = std::fs::read(&path).unwrap();
    let (addr, _handle) = sensor_ssh::serve(
        "127.0.0.1:0".parse().unwrap(),
        dir.path().join("events.jsonl"),
        dir.path().join("spool"),
        path,
        Arc::new(WanResolver::new(HashMap::new())),
        ConnectionBounds {
            read_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(60),
            max_duration: Duration::from_secs(120),
            max_captured_bytes: 1_000_000,
            max_concurrent: 64,
        },
        "OpenSSH_9.6p1".to_string(),
        "test".to_string(),
        dir.path().join("outbox"),
    )
    .await
    .unwrap();

    // The blob is 51 bytes, so its base64 has no padding and is the whole second field.
    let line = {
        let mut client = russh::client::connect(
            Arc::new(russh::client::Config::default()),
            addr,
            Pinned("ssh-ed25519 ".to_string()),
        )
        .await
        .unwrap();
        assert!(
            client
                .authenticate_password("root", "x")
                .await
                .unwrap()
                .success()
        );
        run(&client, "cat /etc/ssh/ssh_host_ed25519_key.pub").await
    };
    let shown = line.split(' ').nth(1).unwrap();
    assert_eq!(decoded(shown), key.public_key_blob());

    // A client that knows the key from that file accepts the server, and reads the private one.
    let mut client = russh::client::connect(
        Arc::new(russh::client::Config::default()),
        addr,
        Pinned(format!("ssh-ed25519 {shown}")),
    )
    .await
    .unwrap();
    assert!(
        client
            .authenticate_password("root", "x")
            .await
            .unwrap()
            .success()
    );
    let private = run(&client, "cat /etc/ssh/ssh_host_ed25519_key").await;
    let body: String = private.lines().filter(|l| !l.starts_with('-')).collect();
    let bytes = decoded(&body);
    assert!(bytes.starts_with(b"openssh-key-v1\0"), "{private}");
    let holds = |what: &[u8]| bytes.windows(what.len()).any(|w| w == what);
    assert!(holds(&key.public_key_blob()), "it is that key's file");
    assert!(!holds(&secret), "the sensor's own secret is in the shell");
}
