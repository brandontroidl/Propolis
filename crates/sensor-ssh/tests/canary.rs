//! A login with a planted password. Its own binary: the key is process-wide.

use sensor_framework::Uuid;
use sensor_framework::canary::{self, Canaries, Place};
use sensor_ssh::auth::AuthState;

const KEY: &str = "0123456789abcdef0123456789abcdef";

fn login(password: &str) -> serde_json::Value {
    let mut request = vec![50u8];
    for field in ["deploy", "ssh-connection", "password"] {
        request.extend((field.len() as u32).to_be_bytes());
        request.extend(field.as_bytes());
    }
    request.push(0);
    request.extend((password.len() as u32).to_be_bytes());
    request.extend(password.as_bytes());
    let mut state = AuthState::new("198.51.100.7".parse().unwrap(), None, Uuid::now_v7());
    let (_, events) = state.handle_userauth(&request).unwrap();
    serde_json::to_value(&events[0]).unwrap()
}

#[test]
fn a_planted_password_names_its_reader_and_neither_it_nor_any_other_is_kept() {
    let canaries = Canaries::new(KEY).unwrap();
    let planted = canaries.password(Place::WebEnv, "203.0.113.5".parse().unwrap());
    canary::install(canaries);

    let event = login(&planted);
    assert_eq!(
        event["metadata"]["canary"],
        serde_json::json!({ "planted": "web-env", "read_by": "203.0.113.5" })
    );
    assert!(!event.to_string().contains(&planted));

    let event = login("hunter2-secret");
    assert!(event["metadata"].get("canary").is_none());
    assert!(!event.to_string().contains("hunter2-secret"));
}
