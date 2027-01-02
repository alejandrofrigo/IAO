//! Replaceable, multi-relay Nostr discovery for Genesis Mesh.
//!
//! Relays are untrusted, interchangeable bootstrap transports only. Every
//! returned address is passed through the native NIP-01/Schnorr and IAOGPT
//! Ed25519 verifier before it reaches libp2p's Noise-authenticated dial path.
use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::{collections::HashSet, time::Duration};
use tokio::sync::mpsc;
use tokio_tungstenite::{connect_async, tungstenite::Message};

const EVENT_KIND: u64 = 30_078;
const TOPIC_TAG: &str = "iaogpt-genesis-v1";
const IDENTIFIER_TAG: &str = "iaogpt-genesis-bootstrap-v1";
const ONION_IDENTIFIER_TAG: &str = "iaogpt-genesis-onion-bootstrap-v1";
const SUBSCRIPTION_ID: &str = "iaogpt-genesis-bootstrap-v1";
const MAX_RELAY_FRAME_BYTES: usize = 64 * 1024;
const DEFAULT_RELAYS: [&str; 4] = [
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://relay.nostr.band",
];

fn parse_relay_urls(raw: &str) -> Vec<String> {
    let mut relays = Vec::new();
    for candidate in raw.split([',', ';']).map(str::trim) {
        if !candidate.starts_with("wss://")
            || candidate.len() > 256
            || candidate.contains(char::is_whitespace)
            || relays.iter().any(|existing| existing == candidate)
        {
            continue;
        }
        relays.push(candidate.to_owned());
        if relays.len() == 8 {
            break;
        }
    }
    relays
}

/// Read replaceable relay endpoints. A user/operator may replace the defaults;
/// no individual relay is authoritative or required for peer authentication.
pub(crate) fn configured_relays() -> Vec<String> {
    if let Ok(configured) = std::env::var("IAOGPT_NOSTR_RELAYS") {
        let parsed = parse_relay_urls(&configured);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    DEFAULT_RELAYS
        .iter()
        .map(|relay| (*relay).to_owned())
        .collect()
}

fn subscription_request(now_seconds: u64) -> String {
    json!([
        "REQ",
        SUBSCRIPTION_ID,
        {
            "kinds": [EVENT_KIND],
            "#t": [TOPIC_TAG],
            "#d": [IDENTIFIER_TAG, ONION_IDENTIFIER_TAG],
            "since": now_seconds.saturating_sub(180)
        }
    ])
    .to_string()
}

fn event_from_relay_frame(frame: &Value) -> Option<&Value> {
    let parts = frame.as_array()?;
    if parts.first()?.as_str()? != "EVENT" || parts.get(1)?.as_str()? != SUBSCRIPTION_ID {
        return None;
    }
    parts.get(2)
}

/// Maintain one independent relay subscription and reconnect with bounded
/// exponential backoff. Relay data is never trusted until native verification.
pub(crate) async fn run_relay(
    relay_url: String,
    network_id: String,
    command_tx: mpsc::UnboundedSender<super::host::HostCommand>,
) {
    let mut retry = Duration::from_secs(5);
    loop {
        match tokio::time::timeout(Duration::from_secs(12), connect_async(relay_url.as_str())).await {
            Ok(Ok((mut socket, _))) => {
                retry = Duration::from_secs(5);
                let now = unix_time_seconds();
                if socket
                    .send(Message::Text(subscription_request(now).into()))
                    .await
                    .is_err()
                {
                    tokio::time::sleep(retry).await;
                    continue;
                }
                let mut accepted = HashSet::new();
                loop {
                    let incoming = tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(240)) => break,
                        message = socket.next() => message,
                    };
                    match incoming {
                        Some(Ok(Message::Text(frame))) => {
                            if frame.len() > MAX_RELAY_FRAME_BYTES {
                                continue;
                            }
                            let Ok(value) = serde_json::from_str::<Value>(&frame) else {
                                continue;
                            };
                            let Some(event) = event_from_relay_frame(&value) else {
                                continue;
                            };
                            let Ok(event_json) = serde_json::to_string(event) else {
                                continue;
                            };
                            let Some(address) = crate::verify_bootstrap_event(
                                event_json,
                                network_id.clone(),
                                unix_time_seconds(),
                            ) else {
                                continue;
                            };
                            if accepted.insert(address.clone()) {
                                // A signed peer may advertise a public Circuit Relay v2
                                // route. Reuse that independently advertised relay as a
                                // reservation candidate, then dial the peer through the
                                // same circuit. The relay's Noise identity is still checked
                                // by libp2p; the Nostr event alone never authenticates it.
                                if let Some((relay_address, _destination)) =
                                    address.split_once("/p2p-circuit/p2p/")
                                {
                                    if command_tx
                                        .send(super::host::HostCommand::EnableRelay(
                                            relay_address.to_owned(),
                                        ))
                                        .is_err()
                                    {
                                        return;
                                    }
                                }
                                if command_tx
                                    .send(super::host::HostCommand::Bootstrap(address))
                                    .is_err()
                                {
                                    return;
                                }
                                if accepted.len() >= 512 {
                                    accepted.clear();
                                }
                            }
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            if socket.send(Message::Pong(payload)).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        tokio::time::sleep(retry).await;
        retry = (retry * 2).min(Duration::from_secs(300));
    }
}

fn unix_time_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_configuration_is_wss_only_bounded_and_deduplicated() {
        assert_eq!(
            parse_relay_urls(
                "wss://one.example;ws://insecure.example,wss://one.example,wss://two.example"
            ),
            vec![
                "wss://one.example".to_owned(),
                "wss://two.example".to_owned()
            ]
        );
        assert!(parse_relay_urls("https://web.example,ws://plain.example").is_empty());
    }

    #[test]
    fn subscription_includes_public_and_onion_replaceable_announcements() {
        let request: Value = serde_json::from_str(&subscription_request(1_800_000_000)).unwrap();
        assert_eq!(request[2]["#d"][0], IDENTIFIER_TAG);
        assert_eq!(request[2]["#d"][1], ONION_IDENTIFIER_TAG);
    }

    #[test]
    fn subscription_requests_retained_genesis_replaceable_events() {
        let request: Value = serde_json::from_str(&subscription_request(1_800_000_000)).unwrap();
        assert_eq!(request[0], "REQ");
        assert_eq!(request[2]["kinds"][0], EVENT_KIND);
        assert_eq!(request[2]["#t"][0], TOPIC_TAG);
        assert_eq!(request[2]["#d"][0], IDENTIFIER_TAG);
        assert_eq!(request[2]["since"], 1_799_999_820);
    }
}
