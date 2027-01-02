//! Signed, replaceable Nostr publication for publicly reachable Genesis peers.
//!
//! Nostr relays are only transport. The announcement embeds a separate
//! Ed25519-signed IAOGPT descriptor and is re-verified locally before sending.
use ed25519_dalek::{Signer, SigningKey};
use futures::{future::join_all, SinkExt, StreamExt};
use libp2p::identity;
use rand::RngCore;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::sync::watch;
use tokio_tungstenite::{connect_async, tungstenite::Message as WsMessage};
use zeroize::Zeroizing;

const EVENT_KIND: u64 = 30_078;
const TOPIC_TAG: &str = "iaogpt-genesis-v1";
const IDENTIFIER_TAG: &str = "iaogpt-genesis-bootstrap-v1";
const ONION_IDENTIFIER_TAG: &str = "iaogpt-genesis-onion-bootstrap-v1";
const ANNOUNCEMENT_SCHEMA: &str = "IAOGPT_GENESIS_BOOTSTRAP_V1";
const ED25519_DOMAIN: &[u8] = b"IAOGPT_GENESIS_BOOTSTRAP_V1\0";
const NOSTR_KEY_DOMAIN: &[u8] = b"IAOGPT_NOSTR_BIP340_KEY_V1\0";
const MAX_TTL_MS: u64 = 120_000;
const RENEWAL_INTERVAL: Duration = Duration::from_secs(90);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unix_time_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn derive_nostr_key(seed: &[u8]) -> Option<SecretKey> {
    for counter in 0u32..u32::MAX {
        let mut digest = Sha256::new();
        digest.update(NOSTR_KEY_DOMAIN);
        digest.update(seed);
        digest.update(counter.to_be_bytes());
        let candidate = digest.finalize();
        if let Ok(secret) = SecretKey::from_slice(&candidate) {
            return Some(secret);
        }
    }
    None
}

fn signed_event(identity_seed: &[u8], network_id: &str, multiaddr: &str) -> Option<Value> {
    if identity_seed.len() != 32
        || network_id.len() != 64
        || !network_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || multiaddr.len() > 2048
    {
        return None;
    }
    let seed: [u8; 32] = identity_seed.try_into().ok()?;
    let ed25519 = SigningKey::from_bytes(&seed);
    let public = ed25519.verifying_key().to_bytes();
    let mut protobuf = vec![0x08, 0x01, 0x12, 0x20];
    protobuf.extend_from_slice(&public);
    let peer_id = identity::PublicKey::try_decode_protobuf(&protobuf)
        .ok()?
        .to_peer_id()
        .to_string();

    let now = unix_time_seconds();
    let issued_at = now.saturating_mul(1000);
    let expires_at = issued_at.saturating_add(MAX_TTL_MS);
    let mut nonce = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let body = json!({
        "schema": ANNOUNCEMENT_SCHEMA,
        "network_id": network_id,
        "peer_id": peer_id,
        "public_key": hex(&public),
        "multiaddr": multiaddr,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "nonce": hex(&nonce)
    });
    let canonical_body = serde_json::to_vec(&body).ok()?;
    let mut signed_body = ED25519_DOMAIN.to_vec();
    signed_body.extend_from_slice(&canonical_body);
    let ed_signature = ed25519.sign(&signed_body);
    let mut content_value = body;
    content_value["signature"] = json!(hex(&ed_signature.to_bytes()));
    let content = serde_json::to_string(&content_value).ok()?;

    // Use a domain-separated BIP-340 key derived from the Ed25519 seed.
    // The Nostr author key is never treated as the IAOGPT peer identity.
    let secret = derive_nostr_key(identity_seed)?;
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, &secret);
    let (xonly, _) = XOnlyPublicKey::from_keypair(&keypair);
    let pubkey = hex(&xonly.serialize());
    let identifier = if multiaddr.starts_with("/onion3/") {
        ONION_IDENTIFIER_TAG
    } else {
        IDENTIFIER_TAG
    };
    let tags = json!([["d", identifier], ["t", TOPIC_TAG]]);
    let canonical_event =
        serde_json::to_vec(&json!([0, pubkey, now, EVENT_KIND, tags, content])).ok()?;
    let event_id: [u8; 32] = Sha256::digest(canonical_event).into();
    let message = Message::from_digest(event_id);
    let signature = secp.sign_schnorr_no_aux_rand(&message, &keypair);
    let event = json!({
        "id": hex(&event_id),
        "pubkey": pubkey,
        "created_at": now,
        "kind": EVENT_KIND,
        "tags": tags,
        "content": content,
        "sig": hex(signature.as_ref())
    });
    // Fail closed: only publish events accepted by the same native verifier
    // used for inbound discovery.
    let event_json = serde_json::to_string(&event).ok()?;
    crate::verify_bootstrap_event(event_json, network_id.to_owned(), now)?;
    Some(event)
}

async fn publish_to_relay(relay: String, event: Value) -> bool {
    let Ok(Ok((mut socket, _))) =
        tokio::time::timeout(Duration::from_secs(10), connect_async(relay.as_str())).await
    else {
        return false;
    };
    let Some(event_id) = event.get("id").and_then(Value::as_str).map(str::to_owned) else {
        return false;
    };
    let payload = json!(["EVENT", event]).to_string();
    if tokio::time::timeout(
        Duration::from_secs(10),
        socket.send(WsMessage::Text(payload.into())),
    )
    .await
    .is_err()
    {
        return false;
    }
    let response = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match socket.next().await {
                Some(Ok(WsMessage::Text(frame))) => {
                    let Ok(value) = serde_json::from_str::<Value>(&frame) else {
                        continue;
                    };
                    if value.as_array().is_some_and(|parts| {
                        parts.first().and_then(Value::as_str) == Some("OK")
                            && parts.get(1).and_then(Value::as_str) == Some(event_id.as_str())
                            && parts.get(2).and_then(Value::as_bool) == Some(true)
                    }) {
                        return true;
                    }
                    if value.as_array().is_some_and(|parts| {
                        parts.first().and_then(Value::as_str) == Some("OK")
                            && parts.get(1).and_then(Value::as_str) == Some(event_id.as_str())
                    }) {
                        return false;
                    }
                }
                Some(Ok(WsMessage::Ping(payload))) => {
                    if socket.send(WsMessage::Pong(payload)).await.is_err() {
                        return false;
                    }
                }
                Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => return false,
                _ => {}
            }
        }
    })
    .await;
    matches!(response, Ok(true))
}

async fn publish_all(identity_seed: &[u8], network_id: &str, address: &str) {
    let Some(event) = signed_event(identity_seed, network_id, address) else {
        return;
    };
    let relays = crate::nostr_discovery::configured_relays();
    if relays.is_empty() {
        return;
    }
    let results = join_all(
        relays
            .into_iter()
            .map(|relay| publish_to_relay(relay, event.clone())),
    )
    .await;
    let accepted = results.iter().filter(|accepted| **accepted).count();
    // Keep a minimal, non-sensitive diagnostic for the runtime. This does not
    // claim reachability; only relay EVENT acknowledgements are counted.
    eprintln!("IAOGPT_NOSTR_PUBLISH_ACKS={accepted}");
}

/// Publish on address changes and renew the expiring replaceable event.
pub(crate) async fn run(
    identity_seed: Zeroizing<Vec<u8>>,
    network_id: String,
    mut address_rx: watch::Receiver<Option<String>>,
) {
    loop {
        let address = address_rx.borrow().clone();
        if let Some(address) = address {
            publish_all(&identity_seed, &network_id, &address).await;
        }
        tokio::select! {
            changed = address_rx.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            _ = tokio::time::sleep(RENEWAL_INTERVAL) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_is_ed25519_bound_and_nostr_schnorr_signed() {
        let seed = [41u8; 32];
        let network_id = "a".repeat(64);
        let mut identity_seed = seed;
        let key = identity::Keypair::ed25519_from_bytes(&mut identity_seed).unwrap();
        let peer_id = key.public().to_peer_id().to_string();
        let address = format!("/ip4/8.8.8.8/tcp/4001/p2p/{peer_id}");
        let event = signed_event(&seed, &network_id, &address).expect("valid signed event");
        let event_json = serde_json::to_string(&event).unwrap();
        assert_eq!(
            crate::verify_bootstrap_event(event_json, network_id, unix_time_seconds()),
            Some(address)
        );
    }

    #[test]
    fn onion_publication_uses_independent_replaceable_tag_and_v3_verification() {
        let seed = [47u8; 32];
        let network_id = "c".repeat(64);
        let mut identity_seed = seed;
        let peer_id = identity::Keypair::ed25519_from_bytes(&mut identity_seed)
            .unwrap().public().to_peer_id();
        let address = format!(
            "/onion3/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd:4001/p2p/{peer_id}"
        );
        let event = signed_event(&seed, &network_id, &address).expect("valid onion announcement");
        assert_eq!(event["tags"][0][1], ONION_IDENTIFIER_TAG);
        assert_eq!(
            crate::verify_bootstrap_event(
                serde_json::to_string(&event).unwrap(),
                network_id,
                unix_time_seconds()
            ),
            Some(address)
        );
    }

    #[test]
    fn publication_refuses_private_or_unbound_addresses() {
        let seed = [43u8; 32];
        let network_id = "b".repeat(64);
        assert!(signed_event(
            &seed,
            &network_id,
            "/ip4/192.168.1.2/tcp/4001/p2p/12D3KooWJ5c9VnQv5fT2M2Vj4YQ7rJf8sKz6p7gWm9xQ"
        )
        .is_none());
    }
}
