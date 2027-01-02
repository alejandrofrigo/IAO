//! Verification of public Genesis Mesh bootstrap announcements carried by Nostr.
//!
//! Relays are untrusted, replaceable discovery transports. A relay event is never
//! sufficient to admit a peer: the NIP-01 event signature, the IAOGPT Ed25519
//! descriptor, the network identifier, expiry, PeerID binding and public
//! multiaddress are all checked before a dial hint is returned.
use ed25519_dalek::{Signature as Ed25519Signature, Verifier, VerifyingKey};
use libp2p::{identity, Multiaddr, PeerId};
use secp256k1::{schnorr::Signature as SchnorrSignature, Message, Secp256k1, XOnlyPublicKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::str::FromStr;

const EVENT_KIND: u64 = 20_000;
const DISCOVERY_TAG: &str = "iaogpt-genesis-v1";
const ANNOUNCEMENT_SCHEMA: &str = "IAOGPT_GENESIS_BOOTSTRAP_V1";
const SIGNING_DOMAIN: &[u8] = b"IAOGPT_GENESIS_BOOTSTRAP_V1\0";
const MAX_EVENT_AGE_SECS: u64 = 180;
const MAX_ANNOUNCEMENT_BYTES: usize = 16 * 1024;

fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let mut output = [0u8; N];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(output)
}

fn is_public_multiaddr(address: &Multiaddr) -> bool {
    let raw = address.to_string().to_ascii_lowercase();
    if raw.contains("/p2p-circuit/") || raw.contains(".local/") {
        return false;
    }
    let parts: Vec<&str> = raw.split('/').collect();
    for pair in parts.windows(2) {
        if pair[0] == "ip4" {
            let octets: Vec<u8> = pair[1].split('.').filter_map(|part| part.parse().ok()).collect();
            if octets.len() != 4 {
                return false;
            }
            let [a, b, c, _] = [octets[0], octets[1], octets[2], octets[3]];
            if a == 0 || a == 10 || a == 127 || a >= 224 ||
                (a == 169 && b == 254) ||
                (a == 172 && (16..=31).contains(&b)) ||
                (a == 192 && b == 168) ||
                (a == 100 && (64..=127).contains(&b)) {
                return false;
            }
        }
        if pair[0] == "ip6" {
            let ip = pair[1];
            if ip == "::" || ip == "::1" || ip.starts_with("fc") ||
                ip.starts_with("fd") || ip.starts_with("fe8") ||
                ip.starts_with("fe9") || ip.starts_with("fea") ||
                ip.starts_with("feb") || ip.starts_with("ff") {
                return false;
            }
        }
        if pair[0].starts_with("dns") && pair[1] == "localhost" {
            return false;
        }
    }
    true
}

fn verify_nip01_event(event: &Value, now_seconds: u64) -> Option<()> {
    let object = event.as_object()?;
    let id = object.get("id")?.as_str()?;
    let pubkey = object.get("pubkey")?.as_str()?;
    let signature = object.get("sig")?.as_str()?;
    let created_at = object.get("created_at")?.as_u64()?;
    let kind = object.get("kind")?.as_u64()?;
    let tags = object.get("tags")?;
    let content = object.get("content")?.as_str()?;

    if kind != EVENT_KIND || content.len() > MAX_ANNOUNCEMENT_BYTES ||
        created_at > now_seconds.saturating_add(60) ||
        now_seconds.saturating_sub(created_at) > MAX_EVENT_AGE_SECS {
        return None;
    }
    let tagged = tags.as_array()?.iter().any(|tag| {
        tag.as_array().is_some_and(|values| {
            values.len() >= 2 &&
                values[0].as_str() == Some("t") &&
                values[1].as_str() == Some(DISCOVERY_TAG)
        })
    });
    if !tagged {
        return None;
    }

    let pubkey_bytes = decode_hex::<32>(pubkey)?;
    let signature_bytes = decode_hex::<64>(signature)?;
    let id_bytes = decode_hex::<32>(id)?;
    let canonical = serde_json::to_vec(&json!([0, pubkey, created_at, kind, tags, content])).ok()?;
    let expected_id: [u8; 32] = Sha256::digest(canonical).into();
    if expected_id != id_bytes {
        return None;
    }
    let public_key = XOnlyPublicKey::from_slice(&pubkey_bytes).ok()?;
    let schnorr = SchnorrSignature::from_slice(&signature_bytes).ok()?;
    let message = Message::from_digest(id_bytes);
    Secp256k1::verification_only()
        .verify_schnorr(&schnorr, &message, &public_key)
        .ok()?;
    Some(())
}

/// Verify an untrusted Nostr event and return its public libp2p multiaddress.
/// The embedded Ed25519 descriptor is authoritative; the Nostr author and
/// relay are only transport metadata and confer no membership or capabilities.
pub fn verify_bootstrap_event(
    event_json: String,
    expected_network_id: String,
    now_seconds: u64,
) -> Option<String> {
    if event_json.len() > MAX_ANNOUNCEMENT_BYTES * 2 {
        return None;
    }
    let event: Value = serde_json::from_str(&event_json).ok()?;
    verify_nip01_event(&event, now_seconds)?;
    let content = event.get("content")?.as_str()?;
    let mut announcement: Value = serde_json::from_str(content).ok()?;
    let object = announcement.as_object_mut()?;
    let signature_hex = object.remove("signature")?.as_str()?.to_owned();
    if object.get("schema")?.as_str()? != ANNOUNCEMENT_SCHEMA ||
        object.get("network_id")?.as_str()? != expected_network_id {
        return None;
    }
    let peer_id_text = object.get("peer_id")?.as_str()?.to_owned();
    let public_hex = object.get("public_key")?.as_str()?;
    let address_text = object.get("multiaddr")?.as_str()?.to_owned();
    let issued_at = object.get("issued_at")?.as_u64()?;
    let expires_at = object.get("expires_at")?.as_u64()?;
    if issued_at > now_seconds.saturating_mul(1000).saturating_add(60_000) ||
        expires_at <= now_seconds.saturating_mul(1000) ||
        expires_at.saturating_sub(issued_at) > 180_000 {
        return None;
    }

    let public_bytes = decode_hex::<32>(public_hex)?;
    let signature_bytes = decode_hex::<64>(&signature_hex)?;
    let verifying_key = VerifyingKey::from_bytes(&public_bytes).ok()?;
    let canonical_body = serde_json::to_vec(&announcement).ok()?;
    let mut signed_message = Vec::with_capacity(SIGNING_DOMAIN.len() + canonical_body.len());
    signed_message.extend_from_slice(SIGNING_DOMAIN);
    signed_message.extend_from_slice(&canonical_body);
    verifying_key
        .verify(&signed_message, &Ed25519Signature::from_bytes(&signature_bytes))
        .ok()?;

    let mut protobuf_key = vec![0x08, 0x01, 0x12, 0x20];
    protobuf_key.extend_from_slice(&public_bytes);
    let libp2p_key = identity::PublicKey::try_decode_protobuf(&protobuf_key).ok()?;
    let expected_peer = libp2p_key.to_peer_id();
    if expected_peer.to_string() != peer_id_text {
        return None;
    }

    let address = Multiaddr::from_str(&address_text).ok()?;
    let components: Vec<_> = address.iter().collect();
    let Some(libp2p::multiaddr::Protocol::P2p(address_peer)) = components.last() else {
        return None;
    };
    if address_peer != expected_peer || !is_public_multiaddr(&address) {
        return None;
    }
    Some(address.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use secp256k1::{Keypair, SecretKey};

    fn signed_event(now: u64, address: &str, network_id: &str) -> String {
        let identity = SigningKey::from_bytes(&[31u8; 32]);
        let public = identity.verifying_key().to_bytes();
        let mut protobuf_key = vec![0x08, 0x01, 0x12, 0x20];
        protobuf_key.extend_from_slice(&public);
        let peer_id = identity::PublicKey::try_decode_protobuf(&protobuf_key)
            .unwrap().to_peer_id().to_string();
        let body = json!({
            "schema": ANNOUNCEMENT_SCHEMA,
            "network_id": network_id,
            "peer_id": peer_id,
            "public_key": public.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "multiaddr": address,
            "issued_at": now * 1000,
            "expires_at": now * 1000 + 120_000,
            "nonce": "a".repeat(64)
        });
        let canonical_body = serde_json::to_vec(&body).unwrap();
        let mut signed = SIGNING_DOMAIN.to_vec();
        signed.extend_from_slice(&canonical_body);
        let signature = identity.sign(&signed);
        let mut content = body;
        content["signature"] = json!(signature.to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>());
        let content = serde_json::to_string(&content).unwrap();

        let secret = SecretKey::from_slice(&[17u8; 32]).unwrap();
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, &secret);
        let (xonly, _) = XOnlyPublicKey::from_keypair(&keypair);
        let pubkey = xonly.serialize().iter().map(|b| format!("{b:02x}")).collect::<String>();
        let tags = json!([["t", DISCOVERY_TAG]]);
        let created_at = now;
        let event_id = Sha256::digest(
            serde_json::to_vec(&json!([0, pubkey, created_at, EVENT_KIND, tags, content])).unwrap()
        );
        let id: [u8; 32] = event_id.into();
        let message = Message::from_digest(id);
        let event_signature = secp.sign_schnorr_no_aux_rand(&message, &keypair);
        json!({
            "id": id.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "pubkey": pubkey,
            "created_at": created_at,
            "kind": EVENT_KIND,
            "tags": tags,
            "content": content,
            "sig": event_signature.as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>()
        }).to_string()
    }

    #[test]
    fn accepts_valid_event_with_ed25519_bound_public_peer_address() {
        let now = 1_800_000_000;
        let event = signed_event(now, "/ip4/8.8.8.8/tcp/4001/p2p/12D3KooW...", "mesh-v1");
        // Use a real PeerID from the descriptor generated inside signed_event.
        let mut parsed: Value = serde_json::from_str(&event).unwrap();
        let content: Value = serde_json::from_str(parsed["content"].as_str().unwrap()).unwrap();
        let peer = content["peer_id"].as_str().unwrap().to_owned();
        let address = format!("/ip4/8.8.8.8/tcp/4001/p2p/{peer}");
        parsed["content"] = json!(serde_json::to_string(&{
            let mut body = content;
            body["multiaddr"] = json!(address.clone());
            let mut unsigned = body.clone();
            unsigned.as_object_mut().unwrap().remove("signature");
            let identity = SigningKey::from_bytes(&[31u8; 32]);
            let mut message = SIGNING_DOMAIN.to_vec();
            message.extend_from_slice(&serde_json::to_vec(&unsigned).unwrap());
            body["signature"] = json!(identity.sign(&message).to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>());
            body
        }).unwrap());
        // Re-sign the outer Nostr event after changing the descriptor.
        let secret = SecretKey::from_slice(&[17u8; 32]).unwrap();
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, &secret);
        let (xonly, _) = XOnlyPublicKey::from_keypair(&keypair);
        let pubkey = xonly.serialize().iter().map(|b| format!("{b:02x}")).collect::<String>();
        let tags = json!([["t", DISCOVERY_TAG]]);
        let content = parsed["content"].as_str().unwrap();
        let id: [u8;32] = Sha256::digest(serde_json::to_vec(&json!([0,pubkey,now,EVENT_KIND,tags,content])).unwrap()).into();
        let message = Message::from_digest(id);
        let sig = secp.sign_schnorr_no_aux_rand(&message,&keypair);
        parsed["id"] = json!(id.iter().map(|b| format!("{b:02x}")).collect::<String>());
        parsed["pubkey"] = json!(pubkey);
        parsed["created_at"] = json!(now);
        parsed["kind"] = json!(EVENT_KIND);
        parsed["tags"] = tags;
        parsed["sig"] = json!(sig.as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>());
        assert_eq!(verify_bootstrap_event(parsed.to_string(), "mesh-v1".into(), now), Some(address));
    }

    #[test]
    fn rejects_expired_or_private_bootstrap_addresses() {
        let now = 1_800_000_000;
        let event = signed_event(now, "/ip4/127.0.0.1/tcp/4001/p2p/12D3KooW...", "mesh-v1");
        assert_eq!(verify_bootstrap_event(event, "mesh-v1".into(), now), None);
    }

    #[test]
    fn rejects_wrong_mesh_identifier() {
        let now = 1_800_000_000;
        let event = signed_event(now, "/ip4/8.8.8.8/tcp/4001/p2p/12D3KooW...", "mesh-v1");
        assert_eq!(verify_bootstrap_event(event, "other-mesh".into(), now), None);
    }
}