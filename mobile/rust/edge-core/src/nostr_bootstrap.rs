//! Verification of public Genesis Mesh bootstrap announcements carried by Nostr.
//!
//! Relays are untrusted, replaceable discovery transports. A relay event is never
//! sufficient to admit a peer: the NIP-01 event signature, the IAOGPT Ed25519
//! descriptor, the network identifier, expiry, PeerID binding and public
//! multiaddress are all checked before a dial hint is returned.
use ed25519_dalek::{Signature as Ed25519Signature, Verifier, VerifyingKey};
use libp2p::{identity, Multiaddr};
use secp256k1::{schnorr::Signature as SchnorrSignature, Message, Secp256k1, XOnlyPublicKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use std::str::FromStr;

// NIP-33 parameterized replaceable event: unlike ephemeral kinds (20000+),
// relays retain the latest announcement so a Genesis Solo node can discover
// peers that published before it connected.
const EVENT_KIND: u64 = 30_078;
const DISCOVERY_D_TAG: &str = "iaogpt-genesis-bootstrap-v1";
const ONION_DISCOVERY_D_TAG: &str = "iaogpt-genesis-onion-bootstrap-v1";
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
    let components: Vec<_> = address.iter().collect();
    let mut public_transport = false;
    let mut public_transport_before_circuit = false;
    let mut circuit_index = None;
    for (index, component) in components.iter().enumerate() {
        match component {
            libp2p::multiaddr::Protocol::Ip4(ip) => {
                let octets = ip.octets();
                let shared_space = octets[0] == 100 && (64..=127).contains(&octets[1]);
                let documentation = (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                    || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                    || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113);
                if ip.is_unspecified()
                    || ip.is_private()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || shared_space
                    || documentation
                {
                    return false;
                }
                public_transport = true;
                if circuit_index.is_none() {
                    public_transport_before_circuit = true;
                }
            }
            libp2p::multiaddr::Protocol::Ip6(ip) => {
                let segments = ip.segments();
                let unique_local = segments[0] & 0xfe00 == 0xfc00;
                let link_local = segments[0] & 0xffc0 == 0xfe80;
                let documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
                if ip.is_unspecified()
                    || ip.is_loopback()
                    || unique_local
                    || link_local
                    || ip.is_multicast()
                    || documentation
                {
                    return false;
                }
                public_transport = true;
                if circuit_index.is_none() {
                    public_transport_before_circuit = true;
                }
            }
            libp2p::multiaddr::Protocol::Dns(_)
            | libp2p::multiaddr::Protocol::Dns4(_)
            | libp2p::multiaddr::Protocol::Dns6(_)
            | libp2p::multiaddr::Protocol::Dnsaddr(_) => return false,
            libp2p::multiaddr::Protocol::P2pCircuit => {
                // Relay routes must be exactly:
                // public transport /p2p/<relay>/p2p-circuit/p2p/<destination>.
                // The destination is checked against the signed Ed25519 PeerID below.
                if circuit_index.is_some()
                    || index == 0
                    || index + 2 != components.len()
                    || !matches!(
                        components.get(index - 1),
                        Some(libp2p::multiaddr::Protocol::P2p(_))
                    )
                    || !matches!(
                        components.get(index + 1),
                        Some(libp2p::multiaddr::Protocol::P2p(_))
                    )
                {
                    return false;
                }
                circuit_index = Some(index);
            }
            _ => {}
        }
    }
    if circuit_index.is_some() {
        public_transport_before_circuit
    } else {
        public_transport
    }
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

    if kind != EVENT_KIND
        || content.len() > MAX_ANNOUNCEMENT_BYTES
        || created_at > now_seconds.saturating_add(60)
        || now_seconds.saturating_sub(created_at) > MAX_EVENT_AGE_SECS
    {
        return None;
    }
    let tag_values = tags.as_array()?;
    let has_topic = tag_values.iter().any(|tag| {
        tag.as_array().is_some_and(|values| {
            values.len() >= 2
                && values[0].as_str() == Some("t")
                && values[1].as_str() == Some(DISCOVERY_TAG)
        })
    });
    let has_replaceable_identifier = tag_values.iter().any(|tag| {
        tag.as_array().is_some_and(|values| {
            values.len() >= 2
                && values[0].as_str() == Some("d")
                && matches!(
                    values[1].as_str(),
                    Some(DISCOVERY_D_TAG | ONION_DISCOVERY_D_TAG)
                )
        })
    });
    if !has_topic || !has_replaceable_identifier {
        return None;
    }

    let pubkey_bytes = decode_hex::<32>(pubkey)?;
    let signature_bytes = decode_hex::<64>(signature)?;
    let id_bytes = decode_hex::<32>(id)?;
    let canonical =
        serde_json::to_vec(&json!([0, pubkey, created_at, kind, tags, content])).ok()?;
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

/// Validate a signed Tor v3 onion multiaddress without trusting its relay.
fn is_valid_onion_bootstrap_address(raw: &str, expected_peer: &str) -> bool {
    let Some(rest) = raw.strip_prefix("/onion3/") else { return false; };
    let Some((authority, suffix)) = rest.split_once("/p2p/") else { return false; };
    if suffix.contains('/') || suffix != expected_peer { return false; }
    let Some((hostname, port_text)) = authority.rsplit_once(':') else { return false; };
    if hostname.len() != 56
        || !hostname.bytes().all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
        || !port_text.parse::<u16>().is_ok_and(|port| port != 0)
    {
        return false;
    }
    let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut decoded = Vec::with_capacity(35);
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for byte in hostname.bytes() {
        let Some(value) = alphabet.iter().position(|candidate| *candidate == byte) else {
            return false;
        };
        accumulator = (accumulator << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            decoded.push((accumulator >> bits) as u8);
            accumulator &= (1u32 << bits).saturating_sub(1);
        }
    }
    if decoded.len() != 35 || decoded[34] != 3 { return false; }
    let mut checksum_input = b".onion checksum".to_vec();
    checksum_input.extend_from_slice(&decoded[..32]);
    checksum_input.push(3);
    let checksum = Sha3_256::digest(&checksum_input);
    decoded[32..34] == checksum[..2]
}

/// Verify an untrusted Nostr event and return its public libp2p multiaddress.
/// The embedded Ed25519 descriptor is authoritative; the Nostr author and
/// relay are only transport metadata and confer no membership or capabilities.
#[uniffi::export]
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
    if object.get("schema")?.as_str()? != ANNOUNCEMENT_SCHEMA
        || object.get("network_id")?.as_str()? != expected_network_id
    {
        return None;
    }
    let peer_id_text = object.get("peer_id")?.as_str()?.to_owned();
    let public_hex = object.get("public_key")?.as_str()?;
    let address_text = object.get("multiaddr")?.as_str()?.to_owned();
    let issued_at = object.get("issued_at")?.as_u64()?;
    let expires_at = object.get("expires_at")?.as_u64()?;
    if issued_at > now_seconds.saturating_mul(1000).saturating_add(60_000)
        || expires_at <= now_seconds.saturating_mul(1000)
        || expires_at.saturating_sub(issued_at) > 180_000
    {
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
        .verify(
            &signed_message,
            &Ed25519Signature::from_bytes(&signature_bytes),
        )
        .ok()?;

    let mut protobuf_key = vec![0x08, 0x01, 0x12, 0x20];
    protobuf_key.extend_from_slice(&public_bytes);
    let libp2p_key = identity::PublicKey::try_decode_protobuf(&protobuf_key).ok()?;
    let expected_peer = libp2p_key.to_peer_id();
    if expected_peer.to_string() != peer_id_text {
        return None;
    }

    if is_valid_onion_bootstrap_address(&address_text, &peer_id_text) {
        return Some(address_text);
    }
    let address = Multiaddr::from_str(&address_text).ok()?;
    let components: Vec<_> = address.iter().collect();
    let Some(libp2p::multiaddr::Protocol::P2p(address_peer)) = components.last() else {
        return None;
    };
    if *address_peer != expected_peer || !is_public_multiaddr(&address) {
        return None;
    }
    Some(address.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use secp256k1::{Keypair, SecretKey};

    fn signed_event(now: u64, address_template: &str, network_id: &str) -> String {
        let identity = SigningKey::from_bytes(&[31u8; 32]);
        let public = identity.verifying_key().to_bytes();
        let mut protobuf_key = vec![0x08, 0x01, 0x12, 0x20];
        protobuf_key.extend_from_slice(&public);
        let peer_id = identity::PublicKey::try_decode_protobuf(&protobuf_key)
            .unwrap()
            .to_peer_id()
            .to_string();
        let mut relay_seed = [32u8; 32];
        let relay_key = identity::Keypair::ed25519_from_bytes(&mut relay_seed).unwrap();
        let relay_peer = relay_key.public().to_peer_id().to_string();
        let address = address_template
            .replace("{peer}", &peer_id)
            .replace("{relay}", &relay_peer);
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
        content["signature"] = json!(signature
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>());
        let content = serde_json::to_string(&content).unwrap();

        let secret = SecretKey::from_slice(&[17u8; 32]).unwrap();
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, &secret);
        let (xonly, _) = XOnlyPublicKey::from_keypair(&keypair);
        let pubkey = xonly
            .serialize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let tags = json!([["d", DISCOVERY_D_TAG], ["t", DISCOVERY_TAG]]);
        let event_id: [u8; 32] = Sha256::digest(
            serde_json::to_vec(&json!([0, pubkey, now, EVENT_KIND, tags, content])).unwrap(),
        )
        .into();
        let message = Message::from_digest(event_id);
        let event_signature = secp.sign_schnorr_no_aux_rand(&message, &keypair);
        json!({
            "id": event_id.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "pubkey": pubkey,
            "created_at": now,
            "kind": EVENT_KIND,
            "tags": tags,
            "content": content,
            "sig": event_signature.as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>()
        })
        .to_string()
    }

    #[test]
    fn accepts_valid_event_with_ed25519_bound_public_peer_address() {
        let now = 1_800_000_000;
        let address = "/ip4/8.8.8.8/tcp/4001/p2p/{peer}";
        let event = signed_event(now, address, "mesh-v1");
        let parsed: Value = serde_json::from_str(&event).unwrap();
        let content: Value = serde_json::from_str(parsed["content"].as_str().unwrap()).unwrap();
        assert_eq!(
            verify_bootstrap_event(event, "mesh-v1".into(), now),
            Some(content["multiaddr"].as_str().unwrap().to_owned())
        );
    }

    #[test]
    fn accepts_signed_tor_v3_onion_bootstrap_bound_to_peer_id() {
        let now = 1_800_000_000;
        let hostname = "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd";
        let event = signed_event(
            now,
            &format!("/onion3/{hostname}:4001/p2p/{{peer}}"),
            "mesh-v1",
        );
        let parsed: Value = serde_json::from_str(&event).unwrap();
        let content: Value = serde_json::from_str(parsed["content"].as_str().unwrap()).unwrap();
        assert_eq!(
            verify_bootstrap_event(event, "mesh-v1".into(), now),
            Some(content["multiaddr"].as_str().unwrap().to_owned())
        );
    }

    #[test]
    fn rejects_onion_address_with_invalid_v3_checksum() {
        let now = 1_800_000_000;
        let hostname = "a".repeat(56);
        let event = signed_event(
            now,
            &format!("/onion3/{hostname}:4001/p2p/{{peer}}"),
            "mesh-v1",
        );
        assert_eq!(verify_bootstrap_event(event, "mesh-v1".into(), now), None);
    }

    #[test]
    fn rejects_expired_or_private_bootstrap_addresses() {
        let now = 1_800_000_000;
        let event = signed_event(now, "/ip4/127.0.0.1/tcp/4001/p2p/{peer}", "mesh-v1");
        assert_eq!(verify_bootstrap_event(event, "mesh-v1".into(), now), None);
    }

    #[test]
    fn accepts_verified_public_circuit_relay_route_for_signed_peer() {
        let now = 1_800_000_000;
        let address = "/ip4/8.8.8.8/tcp/4001/p2p/{relay}/p2p-circuit/p2p/{peer}";
        let event = signed_event(now, address, "mesh-v1");
        let parsed: Value = serde_json::from_str(&event).unwrap();
        let content: Value = serde_json::from_str(parsed["content"].as_str().unwrap()).unwrap();
        assert_eq!(
            verify_bootstrap_event(event, "mesh-v1".into(), now),
            Some(content["multiaddr"].as_str().unwrap().to_owned())
        );
    }

    #[test]
    fn rejects_private_or_malformed_circuit_relay_routes() {
        let now = 1_800_000_000;
        for address in [
            "/ip4/192.168.1.10/tcp/4001/p2p/{relay}/p2p-circuit/p2p/{peer}",
            "/ip4/8.8.8.8/tcp/4001/p2p-circuit/p2p/{peer}",
            "/ip4/8.8.8.8/tcp/4001/p2p/{relay}/p2p-circuit",
        ] {
            let event = signed_event(now, address, "mesh-v1");
            assert_eq!(verify_bootstrap_event(event, "mesh-v1".into(), now), None);
        }
    }

    #[test]
    fn rejects_wrong_mesh_identifier() {
        let now = 1_800_000_000;
        let event = signed_event(now, "/ip4/8.8.8.8/tcp/4001/p2p/{peer}", "mesh-v1");
        assert_eq!(
            verify_bootstrap_event(event, "other-mesh".into(), now),
            None
        );
    }
}
