use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use libp2p::identity;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const NETWORK_DOMAIN: &[u8] = b"IAO-MESH-NETWORK-v1\0";
const DESCRIPTOR_DOMAIN: &[u8] = b"IAO-MESH-PEER-DESCRIPTOR-v1\0";
const ANNOUNCEMENT_DOMAIN: &[u8] = b"IAOGPT-PEER-ANNOUNCEMENT-V1\0";
const MAX_TTL: i64 = 604800;

const GENESIS_DOMAIN: &[u8] = b"IAOGPT-GENESIS-MANIFEST-V1\0";
const GENESIS_MAX_TTL: i64 = 2_592_000;
const GENESIS_MAX_SOURCES: usize = 16;

#[uniffi::export]
pub fn verify_signed_genesis_manifest(
    manifest_json: String,
    trusted_root_public_key_hex: String,
    now: i64,
) -> bool {
    if !valid_hex(&trusted_root_public_key_hex, 64) || now <= 0 {
        return false;
    }
    let Ok(mut manifest) = serde_json::from_str::<Value>(&manifest_json) else {
        return false;
    };
    let Some(object) = manifest.as_object_mut() else {
        return false;
    };
    let Some(signature_hex) = object
        .remove("signature")
        .and_then(|value| value.as_str().map(str::to_owned))
    else {
        return false;
    };
    const REQUIRED: [&str; 8] = [
        "schema",
        "version",
        "network_id",
        "protocol",
        "created_at",
        "expires_at",
        "discovery_sources",
        "root_public_key",
    ];
    if object.len() != REQUIRED.len()
        || REQUIRED.iter().any(|field| !object.contains_key(*field))
        || manifest.get("schema").and_then(Value::as_str) != Some("iaogpt-network-genesis")
        || manifest.get("version").and_then(Value::as_u64) != Some(1)
        || manifest.get("protocol").and_then(Value::as_str) != Some("/iaogpt/kad/1.0.0")
        || manifest.get("root_public_key").and_then(Value::as_str)
            != Some(trusted_root_public_key_hex.as_str())
    {
        return false;
    }

    // Genesis identity is derived from the protocol's immutable network
    // descriptor, never from whichever discovery source returned the file.
    let expected_network = match derive_mesh_network_id(
        r#"{"crypto":"ed25519","network":"opaque-peer-mesh","protocol":1}"#.to_owned(),
    ) {
        Ok(value) => value,
        Err(_) => return false,
    };
    if manifest.get("network_id").and_then(Value::as_str) != Some(expected_network.as_str()) {
        return false;
    }

    let Some(created) = manifest.get("created_at").and_then(Value::as_i64) else {
        return false;
    };
    let Some(expires) = manifest.get("expires_at").and_then(Value::as_i64) else {
        return false;
    };
    if created <= 0
        || created > now
        || expires <= now
        || expires <= created
        || expires - created > GENESIS_MAX_TTL
    {
        return false;
    }

    let Some(sources) = manifest.get("discovery_sources").and_then(Value::as_array) else {
        return false;
    };
    if sources.is_empty() || sources.len() > GENESIS_MAX_SOURCES {
        return false;
    }
    let mut unique_sources = std::collections::HashSet::new();
    for source in sources {
        let Some(value) = source.as_str() else {
            return false;
        };
        if value.len() > 512 || !unique_sources.insert(value) || !valid_genesis_source(value) {
            return false;
        }
    }

    let Ok(root_bytes) = decode_hex(&trusted_root_public_key_hex) else {
        return false;
    };
    let Ok(root_array) = <[u8; 32]>::try_from(root_bytes.as_slice()) else {
        return false;
    };
    let Ok(root_key) = VerifyingKey::from_bytes(&root_array) else {
        return false;
    };
    let Ok(signature_bytes) = decode_hex(&signature_hex) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&signature_bytes) else {
        return false;
    };
    let Ok(canonical) = serde_json::to_vec(&manifest) else {
        return false;
    };
    let mut signed = GENESIS_DOMAIN.to_vec();
    signed.extend_from_slice(&canonical);
    root_key.verify(&signed, &signature).is_ok()
}

fn valid_genesis_source(value: &str) -> bool {
    if value.starts_with("https://") {
        if value.contains('?') || value.contains('#') {
            return false;
        }
        let authority = value
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap_or("");
        if authority.is_empty() || authority.contains('@') || authority.starts_with('[') {
            return false;
        }
        let mut authority_parts = authority.split(':');
        let host = authority_parts.next().unwrap_or("").to_ascii_lowercase();
        if let Some(port) = authority_parts.next() {
            if port.parse::<u16>().map_or(true, |number| number == 0) {
                return false;
            }
        }
        if authority_parts.next().is_some() {
            return false;
        }
        let labels: Vec<&str> = host.split('.').collect();
        return labels.len() >= 2
            && labels.iter().all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            })
            && labels
                .iter()
                .any(|label| label.bytes().any(|byte| byte.is_ascii_alphabetic()))
            && !host.ends_with(".localhost")
            && !host.ends_with(".local")
            && !host.ends_with(".internal")
            && !host.ends_with(".test")
            && !host.ends_with(".invalid");
    }
    if let Some(name) = value.strip_prefix("dns+txt://") {
        let labels: Vec<&str> = name.split('.').collect();
        return labels.len() >= 3
            && name.len() <= 253
            && labels.iter().enumerate().all(|(index, label)| {
                let service_label = index < 2 && label.starts_with('_');
                let body = if service_label { &label[1..] } else { *label };
                !body.is_empty()
                    && body.len() <= 63
                    && body
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    && !body.starts_with('-')
                    && !body.ends_with('-')
            });
    }
    if let Some(cid) = value.strip_prefix("ipfs://") {
        return (32..=128).contains(&cid.len())
            && cid.bytes().all(|byte| byte.is_ascii_alphanumeric());
    }
    false
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum PeerAdmissionError {
    #[error("PEER_ADMISSION_INVALID_INPUT")]
    InvalidInput,
    #[error("PEER_ADMISSION_INVALID_KEY")]
    InvalidKey,
    #[error("PEER_ADMISSION_SERIALIZATION_FAILED")]
    SerializationFailed,
}

#[uniffi::export]
pub fn derive_mesh_network_id(genesis_manifest_json: String) -> Result<String, PeerAdmissionError> {
    let manifest: Value = serde_json::from_str(&genesis_manifest_json)
        .map_err(|_| PeerAdmissionError::InvalidInput)?;
    // The genesis manifest is a protocol constant, not arbitrary caller data.
    // Reject missing, extra, or mismatched fields so peers cannot silently
    // derive different network domains from superficially similar manifests.
    let Some(fields) = manifest.as_object() else {
        return Err(PeerAdmissionError::InvalidInput);
    };
    if fields.len() != 3
        || manifest.get("crypto").and_then(Value::as_str) != Some("ed25519")
        || manifest.get("network").and_then(Value::as_str) != Some("opaque-peer-mesh")
        || manifest.get("protocol").and_then(Value::as_u64) != Some(1)
    {
        return Err(PeerAdmissionError::InvalidInput);
    }
    let canonical =
        serde_json::to_vec(&manifest).map_err(|_| PeerAdmissionError::SerializationFailed)?;
    let mut digest = Sha256::new();
    digest.update(NETWORK_DOMAIN);
    digest.update(canonical);
    Ok(hex(&digest.finalize()))
}

#[uniffi::export]
pub fn create_self_signed_peer_descriptor(
    identity_seed: Vec<u8>,
    network_id: String,
    protocol_version: String,
    created_at: i64,
    expires_at: i64,
    nonce: String,
    network_consent: bool,
    storage_consent: bool,
    storage_bytes: u64,
) -> Result<String, PeerAdmissionError> {
    if identity_seed.len() != 32
        || !valid_hex(&network_id, 64)
        || protocol_version != "1.0"
        || nonce.len() != 64
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || created_at <= 0
        || expires_at <= created_at
        || expires_at - created_at > MAX_TTL
        || storage_bytes > 500_000
        || (!storage_consent && storage_bytes != 0)
        || (storage_consent && storage_bytes == 0)
    {
        return Err(PeerAdmissionError::InvalidInput);
    }
    let seed: [u8; 32] = identity_seed
        .as_slice()
        .try_into()
        .map_err(|_| PeerAdmissionError::InvalidKey)?;
    let signing = SigningKey::from_bytes(&seed);
    let public = signing.verifying_key().to_bytes();
    let mut protobuf = vec![0x08, 0x01, 0x12, 0x20];
    protobuf.extend_from_slice(&public);
    let peer = identity::PublicKey::try_decode_protobuf(&protobuf)
        .map_err(|_| PeerAdmissionError::InvalidKey)?
        .to_peer_id();
    let body = json!({
        "schema":"opaque-peer-descriptor","version":1,"network_id":network_id,
        "protocol_version":protocol_version,"peer_id":peer.to_string(),"public_key":hex(&public),
        "created_at":created_at,"expires_at":expires_at,"nonce":nonce,
        "consent":{"storage":storage_consent,"storage_bytes":storage_bytes,
          "network":network_consent,"background":false,"compute":false,"inference":false},
        "remote_code_execution":false,"private_data_access":false
    });
    let canonical =
        serde_json::to_vec(&body).map_err(|_| PeerAdmissionError::SerializationFailed)?;
    let mut signed = DESCRIPTOR_DOMAIN.to_vec();
    signed.extend_from_slice(&canonical);
    let signature = signing.sign(&signed);
    let mut descriptor = body;
    descriptor["signature"] = Value::String(hex(&signature.to_bytes()));
    serde_json::to_string(&descriptor).map_err(|_| PeerAdmissionError::SerializationFailed)
}

/// Create a reusable, self-signed public discovery record for this libp2p identity.
/// The record is a transport hint only; it never grants mesh admission.
#[uniffi::export]
pub fn create_signed_peer_announcement(
    identity_seed: Vec<u8>,
    network_id: String,
    multiaddrs: Vec<String>,
    created_at: i64,
    expires_at: i64,
) -> Result<String, PeerAdmissionError> {
    use std::str::FromStr;
    if identity_seed.len() != 32
        || !valid_hex(&network_id, 64)
        || created_at <= 0
        || expires_at <= created_at
        || expires_at - created_at > MAX_TTL
        || multiaddrs.is_empty()
        || multiaddrs.len() > 16
    {
        return Err(PeerAdmissionError::InvalidInput);
    }
    let seed: [u8; 32] = identity_seed
        .as_slice()
        .try_into()
        .map_err(|_| PeerAdmissionError::InvalidKey)?;
    let signing = SigningKey::from_bytes(&seed);
    let public = signing.verifying_key().to_bytes();
    let mut protobuf = vec![0x08, 0x01, 0x12, 0x20];
    protobuf.extend_from_slice(&public);
    let peer = identity::PublicKey::try_decode_protobuf(&protobuf)
        .map_err(|_| PeerAdmissionError::InvalidKey)?
        .to_peer_id();

    let mut addresses = Vec::new();
    for raw in multiaddrs {
        let address =
            libp2p::Multiaddr::from_str(&raw).map_err(|_| PeerAdmissionError::InvalidInput)?;
        if !matches!(address.iter().last(),
            Some(libp2p::multiaddr::Protocol::P2p(ref advertised)) if advertised == &peer)
        {
            return Err(PeerAdmissionError::InvalidInput);
        }
        let canonical = address.to_string();
        if !addresses.contains(&canonical) {
            addresses.push(canonical);
        }
    }
    if addresses.is_empty() {
        return Err(PeerAdmissionError::InvalidInput);
    }
    addresses.sort();
    let body = json!({
        "schema":"iaogpt-peer-announcement",
        "version":1,
        "network_id":network_id,
        "protocol_version":"1.0",
        "peer_id":peer.to_string(),
        "public_key":hex(&public),
        "multiaddrs":addresses,
        "created_at":created_at,
        "expires_at":expires_at,
        "remote_code_execution":false,
        "private_data_access":false
    });
    let canonical =
        serde_json::to_vec(&body).map_err(|_| PeerAdmissionError::SerializationFailed)?;
    let mut signed = ANNOUNCEMENT_DOMAIN.to_vec();
    signed.extend_from_slice(&canonical);
    let signature = signing.sign(&signed);
    let mut announcement = body;
    announcement["signature"] = Value::String(hex(&signature.to_bytes()));
    serde_json::to_string(&announcement).map_err(|_| PeerAdmissionError::SerializationFailed)
}

/// Verify a reusable node-discovery record. Authentication is provisional only;
/// callers must still complete the nonce-bound peer admission challenge.
#[uniffi::export]
pub fn verify_signed_peer_announcement(
    announcement_json: String,
    expected_network_id: String,
    now: i64,
) -> bool {
    use std::str::FromStr;
    if !valid_hex(&expected_network_id, 64) || now <= 0 {
        return false;
    }
    let Ok(mut announcement) = serde_json::from_str::<Value>(&announcement_json) else {
        return false;
    };
    let Some(object) = announcement.as_object_mut() else {
        return false;
    };
    let Some(signature_hex) = object
        .remove("signature")
        .and_then(|v| v.as_str().map(str::to_owned))
    else {
        return false;
    };
    if object.len() != 11
        || announcement.get("schema").and_then(Value::as_str) != Some("iaogpt-peer-announcement")
        || announcement.get("version").and_then(Value::as_u64) != Some(1)
        || announcement.get("network_id").and_then(Value::as_str)
            != Some(expected_network_id.as_str())
        || announcement.get("protocol_version").and_then(Value::as_str) != Some("1.0")
        || announcement
            .get("remote_code_execution")
            .and_then(Value::as_bool)
            != Some(false)
        || announcement
            .get("private_data_access")
            .and_then(Value::as_bool)
            != Some(false)
    {
        return false;
    }
    let Some(created) = announcement.get("created_at").and_then(Value::as_i64) else {
        return false;
    };
    let Some(expires) = announcement.get("expires_at").and_then(Value::as_i64) else {
        return false;
    };
    if created <= 0
        || created > now
        || expires <= now
        || expires <= created
        || expires - created > MAX_TTL
    {
        return false;
    }
    let Some(public_hex) = announcement.get("public_key").and_then(Value::as_str) else {
        return false;
    };
    let Ok(public_bytes) = decode_hex(public_hex) else {
        return false;
    };
    let Ok(public_array) = <[u8; 32]>::try_from(public_bytes.as_slice()) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&public_array) else {
        return false;
    };
    let Ok(signature_bytes) = decode_hex(&signature_hex) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&signature_bytes) else {
        return false;
    };
    let mut protobuf = vec![0x08, 0x01, 0x12, 0x20];
    protobuf.extend_from_slice(&public_array);
    let Ok(libp2p_public) = identity::PublicKey::try_decode_protobuf(&protobuf) else {
        return false;
    };
    let peer = libp2p_public.to_peer_id();
    if announcement.get("peer_id").and_then(Value::as_str) != Some(peer.to_string().as_str()) {
        return false;
    }
    let Some(addresses) = announcement.get("multiaddrs").and_then(Value::as_array) else {
        return false;
    };
    if addresses.is_empty() || addresses.len() > 16 {
        return false;
    }
    let mut unique = std::collections::HashSet::new();
    for value in addresses {
        let Some(raw) = value.as_str() else {
            return false;
        };
        let Ok(address) = libp2p::Multiaddr::from_str(raw) else {
            return false;
        };
        if !unique.insert(raw)
            || !matches!(address.iter().last(),
            Some(libp2p::multiaddr::Protocol::P2p(ref advertised)) if advertised == &peer)
        {
            return false;
        }
    }
    let Ok(canonical) = serde_json::to_vec(&announcement) else {
        return false;
    };
    let mut signed = ANNOUNCEMENT_DOMAIN.to_vec();
    signed.extend_from_slice(&canonical);
    key.verify(&signed, &signature).is_ok()
}

#[uniffi::export]
pub fn verify_self_signed_peer_descriptor(
    descriptor_json: String,
    expected_network_id: String,
    expected_nonce: String,
    now: i64,
) -> bool {
    if !valid_hex(&expected_network_id, 64) || !valid_hex(&expected_nonce, 64) || now <= 0 {
        return false;
    }
    let Ok(mut descriptor) = serde_json::from_str::<Value>(&descriptor_json) else {
        return false;
    };
    let Some(object) = descriptor.as_object_mut() else {
        return false;
    };
    let Some(signature_hex) = object
        .remove("signature")
        .and_then(|v| v.as_str().map(str::to_owned))
    else {
        return false;
    };
    if object.len() != 12
        || descriptor.get("schema").and_then(Value::as_str) != Some("opaque-peer-descriptor")
        || descriptor.get("version").and_then(Value::as_u64) != Some(1)
        || descriptor.get("network_id").and_then(Value::as_str)
            != Some(expected_network_id.as_str())
        || descriptor.get("nonce").and_then(Value::as_str) != Some(expected_nonce.as_str())
        || descriptor
            .get("remote_code_execution")
            .and_then(Value::as_bool)
            != Some(false)
        || descriptor
            .get("private_data_access")
            .and_then(Value::as_bool)
            != Some(false)
    {
        return false;
    }
    let Some(created) = descriptor.get("created_at").and_then(Value::as_i64) else {
        return false;
    };
    let Some(expires) = descriptor.get("expires_at").and_then(Value::as_i64) else {
        return false;
    };
    if created <= 0
        || created > now
        || expires <= now
        || expires <= created
        || expires - created > MAX_TTL
    {
        return false;
    }
    let Some(public_hex) = descriptor.get("public_key").and_then(Value::as_str) else {
        return false;
    };
    let Ok(public_bytes) = decode_hex(public_hex) else {
        return false;
    };
    let Ok(public_array) = <[u8; 32]>::try_from(public_bytes.as_slice()) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&public_array) else {
        return false;
    };
    let Ok(signature_bytes) = decode_hex(&signature_hex) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&signature_bytes) else {
        return false;
    };
    let mut protobuf = vec![0x08, 0x01, 0x12, 0x20];
    protobuf.extend_from_slice(&public_array);
    let Ok(libp2p_public) = identity::PublicKey::try_decode_protobuf(&protobuf) else {
        return false;
    };
    let derived_peer_id = libp2p_public.to_peer_id().to_string();
    if descriptor.get("peer_id").and_then(Value::as_str) != Some(derived_peer_id.as_str()) {
        return false;
    }
    let Some(consent) = descriptor.get("consent").and_then(Value::as_object) else {
        return false;
    };
    if consent.len() != 6 {
        return false;
    }
    let storage = consent
        .get("storage")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let bytes = consent
        .get("storage_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    if bytes > 500_000
        || (storage && bytes == 0)
        || (!storage && bytes != 0)
        || consent.get("network").and_then(Value::as_bool) != Some(true)
        || consent.get("background").and_then(Value::as_bool) != Some(false)
        || consent.get("compute").and_then(Value::as_bool) != Some(false)
        || consent.get("inference").and_then(Value::as_bool) != Some(false)
        || descriptor.get("protocol_version").and_then(Value::as_str) != Some("1.0")
    {
        return false;
    }
    let Ok(canonical) = serde_json::to_vec(&descriptor) else {
        return false;
    };
    let mut signed = DESCRIPTOR_DOMAIN.to_vec();
    signed.extend_from_slice(&canonical);
    key.verify(&signed, &signature).is_ok()
}

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn decode_hex(value: &str) -> Result<Vec<u8>, ()> {
    if value.len() % 2 != 0 {
        return Err(());
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| ()))
        .collect()
}
fn hex(value: &[u8]) -> String {
    value.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_genesis_manifest_requires_trusted_root_and_valid_sources() {
        let signing = SigningKey::from_bytes(&[41u8; 32]);
        let root_hex = hex(&signing.verifying_key().to_bytes());
        let network_id = derive_mesh_network_id(
            r#"{"crypto":"ed25519","network":"opaque-peer-mesh","protocol":1}"#.into(),
        )
        .unwrap();
        let body = json!({
            "schema": "iaogpt-network-genesis",
            "version": 1,
            "network_id": network_id,
            "protocol": "/iaogpt/kad/1.0.0",
            "created_at": 100,
            "expires_at": 200,
            "discovery_sources": [
                "https://seed-a.example.org/iaogpt/genesis.json",
                "dns+txt://_iaogpt._tcp.example.org",
                "ipfs://bafybeigdyrzt5sfp7udm7hu76uh3wq2f3v6v6q6n6q6n6q6n6q6n6q6n6q"
            ],
            "root_public_key": root_hex
        });
        let mut signed = GENESIS_DOMAIN.to_vec();
        signed.extend_from_slice(&serde_json::to_vec(&body).unwrap());
        let mut manifest = body;
        manifest["signature"] = Value::String(hex(&signing.sign(&signed).to_bytes()));
        let encoded = serde_json::to_string(&manifest).unwrap();
        assert!(verify_signed_genesis_manifest(
            encoded.clone(),
            root_hex.clone(),
            150
        ));
        assert!(!verify_signed_genesis_manifest(
            encoded.clone(),
            hex(&[42u8; 32]),
            150
        ));
        assert!(!verify_signed_genesis_manifest(encoded, root_hex, 201));
    }

    #[test]
    fn signed_genesis_manifest_rejects_unsigned_or_untrusted_sources() {
        assert!(!valid_genesis_source(
            "https://user:pass@seed.example.org/genesis.json"
        ));
        assert!(!valid_genesis_source("https://127.0.0.1/genesis.json"));
        assert!(!valid_genesis_source(
            "https://seed.example.org/genesis.json?token=x"
        ));
        assert!(valid_genesis_source("dns+txt://_iaogpt._tcp.example.org"));
        assert!(!valid_genesis_source("dns+txt://bad..example.org"));
        assert!(!valid_genesis_source(
            "https://seed.example.org:notaport/genesis.json"
        ));
        assert!(valid_genesis_source(
            "ipfs://bafybeigdyrzt5sfp7udm7hu76uh3wq2f3v6v6q6n6q6n6q6n6q6n6q6n6q"
        ));
        assert!(!valid_genesis_source("ipfs://short"));
    }

    #[test]
    fn network_id_is_deterministic_and_key_order_independent() {
        let a = derive_mesh_network_id(
            r#"{"protocol":1,"crypto":"ed25519","network":"opaque-peer-mesh"}"#.into(),
        )
        .unwrap();
        let b = derive_mesh_network_id(
            r#"{"network":"opaque-peer-mesh","crypto":"ed25519","protocol":1}"#.into(),
        )
        .unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert_eq!(
            a,
            "53a5f441c22e9890a61bd636a696b277a7af6980f0dfe2552910b9327edec4f4"
        );
    }

    #[test]
    fn genesis_manifest_rejects_missing_extra_and_mismatched_fields() {
        assert!(derive_mesh_network_id(r#"{"crypto":"ed25519","protocol":1}"#.into()).is_err());
        assert!(derive_mesh_network_id(r#"{"crypto":"ed25519","network":"opaque-peer-mesh","protocol":1,"bootstrap":"/ip4/1.2.3.4/tcp/1"}"#.into()).is_err());
        assert!(derive_mesh_network_id(
            r#"{"crypto":"rsa","network":"opaque-peer-mesh","protocol":1}"#.into()
        )
        .is_err());
        assert!(derive_mesh_network_id(
            r#"{"crypto":"ed25519","network":"other-mesh","protocol":1}"#.into()
        )
        .is_err());
        assert!(derive_mesh_network_id(
            r#"{"crypto":"ed25519","network":"opaque-peer-mesh","protocol":2}"#.into()
        )
        .is_err());
    }
    #[test]
    fn auto_signed_descriptor_requires_fresh_challenge() {
        let network = "a".repeat(64);
        let nonce = "b".repeat(64);
        let descriptor = create_self_signed_peer_descriptor(
            vec![7; 32],
            network.clone(),
            "1.0".into(),
            100,
            200,
            nonce.clone(),
            true,
            true,
            500_000,
        )
        .unwrap();
        assert!(verify_self_signed_peer_descriptor(
            descriptor.clone(),
            network.clone(),
            nonce.clone(),
            150
        ));
        assert!(!verify_self_signed_peer_descriptor(
            descriptor.clone(),
            network.clone(),
            "c".repeat(64),
            150
        ));
        assert!(!verify_self_signed_peer_descriptor(
            descriptor.clone(),
            "d".repeat(64),
            nonce.clone(),
            150
        ));
        assert!(!verify_self_signed_peer_descriptor(
            descriptor, network, nonce, 200
        ));
    }
    #[test]
    fn self_signature_without_network_consent_is_not_admitted() {
        let network = "e".repeat(64);
        let nonce = "f".repeat(64);
        let descriptor = create_self_signed_peer_descriptor(
            vec![9; 32],
            network.clone(),
            "1.0".into(),
            100,
            200,
            nonce.clone(),
            false,
            false,
            0,
        )
        .unwrap();
        assert!(!verify_self_signed_peer_descriptor(
            descriptor, network, nonce, 150
        ));
    }

    #[test]
    fn descriptor_rejects_storage_over_limit_and_unconsented_storage() {
        let args = (
            vec![8; 32],
            "a".repeat(64),
            "1.0".to_string(),
            100,
            200,
            "b".repeat(64),
        );
        assert!(create_self_signed_peer_descriptor(
            args.0.clone(),
            args.1.clone(),
            args.2.clone(),
            args.3,
            args.4,
            args.5.clone(),
            true,
            true,
            500_001
        )
        .is_err());
        assert!(create_self_signed_peer_descriptor(
            args.0, args.1, args.2, args.3, args.4, args.5, true, false, 1
        )
        .is_err());
    }
    #[test]
    fn descriptor_creation_rejects_unsupported_protocol_versions() {
        let network = "1".repeat(64);
        let nonce = "2".repeat(64);
        assert!(create_self_signed_peer_descriptor(
            vec![12; 32],
            network,
            "2.0".into(),
            100,
            200,
            nonce,
            true,
            false,
            0,
        )
        .is_err());
    }

    #[test]
    fn verifier_rejects_noncanonical_challenges_and_invalid_creation_times() {
        let network = "a".repeat(64);
        let nonce = "b".repeat(64);
        let descriptor = create_self_signed_peer_descriptor(
            vec![6; 32],
            network.clone(),
            "1.0".into(),
            100,
            200,
            nonce.clone(),
            true,
            false,
            0,
        )
        .unwrap();
        assert!(!verify_self_signed_peer_descriptor(
            descriptor.clone(),
            network.clone(),
            "B".repeat(64),
            150,
        ));
        assert!(!verify_self_signed_peer_descriptor(
            descriptor,
            network.clone(),
            "b".repeat(32),
            150,
        ));
        assert!(create_self_signed_peer_descriptor(
            vec![6; 32],
            network,
            "1.0".into(),
            0,
            200,
            nonce,
            true,
            false,
            0,
        )
        .is_err());
    }

    #[test]
    fn descriptor_creation_rejects_noncanonical_nonce_and_protocol() {
        let network = "a".repeat(64);
        assert!(create_self_signed_peer_descriptor(
            vec![4; 32],
            network.clone(),
            "2.0".into(),
            100,
            200,
            "b".repeat(64),
            true,
            false,
            0,
        )
        .is_err());
        assert!(create_self_signed_peer_descriptor(
            vec![4; 32],
            network.clone(),
            "1.0".into(),
            100,
            200,
            "B".repeat(64),
            true,
            false,
            0,
        )
        .is_err());
        assert!(create_self_signed_peer_descriptor(
            vec![4; 32],
            network,
            "1.0".into(),
            100,
            200,
            "b".repeat(32),
            true,
            false,
            0,
        )
        .is_err());
    }

    #[test]
    fn signed_peer_announcement_binds_peer_id_and_multiaddresses() {
        let seed = vec![27u8; 32];
        let mut key_seed = [27u8; 32];
        let key = libp2p::identity::Keypair::ed25519_from_bytes(&mut key_seed).unwrap();
        let peer = key.public().to_peer_id();
        let address = format!("/ip4/8.8.8.8/tcp/4100/p2p/{peer}");
        let network = "a".repeat(64);
        let announcement = create_signed_peer_announcement(
            seed.clone(),
            network.clone(),
            vec![address.clone(), address.clone()],
            100,
            200,
        )
        .unwrap();
        assert!(verify_signed_peer_announcement(
            announcement.clone(),
            network.clone(),
            150
        ));
        assert!(!verify_signed_peer_announcement(
            announcement.clone(),
            "b".repeat(64),
            150
        ));
        assert!(!verify_signed_peer_announcement(
            announcement.clone(),
            network.clone(),
            201
        ));
        let mut changed: Value = serde_json::from_str(&announcement).unwrap();
        changed["multiaddrs"] = json!([format!("/ip4/1.1.1.1/tcp/4100/p2p/{peer}")]);
        assert!(!verify_signed_peer_announcement(
            changed.to_string(),
            network.clone(),
            150
        ));
        assert!(create_signed_peer_announcement(
            seed,
            network,
            vec!["/ip4/8.8.8.8/tcp/4100".into()],
            100,
            200
        )
        .is_err());
    }
}
