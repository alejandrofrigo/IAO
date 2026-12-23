use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use libp2p::identity;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const NETWORK_DOMAIN: &[u8] = b"IAO-MESH-NETWORK-v1\0";
const DESCRIPTOR_DOMAIN: &[u8] = b"IAO-MESH-PEER-DESCRIPTOR-v1\0";
const MAX_TTL: i64 = 604800;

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
}
