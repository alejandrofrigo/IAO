uniffi::setup_scaffolding!();

mod dht_record_store;
mod host;
mod nostr_bootstrap;
mod nostr_discovery;
mod nostr_publisher;
mod protocol;
mod recovery;
mod self_certifying;
mod shard_store;

pub use host::{EdgeNode, EdgeNodeError, EdgeNodeStatus};
pub use nostr_bootstrap::verify_bootstrap_event;
pub use recovery::{
    recover_content_from_signed_manifest, unwrap_content_key, wrap_content_key, RecoveryEnvelope,
};
pub use self_certifying::{
    create_self_signed_peer_descriptor, derive_mesh_network_id, verify_self_signed_peer_descriptor,
    PeerAdmissionError,
};

/// Hard protocol limits shared by digital edge clients and federation peers.
// Mobile clients retain the conservative device quota. Independently
// operated server peers may offer a larger, explicit durable-storage quota.
#[cfg(feature = "server-node")]
pub const MAX_DEVICE_STORAGE_BYTES: u64 = u64::MAX;
#[cfg(not(feature = "server-node"))]
pub const MAX_DEVICE_STORAGE_BYTES: u64 = 500_000;
pub const MAX_FRAME_BYTES: usize = 1_048_576;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum EdgeCoreError {
    #[error("P2P_FRAME_TRUNCATED")]
    FrameTruncated,
    #[error("P2P_FRAME_SIZE_INVALID")]
    FrameSizeInvalid,
    #[error("P2P_FRAME_JSON_INVALID")]
    FrameJsonInvalid,
    #[error("EDGE_STORAGE_QUOTA_EXCEEDED")]
    StorageQuotaExceeded,
    #[error("EDGE_STORAGE_OFFER_EXCEEDED")]
    StorageOfferExceeded,
    #[error("EDGE_REPLICA_RECEIPT_INVALID")]
    ReplicaReceiptInvalid,
}

#[uniffi::export]
pub fn encode_protocol_frame(json_document: String) -> Result<Vec<u8>, EdgeCoreError> {
    let body = json_document.as_bytes();
    if body.is_empty() || body.len() > MAX_FRAME_BYTES {
        return Err(EdgeCoreError::FrameSizeInvalid);
    }
    let parsed: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| EdgeCoreError::FrameJsonInvalid)?;
    if !parsed.is_object() {
        return Err(EdgeCoreError::FrameJsonInvalid);
    }
    let mut frame = Vec::with_capacity(body.len() + 4);
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(body);
    Ok(frame)
}

#[uniffi::export]
pub fn decode_protocol_frame(frame: Vec<u8>) -> Result<String, EdgeCoreError> {
    if frame.len() < 5 {
        return Err(EdgeCoreError::FrameTruncated);
    }
    let length = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if length == 0 || length > MAX_FRAME_BYTES || frame.len() != length + 4 {
        return Err(EdgeCoreError::FrameSizeInvalid);
    }
    let body = std::str::from_utf8(&frame[4..]).map_err(|_| EdgeCoreError::FrameJsonInvalid)?;
    let parsed: serde_json::Value =
        serde_json::from_str(body).map_err(|_| EdgeCoreError::FrameJsonInvalid)?;
    if !parsed.is_object() {
        return Err(EdgeCoreError::FrameJsonInvalid);
    }
    Ok(body.to_owned())
}

/// Enforce the device-wide storage ceiling and the owner's signed offer.
#[uniffi::export]
pub fn reserve_storage_bytes(
    current_bytes: u64,
    incoming_bytes: u64,
    offered_bytes: u64,
) -> Result<u64, EdgeCoreError> {
    if offered_bytes > MAX_DEVICE_STORAGE_BYTES
        || current_bytes > offered_bytes
        || incoming_bytes > offered_bytes.saturating_sub(current_bytes)
    {
        return Err(EdgeCoreError::StorageOfferExceeded);
    }
    if current_bytes > MAX_DEVICE_STORAGE_BYTES
        || incoming_bytes > MAX_DEVICE_STORAGE_BYTES.saturating_sub(current_bytes)
    {
        return Err(EdgeCoreError::StorageQuotaExceeded);
    }
    Ok(current_bytes + incoming_bytes)
}

/// Verify a replica receipt against the independently authenticated peer identity.
#[uniffi::export]
pub fn verify_replica_receipt(
    receipt_json: String,
    expected_public_key_hex: String,
    expected_manifest_id: String,
    expected_shard_index: u32,
    expected_shard_sha256: String,
    expected_peer_id: String,
) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let Ok(mut receipt) = serde_json::from_str::<serde_json::Value>(&receipt_json) else {
        return false;
    };
    let Some(object) = receipt.as_object_mut() else {
        return false;
    };
    let required = [
        "schema",
        "version",
        "manifest_id",
        "shard_index",
        "shard_sha256",
        "peer_id",
        "public_key",
        "stored_at",
        "signature",
    ];
    if object.len() != required.len() || required.iter().any(|key| !object.contains_key(*key)) {
        return false;
    }
    let Some(signature_hex) = object
        .get("signature")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
    else {
        return false;
    };
    let Some(public_hex) = object.get("public_key").and_then(|v| v.as_str()) else {
        return false;
    };
    if public_hex != expected_public_key_hex {
        return false;
    }
    let Ok(public_bytes) = decode_hex(public_hex) else {
        return false;
    };
    let Ok(signature_bytes) = decode_hex(&signature_hex) else {
        return false;
    };
    let Ok(public_array) = <[u8; 32]>::try_from(public_bytes.as_slice()) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&public_array) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&signature_bytes) else {
        return false;
    };
    let mut protobuf_public_key = vec![0x08, 0x01, 0x12, 0x20];
    protobuf_public_key.extend_from_slice(&public_array);
    let Ok(libp2p_public_key) =
        libp2p::identity::PublicKey::try_decode_protobuf(&protobuf_public_key)
    else {
        return false;
    };
    if libp2p_public_key.to_peer_id().to_string() != expected_peer_id {
        return false;
    }
    if object.get("schema").and_then(|v| v.as_str()) != Some("iaogpt-edge-replica-receipt")
        || object.get("version").and_then(|v| v.as_u64()) != Some(1)
        || object.get("manifest_id").and_then(|v| v.as_str()) != Some(expected_manifest_id.as_str())
        || object.get("shard_index").and_then(|v| v.as_u64()) != Some(expected_shard_index as u64)
        || object.get("shard_sha256").and_then(|v| v.as_str())
            != Some(expected_shard_sha256.as_str())
        || object.get("peer_id").and_then(|v| v.as_str()) != Some(expected_peer_id.as_str())
        || object.get("stored_at").and_then(|v| v.as_i64()).is_none()
        || !is_lower_hex(&expected_manifest_id, 64)
        || !is_lower_hex(&expected_shard_sha256, 64)
        || expected_peer_id.is_empty()
        || !expected_peer_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b':' || b == b'_' || b == b'-')
    {
        return false;
    }
    object.remove("signature");
    let Ok(canonical) = serde_json::to_vec(&receipt) else {
        return false;
    };
    let mut message = b"IAOGPT_EDGE_REPLICA_RECEIPT_V1\0".to_vec();
    message.extend_from_slice(&canonical);
    key.verify(&message, &signature).is_ok()
}

fn decode_hex(value: &str) -> Result<Vec<u8>, ()> {
    if value.len() % 2 != 0 {
        return Err(());
    }
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).map_err(|_| ()))
        .collect()
}
fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn verifies_python_compatible_replica_receipt_and_rejects_tampering() {
        let signing = SigningKey::from_bytes(&[19u8; 32]);
        let public = signing.verifying_key().to_bytes();
        let public_hex = public
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let mut protobuf_public_key = vec![0x08, 0x01, 0x12, 0x20];
        protobuf_public_key.extend_from_slice(&public);
        let peer_id = libp2p::identity::PublicKey::try_decode_protobuf(&protobuf_public_key)
            .unwrap()
            .to_peer_id()
            .to_string();
        let manifest_id = "a".repeat(64);
        let shard_hash = "b".repeat(64);
        let body = serde_json::json!({
            "schema":"iaogpt-edge-replica-receipt","version":1,"manifest_id":manifest_id,
            "shard_index":2,"shard_sha256":shard_hash,"peer_id":peer_id,
            "public_key":public_hex,"stored_at":1_800_000_000i64
        });
        let canonical = serde_json::to_vec(&body).unwrap();
        let mut message = b"IAOGPT_EDGE_REPLICA_RECEIPT_V1\0".to_vec();
        message.extend_from_slice(&canonical);
        let signature = signing.sign(&message);
        let mut receipt = body;
        receipt["signature"] = serde_json::Value::String(
            signature
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        );
        let encoded = serde_json::to_string(&receipt).unwrap();
        assert!(verify_replica_receipt(
            encoded.clone(),
            public_hex.clone(),
            manifest_id.clone(),
            2,
            shard_hash.clone(),
            peer_id.clone()
        ));
        assert!(!verify_replica_receipt(
            encoded.clone(),
            public_hex.clone(),
            manifest_id,
            3,
            shard_hash.clone(),
            peer_id.clone()
        ));
        let mut wrong_seed = [20u8; 32];
        let wrong_keypair = libp2p::identity::Keypair::ed25519_from_bytes(&mut wrong_seed).unwrap();
        assert!(!verify_replica_receipt(
            encoded.clone(),
            public_hex.clone(),
            "a".repeat(64),
            2,
            shard_hash.clone(),
            wrong_keypair.public().to_peer_id().to_string()
        ));
        receipt["shard_sha256"] = serde_json::Value::String("c".repeat(64));
        assert!(!verify_replica_receipt(
            serde_json::to_string(&receipt).unwrap(),
            public_hex,
            "a".repeat(64),
            2,
            shard_hash,
            peer_id
        ));
    }

    #[test]
    fn frame_round_trip_uses_big_endian_length_prefix() {
        let encoded = encode_protocol_frame(r#"{"type":"edge.ping"}"#.into()).unwrap();
        assert_eq!(&encoded[..4], &[0, 0, 0, 20]);
        assert_eq!(
            decode_protocol_frame(encoded).unwrap(),
            r#"{"type":"edge.ping"}"#
        );
    }

    #[test]
    fn frame_rejects_truncation_and_length_mismatch() {
        assert!(matches!(
            decode_protocol_frame(vec![0, 0, 0]),
            Err(EdgeCoreError::FrameTruncated)
        ));
        assert!(matches!(
            decode_protocol_frame(vec![0, 0, 0, 2, b'{']),
            Err(EdgeCoreError::FrameSizeInvalid)
        ));
    }

    #[test]
    fn frame_rejects_non_object_json() {
        assert!(matches!(
            encode_protocol_frame("[]".into()),
            Err(EdgeCoreError::FrameJsonInvalid)
        ));
    }

    #[cfg(not(feature = "server-node"))]
    #[test]
    fn storage_limit_is_decimal_half_megabyte() {
        assert_eq!(
            reserve_storage_bytes(499_000, 1_000, 500_000).unwrap(),
            500_000
        );
        assert!(matches!(
            reserve_storage_bytes(500_000, 1, 500_000),
            Err(EdgeCoreError::StorageOfferExceeded)
        ));
        assert!(matches!(
            reserve_storage_bytes(0, 500_001, 600_000),
            Err(EdgeCoreError::StorageOfferExceeded)
        ));
    }
}

#[cfg(test)]
mod peer_storage_quota_tests {
    #[cfg(feature = "server-node")]
    #[test]
    fn standalone_server_peer_supports_operator_selected_durable_storage() {
        assert!(super::MAX_DEVICE_STORAGE_BYTES >= 1_073_741_824);
        assert!(super::reserve_storage_bytes(0, 1_073_741_824, 1_073_741_824).is_ok());
    }

    #[cfg(not(feature = "server-node"))]
    #[test]
    fn mobile_device_quota_remains_conservative() {
        assert_eq!(super::MAX_DEVICE_STORAGE_BYTES, 500_000);
        assert!(super::reserve_storage_bytes(0, 500_001, 500_001).is_err());
    }
}
