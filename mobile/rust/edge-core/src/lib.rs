uniffi::setup_scaffolding!();

mod host;

pub use host::{EdgeNode, EdgeNodeStatus, EdgeNodeError};

/// Hard protocol limits shared by Android, iOS and the federation node.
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

/// Enforce the device-wide 500,000-byte ceiling and the owner's signed offer.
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

#[cfg(test)]
mod tests {
    use super::*;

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
