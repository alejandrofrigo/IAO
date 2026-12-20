//! Owner-authorized content-key recovery envelopes.
//!
//! The recovery key is supplied by the content owner at runtime and is never
//! serialized. Only an AES-256-GCM-wrapped DEK is persisted with the signed
//! manifest. AAD binds the envelope to the exact ciphertext digest and protocol.
use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"IAOGPT_OWNER_RECOVERY_ENVELOPE_V1\0";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryEnvelope {
    pub schema: String,
    pub version: u32,
    pub algorithm: String,
    pub ciphertext_sha256: String,
    pub nonce: String,
    pub wrapped_dek: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn decode_hex(value: &str) -> Result<Vec<u8>, &'static str> {
    if value.len() % 2 != 0 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("RECOVERY_HEX_INVALID");
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| "RECOVERY_HEX_INVALID"))
        .collect()
}
fn aad(ciphertext_sha256: &str) -> Vec<u8> {
    let mut value = DOMAIN.to_vec();
    value.extend_from_slice(ciphertext_sha256.as_bytes());
    value
}

/// Wrap a 32-byte content-encryption key using a 32-byte owner-held recovery key.
pub fn wrap_content_key(
    recovery_key: &[u8; 32],
    dek: &[u8; 32],
    ciphertext: &[u8],
) -> Result<RecoveryEnvelope, &'static str> {
    if ciphertext.is_empty() {
        return Err("RECOVERY_CIPHERTEXT_EMPTY");
    }
    let digest = hex(&Sha256::digest(ciphertext));
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let cipher = Aes256Gcm::new_from_slice(recovery_key).map_err(|_| "RECOVERY_KEY_INVALID")?;
    let wrapped = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            aes_gcm::aead::Payload {
                msg: dek,
                aad: &aad(&digest),
            },
        )
        .map_err(|_| "RECOVERY_WRAP_FAILED")?;
    Ok(RecoveryEnvelope {
        schema: "iaogpt-owner-recovery-envelope".into(),
        version: 1,
        algorithm: "AES-256-GCM".into(),
        ciphertext_sha256: digest,
        nonce: hex(&nonce),
        wrapped_dek: hex(&wrapped),
    })
}

/// Recover the DEK only when the owner supplies the matching recovery key and ciphertext.
pub fn unwrap_content_key(
    recovery_key: &[u8; 32],
    envelope: &RecoveryEnvelope,
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if envelope.schema != "iaogpt-owner-recovery-envelope"
        || envelope.version != 1
        || envelope.algorithm != "AES-256-GCM"
    {
        return Err("RECOVERY_ENVELOPE_UNSUPPORTED");
    }
    let digest = hex(&Sha256::digest(ciphertext));
    if ciphertext.is_empty() || digest != envelope.ciphertext_sha256 {
        return Err("RECOVERY_CIPHERTEXT_BINDING_INVALID");
    }
    let nonce = decode_hex(&envelope.nonce)?;
    let nonce: [u8; 12] = nonce
        .as_slice()
        .try_into()
        .map_err(|_| "RECOVERY_NONCE_INVALID")?;
    let wrapped = decode_hex(&envelope.wrapped_dek)?;
    let cipher = Aes256Gcm::new_from_slice(recovery_key).map_err(|_| "RECOVERY_KEY_INVALID")?;
    let dek_bytes = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                aes_gcm::aead::Payload {
                    msg: wrapped.as_ref(),
                    aad: &aad(&digest),
                },
            )
            .map_err(|_| "RECOVERY_AUTHENTICATION_FAILED")?,
    );
    let dek: [u8; 32] = dek_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "RECOVERY_DEK_INVALID")?;
    Ok(Zeroizing::new(dek))
}

/// Verify the publisher signature and recover plaintext from ciphertext fetched from a peer.
/// The recovery key is supplied by the owner at call time and is never serialized.
pub fn recover_content_from_signed_manifest(
    manifest_json: &str,
    ciphertext: &[u8],
    recovery_key_hex: &str,
    trusted_publisher_key_hex: &str,
    shard_index: usize,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    use aes_gcm::aead::Aead;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let manifest: serde_json::Value =
        serde_json::from_str(manifest_json).map_err(|_| "RECOVERY_MANIFEST_INVALID")?;
    let mut unsigned = manifest
        .as_object()
        .cloned()
        .ok_or("RECOVERY_MANIFEST_INVALID")?;
    let signature_b64 = unsigned
        .remove("signature")
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or("RECOVERY_MANIFEST_SIGNATURE_MISSING")?;
    let canonical = serde_json::to_vec(&serde_json::Value::Object(unsigned))
        .map_err(|_| "RECOVERY_MANIFEST_INVALID")?;
    let publisher_hex = manifest
        .get("signing_public_key")
        .and_then(|v| v.as_str())
        .ok_or("RECOVERY_PUBLISHER_KEY_MISSING")?;
    if publisher_hex != trusted_publisher_key_hex || decode_hex(publisher_hex)?.len() != 32 {
        return Err("RECOVERY_PUBLISHER_NOT_TRUSTED");
    }
    let publisher_bytes = decode_hex(publisher_hex)?;
    let publisher_array: [u8; 32] = publisher_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "RECOVERY_PUBLISHER_KEY_INVALID")?;
    let publisher =
        VerifyingKey::from_bytes(&publisher_array).map_err(|_| "RECOVERY_PUBLISHER_KEY_INVALID")?;
    let signature_bytes = STANDARD
        .decode(signature_b64)
        .map_err(|_| "RECOVERY_MANIFEST_SIGNATURE_INVALID")?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| "RECOVERY_MANIFEST_SIGNATURE_INVALID")?;
    let mut signed = b"IAOGPT_EDGE_SHARD_MANIFEST_V1\0".to_vec();
    signed.extend_from_slice(&canonical);
    publisher
        .verify(&signed, &signature)
        .map_err(|_| "RECOVERY_MANIFEST_SIGNATURE_INVALID")?;
    if manifest.get("schema").and_then(|v| v.as_str()) != Some("iaogpt-encrypted-shards")
        || manifest.get("version").and_then(|v| v.as_u64()) != Some(1)
        || manifest.get("algorithm").and_then(|v| v.as_str()) != Some("AES-256-GCM")
        || manifest.get("content_recovery").and_then(|v| v.as_str())
            != Some("owner_authorized_aes256gcm_v1")
    {
        return Err("RECOVERY_MANIFEST_UNSUPPORTED");
    }
    let entry = manifest
        .get("shards")
        .and_then(|v| v.as_array())
        .and_then(|v| v.get(shard_index))
        .ok_or("RECOVERY_SHARD_ENTRY_MISSING")?;
    let expected_hash = entry
        .get("sha256")
        .and_then(|v| v.as_str())
        .ok_or("RECOVERY_SHARD_HASH_MISSING")?;
    let expected_size = entry
        .get("bytes")
        .and_then(|v| v.as_u64())
        .ok_or("RECOVERY_SHARD_SIZE_MISSING")?;
    if ciphertext.len() as u64 != expected_size || hex(&Sha256::digest(ciphertext)) != expected_hash
    {
        return Err("RECOVERY_CIPHERTEXT_INVALID");
    }
    let envelope: RecoveryEnvelope = serde_json::from_value(
        manifest
            .get("recovery_envelope")
            .cloned()
            .ok_or("RECOVERY_ENVELOPE_MISSING")?,
    )
    .map_err(|_| "RECOVERY_ENVELOPE_INVALID")?;
    let recovery_bytes = Zeroizing::new(decode_hex(recovery_key_hex)?);
    let recovery_array: [u8; 32] = recovery_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "RECOVERY_KEY_MUST_BE_32_BYTES")?;
    let recovery_key = Zeroizing::new(recovery_array);
    let dek = unwrap_content_key(&recovery_key, &envelope, ciphertext)?;
    let nonce_bytes = decode_hex(
        manifest
            .get("content_nonce")
            .and_then(|v| v.as_str())
            .ok_or("RECOVERY_CONTENT_NONCE_MISSING")?,
    )?;
    let nonce: [u8; 12] = nonce_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "RECOVERY_CONTENT_NONCE_INVALID")?;
    let cipher = Aes256Gcm::new_from_slice(dek.as_ref()).map_err(|_| "RECOVERY_DEK_INVALID")?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            aes_gcm::aead::Payload {
                msg: ciphertext,
                aad: &[],
            },
        )
        .map_err(|_| "RECOVERY_CONTENT_AUTHENTICATION_FAILED")?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shard_store::ShardStore;
    use aes_gcm::aead::Aead;
    use ed25519_dalek::{Signer, SigningKey};
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn hex_bytes(bytes: &[u8]) -> String {
        hex(bytes)
    }

    #[test]
    fn owner_recovers_content_key_after_durable_store_reopen_and_rejects_tampering() {
        let owner = SigningKey::from_bytes(&[71u8; 32]);
        let recovery_key = [72u8; 32];
        let dek = [73u8; 32];
        let plaintext = b"owner-authorized replica recovery survives store reopen";
        let nonce = [74u8; 12];
        let cipher = Aes256Gcm::new_from_slice(&dek).unwrap();
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_ref())
            .unwrap();
        let envelope = wrap_content_key(&recovery_key, &dek, &ciphertext).unwrap();
        let recovered = unwrap_content_key(&recovery_key, &envelope, &ciphertext).unwrap();
        let reopened_cipher = Aes256Gcm::new_from_slice(recovered.as_ref()).unwrap();
        assert_eq!(
            reopened_cipher
                .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
                .unwrap(),
            plaintext
        );

        let dir = std::env::temp_dir().join(format!(
            "iao-owner-recovery-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = ShardStore::open(&dir, 500_000).unwrap();
        let public = owner.verifying_key().to_bytes();
        let public_hex = hex_bytes(&public);
        let hash = hex_bytes(&Sha256::digest(&ciphertext));
        let unsigned = serde_json::json!({
            "schema":"iaogpt-encrypted-shards", "version":1, "algorithm":"AES-256-GCM",
            "signing_public_key":public_hex, "content_recovery":"owner_authorized_aes256gcm_v1",
            "recovery_envelope":envelope, "content_nonce":hex_bytes(&nonce),
            "remote_code_execution":false, "private_data_access":false,
            "shards":[{"index":0,"sha256":hash,"bytes":ciphertext.len()}]
        });
        let canonical = serde_json::to_vec(&unsigned).unwrap();
        let manifest_id = hex_bytes(&Sha256::digest(&canonical));
        let mut message = b"IAOGPT_EDGE_SHARD_MANIFEST_V1\0".to_vec();
        message.extend_from_slice(&canonical);
        let mut manifest = unsigned;
        manifest["signature"] = serde_json::Value::String(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            owner.sign(&message).to_bytes(),
        ));
        store
            .put_manifest(&manifest_id, &manifest.to_string())
            .unwrap();
        store
            .put(&manifest_id, 0, &hash, ciphertext.len() as u64, &ciphertext)
            .unwrap();
        drop(store);

        let reopened = ShardStore::open(&dir, 500_000).unwrap();
        assert_eq!(
            reopened.verified_shards(&public).unwrap(),
            vec![(manifest_id.clone(), 0)]
        );
        let persisted = reopened
            .get(&manifest_id, 0, &hash, ciphertext.len() as u64)
            .unwrap();
        let persisted_manifest: serde_json::Value = serde_json::from_slice(
            &fs::read(dir.join(format!("{manifest_id}.manifest.json"))).unwrap(),
        )
        .unwrap();
        let persisted_envelope: RecoveryEnvelope =
            serde_json::from_value(persisted_manifest["recovery_envelope"].clone()).unwrap();
        let persisted_manifest_json = serde_json::to_string(&persisted_manifest).unwrap();
        let recovered_content = recover_content_from_signed_manifest(
            &persisted_manifest_json,
            &persisted,
            &hex_bytes(&recovery_key),
            &public_hex,
            0,
        )
        .unwrap();
        assert_eq!(
            hex_bytes(&Sha256::digest(recovered_content.as_slice())),
            hex_bytes(&Sha256::digest(plaintext))
        );
        let recovered = unwrap_content_key(&recovery_key, &persisted_envelope, &persisted).unwrap();
        let cipher = Aes256Gcm::new_from_slice(recovered.as_ref()).unwrap();
        assert_eq!(
            cipher
                .decrypt(Nonce::from_slice(&nonce), persisted.as_ref())
                .unwrap(),
            plaintext
        );
        assert!(unwrap_content_key(&[99u8; 32], &persisted_envelope, &persisted).is_err());
        let mut changed = persisted.clone();
        changed[0] ^= 1;
        assert_eq!(
            unwrap_content_key(&recovery_key, &persisted_envelope, &changed).unwrap_err(),
            "RECOVERY_CIPHERTEXT_BINDING_INVALID"
        );
        let _ = fs::remove_dir_all(dir);
    }
}
