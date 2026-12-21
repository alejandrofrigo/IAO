//! Operator-run qualification against a publicly reachable independent peer.
use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use iaogpt_mobile_edge_core::{
    derive_mesh_network_id, verify_replica_receipt, verify_self_signed_peer_descriptor,
    wrap_content_key, EdgeNode, RecoveryEnvelope,
};
use libp2p::{identity, Multiaddr, PeerId};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    str::FromStr,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
const PROOF_DOMAIN: &[u8] = b"IAOGPT_INDEPENDENT_PEER_QUALIFICATION_V1\0";
const MANIFEST_DOMAIN: &[u8] = b"IAOGPT_EDGE_SHARD_MANIFEST_V1\0";
const NETWORK_GENESIS: &str = r#"{"crypto":"ed25519","network":"opaque-peer-mesh","protocol":1}"#;
fn required(n: &str) -> Result<String, String> {
    env::var(n).map_err(|_| format!("MISSING_REQUIRED_CONFIG:{n}"))
}
fn decode_hex(v: &str) -> Result<Vec<u8>, String> {
    if v.len() % 2 != 0 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("HEX_INVALID".into());
    }
    (0..v.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&v[i..i + 2], 16).map_err(|_| "HEX_INVALID".into()))
        .collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn now() -> Result<i64, String> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "CLOCK_INVALID")?
        .as_secs() as i64)
}
fn public_target(s: &str) -> Result<(Multiaddr, PeerId), String> {
    let a = Multiaddr::from_str(s).map_err(|_| "TARGET_MULTIADDR_INVALID")?;
    let p: Vec<_> = s.split('/').collect();
    if p.len() < 6 {
        return Err("TARGET_MULTIADDR_INCOMPLETE".into());
    }
    let ip = match p.get(1).copied() {
        Some("ip4") => IpAddr::V4(
            Ipv4Addr::from_str(p.get(2).copied().unwrap_or("")).map_err(|_| "TARGET_IP_INVALID")?,
        ),
        Some("ip6") => IpAddr::V6(
            Ipv6Addr::from_str(p.get(2).copied().unwrap_or("")).map_err(|_| "TARGET_IP_INVALID")?,
        ),
        _ => return Err("TARGET_MUST_USE_LITERAL_PUBLIC_IP".into()),
    };
    let ok = match ip {
        IpAddr::V4(v) => is_public_ipv4(v),
        IpAddr::V6(v) => is_public_ipv6(v),
    };
    if !ok {
        return Err("TARGET_NOT_PUBLIC_ROUTABLE_IP".into());
    }
    let peer = PeerId::from_str(p.last().ok_or("TARGET_PEER_ID_MISSING")?)
        .map_err(|_| "TARGET_PEER_ID_INVALID")?;
    if !s.ends_with(&format!("/p2p/{peer}")) {
        return Err("TARGET_PEER_ID_BINDING_INVALID".into());
    }
    Ok((a, peer))
}
fn is_public_ipv4(v: Ipv4Addr) -> bool {
    let [a, b, c, _] = v.octets();
    !(a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (18..=19).contains(&b))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}
fn is_public_ipv6(v: Ipv6Addr) -> bool {
    let o = v.octets();
    // Accept only global-unicast 2000::/3, excluding special-purpose,
    // documentation, benchmarking, 6to4 and reserved documentation space.
    (o[0] & 0xe0) == 0x20
        && !(o[0] == 0x20 && o[1] == 0x01 && o[2] <= 0x01)
        && !(o[0] == 0x20 && o[1] == 0x01 && o[2] == 0x00 && o[3] == 0x02)
        && !(o[0] == 0x20 && o[1] == 0x01 && o[2] == 0x0d && o[3] == 0xb8)
        && !(o[0] == 0x20 && o[1] == 0x02)
        && !(o[0] == 0x3f && o[1] == 0xff && (o[2] & 0xf0) == 0x00)
}
#[cfg(test)]
mod public_ip_tests {
    use super::*;
    #[test]
    fn ipv4_rejects_non_global_special_ranges() {
        for ip in [
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(
                !is_public_ipv4(ip.parse().unwrap()),
                "{ip} must be rejected"
            );
        }
    }
    #[test]
    fn ipv4_accepts_global_unicast_examples() {
        for ip in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "208.67.222.222"] {
            assert!(
                is_public_ipv4(ip.parse().unwrap()),
                "{ip} should be accepted"
            );
        }
    }
    #[test]
    fn ipv6_rejects_non_global_and_special_ranges() {
        for ip in [
            "::",
            "::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "2001:100::1",
            "2001:2::1",
            "2002::1",
            "3fff::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(
                !is_public_ipv6(ip.parse().unwrap()),
                "{ip} must be rejected"
            );
        }
    }
    #[test]
    fn ipv6_accepts_global_unicast_examples() {
        for ip in ["2001:4860:4860::8888", "2606:4700:4700::1111"] {
            assert!(
                is_public_ipv6(ip.parse().unwrap()),
                "{ip} should be accepted"
            );
        }
    }
}
fn signed_manifest(
    k: &SigningKey,
    c: &[u8],
    envelope: &RecoveryEnvelope,
    content_nonce: &[u8; 12],
) -> Result<serde_json::Value, String> {
    let mut m = serde_json::json!({"schema":"iaogpt-encrypted-shards","version":1,"algorithm":"AES-256-GCM","content_recovery":"owner_authorized_aes256gcm_v1","recovery_envelope":envelope,"content_nonce":hex(content_nonce),"replication_scope":"opaque_ciphertext_only","signing_public_key":hex(&k.verifying_key().to_bytes()),"remote_code_execution":false,"private_data_access":false,"shards":[{"index":0,"sha256":hex(&Sha256::digest(c)),"bytes":c.len()}]});
    let b = serde_json::to_vec(&m).map_err(|_| "MANIFEST_SERIALIZATION_FAILED")?;
    let mut msg = MANIFEST_DOMAIN.to_vec();
    msg.extend_from_slice(&b);
    m["signature"] = serde_json::Value::String(STANDARD.encode(k.sign(&msg).to_bytes()));
    Ok(m)
}
fn publisher_key() -> Result<(), String> {
    let seed = decode_hex(&required("IAO_NODE_IDENTITY_SEED_HEX")?)?;
    let mut sk: [u8; 32] = seed
        .as_slice()
        .try_into()
        .map_err(|_| "IDENTITY_SEED_MUST_BE_32_BYTES")?;
    let key = SigningKey::from_bytes(&sk);
    sk.fill(0);
    println!("{}", hex(&key.verifying_key().to_bytes()));
    Ok(())
}
fn run() -> Result<(), String> {
    if !env::var("IAO_EDGE_NETWORK_CONSENT")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
    {
        return Err("EDGE_NETWORK_CONSENT_REQUIRED".into());
    }
    let seed = Zeroizing::new(decode_hex(&required("IAO_NODE_IDENTITY_SEED_HEX")?)?);
    let mut sk: [u8; 32] = seed
        .as_slice()
        .try_into()
        .map_err(|_| "IDENTITY_SEED_MUST_BE_32_BYTES")?;
    let signing = SigningKey::from_bytes(&sk);
    let mut lp = sk;
    let local = identity::Keypair::ed25519_from_bytes(&mut lp)
        .map_err(|_| "IDENTITY_SEED_INVALID")?
        .public()
        .to_peer_id()
        .to_string();
    lp.fill(0);
    let target = required("IAO_QUALIFICATION_TARGET_MULTIADDR")?;
    let (_, peer) = public_target(&target)?;
    if peer.to_string() == local {
        return Err("SELF_CONNECTION_REJECTED".into());
    }
    let state = PathBuf::from(
        env::var("IAO_QUALIFICATION_STATE_DIR")
            .unwrap_or_else(|_| ".state/peer-qualification".into()),
    );
    fs::create_dir_all(&state).map_err(|_| "STATE_DIR_CREATE_FAILED")?;
    // EdgeNode requires an absolute cache path. Resolve the operator-configured
    // state directory once, after creation, so the default relative path works
    // without weakening the node's storage-path policy.
    let state = fs::canonicalize(&state).map_err(|_| "STATE_DIR_RESOLVE_FAILED")?;
    let node = EdgeNode::new(seed.to_vec()).map_err(|_| "EDGE_NODE_CREATE_FAILED")?;
    node.configure_peer_cache(state.join("peer-cache.json").to_string_lossy().into_owned())
        .map_err(|_| "PEER_CACHE_CONFIG_FAILED")?;
    let st = node.start_node().map_err(|_| "EDGE_NODE_START_FAILED")?;
    if st.peer_id != local {
        return Err("LOCAL_IDENTITY_BINDING_FAILED".into());
    }
    node.bootstrap_peer(target.clone())
        .map_err(|_| "TARGET_DIAL_REJECTED")?;
    let until = std::time::Instant::now() + Duration::from_secs(90);
    while std::time::Instant::now() < until
        && !node
            .status()
            .connected_peer_ids
            .iter()
            .any(|p| p == &peer.to_string())
    {
        thread::sleep(Duration::from_millis(250))
    }
    if !node
        .status()
        .connected_peer_ids
        .iter()
        .any(|p| p == &peer.to_string())
    {
        let _ = node.stop_node();
        return Err("PUBLIC_PEER_CONNECTION_TIMEOUT".into());
    }
    let net = derive_mesh_network_id(NETWORK_GENESIS.to_owned())
        .map_err(|_| "NETWORK_ID_DERIVATION_FAILED")?;
    let mut nb = [0u8; 32];
    OsRng.fill_bytes(&mut nb);
    let nonce = hex(&nb);
    let desc = node
        .authenticate_peer_identity(peer.to_string(), net.clone(), nonce.clone(), now()?)
        .map_err(|_| "PEER_IDENTITY_CHALLENGE_FAILED")?;
    let dv: serde_json::Value =
        serde_json::from_str(&desc).map_err(|_| "PEER_DESCRIPTOR_INVALID")?;
    if dv.get("peer_id").and_then(|v| v.as_str()) != Some(peer.to_string().as_str())
        || dv.pointer("/consent/storage").and_then(|v| v.as_bool()) != Some(true)
        || dv
            .pointer("/consent/storage_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            == 0
    {
        let _ = node.stop_node();
        return Err("REMOTE_SIGNED_STORAGE_CONSENT_REQUIRED".into());
    }
    let mut plain = vec![0u8; 8192];
    OsRng.fill_bytes(&mut plain);
    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut key);
    OsRng.fill_bytes(&mut iv);
    let plaintext_sha256 = hex(&Sha256::digest(&plain));
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "CIPHER_INIT_FAILED")?;
    let encrypted = cipher
        .encrypt(Nonce::from_slice(&iv), plain.as_ref())
        .map_err(|_| "CIPHERTEXT_CREATE_FAILED")?;
    let recovery_bytes = Zeroizing::new(decode_hex(&required("IAO_CONTENT_RECOVERY_KEY_HEX")?)?);
    let recovery_array: [u8; 32] = recovery_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "RECOVERY_KEY_MUST_BE_32_BYTES")?;
    let recovery_key = Zeroizing::new(recovery_array);
    let envelope = wrap_content_key(&recovery_key, &key, &encrypted).map_err(str::to_owned)?;
    key.fill(0);
    plain.fill(0);
    let manifest = signed_manifest(&signing, &encrypted, &envelope, &iv)?;
    let mj = serde_json::to_string(&manifest).map_err(|_| "MANIFEST_SERIALIZATION_FAILED")?;
    let receipt_json = node
        .store_shard_on_peer(peer.to_string(), mj, 0, encrypted.clone())
        .map_err(|_| "REMOTE_SIGNED_RECEIPT_FAILED")?;
    let remote_manifest_json = node
        .fetch_manifest_from_peer(peer.to_string(), mid_for_manifest(&manifest)?)
        .map_err(|_| "REMOTE_MANIFEST_FETCH_FAILED")?;
    let remote_manifest: serde_json::Value =
        serde_json::from_str(&remote_manifest_json).map_err(|_| "REMOTE_MANIFEST_INVALID")?;
    let remote_hash = remote_manifest
        .pointer("/shards/0/sha256")
        .and_then(|v| v.as_str())
        .ok_or("REMOTE_SHARD_HASH_MISSING")?;
    let remote_bytes = remote_manifest
        .pointer("/shards/0/bytes")
        .and_then(|v| v.as_u64())
        .ok_or("REMOTE_SHARD_SIZE_MISSING")?;
    let remote_ciphertext = node
        .fetch_shard_from_peer(
            peer.to_string(),
            mid_for_manifest(&manifest)?,
            0,
            remote_hash.to_owned(),
            remote_bytes,
        )
        .map_err(|_| "REMOTE_CIPHERTEXT_FETCH_FAILED")?;
    let recovery_key_hex = Zeroizing::new(required("IAO_CONTENT_RECOVERY_KEY_HEX")?);
    let recovered_plaintext = iaogpt_mobile_edge_core::recover_content_from_signed_manifest(
        &remote_manifest_json,
        &remote_ciphertext,
        &recovery_key_hex,
        &hex(&signing.verifying_key().to_bytes()),
        0,
    )
    .map_err(str::to_owned)?;
    let recovered_sha256 = hex(&Sha256::digest(recovered_plaintext.as_slice()));
    if recovered_sha256 != plaintext_sha256 {
        return Err("REMOTE_CONTENT_RECOVERY_HASH_MISMATCH".into());
    }
    let receipt: serde_json::Value =
        serde_json::from_str(&receipt_json).map_err(|_| "RECEIPT_INVALID")?;
    let mut unsigned = manifest.clone();
    unsigned
        .as_object_mut()
        .ok_or("MANIFEST_INVALID")?
        .remove("signature");
    let mid = hex(&Sha256::digest(
        serde_json::to_vec(&unsigned).map_err(|_| "MANIFEST_SERIALIZATION_FAILED")?,
    ));
    let hash = hex(&Sha256::digest(&encrypted));
    let mut proof = serde_json::json!({"schema":"iaogpt-independent-peer-proof","version":1,"observed_at":now()?,"transport":"libp2p-noise-authenticated-public-ip","loopback":false,"network_id":net,"challenge_nonce":nonce,"source_peer_id":local,"source_public_key":hex(&signing.verifying_key().to_bytes()),"target_multiaddr":target,"target_peer_id":peer.to_string(),"target_descriptor":dv,"manifest":manifest,"manifest_id":mid,"shard_sha256":hash,"shard_bytes":encrypted.len(),"remote_recovery":{"mode":"immediate_read_after_write_source_online","source_was_online":true,"source_loss_tested":false,"manifest_fetched_from_peer":peer.to_string(),"ciphertext_fetched_from_peer":peer.to_string(),"recovered_plaintext_sha256":recovered_sha256},"replica_receipt":receipt,"claims":{"independent_operator_attestation_required":true,"durable_storage_receipt_verified":true,"public_internet_reachability_observed":true,"opaque_ciphertext_only":true,"owner_recovery_envelope_present":true,"remote_content_recovery_observed":true,"source_loss_recovery_proven":false,"worldwide_autonomy_proven":false}});
    let mut msg = PROOF_DOMAIN.to_vec();
    msg.extend_from_slice(&serde_json::to_vec(&proof).map_err(|_| "PROOF_SERIALIZATION_FAILED")?);
    proof["source_signature"] = serde_json::Value::String(hex(&signing.sign(&msg).to_bytes()));
    let out = PathBuf::from(
        env::var("IAO_QUALIFICATION_OUTPUT")
            .unwrap_or_else(|_| "iao-independent-peer-proof.json".into()),
    );
    if let Some(p) = out.parent() {
        if !p.as_os_str().is_empty() {
            fs::create_dir_all(p).map_err(|_| "PROOF_OUTPUT_DIR_FAILED")?
        }
    }
    fs::write(
        &out,
        serde_json::to_vec_pretty(&proof).map_err(|_| "PROOF_SERIALIZATION_FAILED")?,
    )
    .map_err(|_| "PROOF_WRITE_FAILED")?;
    node.stop_node().map_err(|_| "EDGE_NODE_STOP_FAILED")?;
    println!(
        "{}",
        serde_json::json!({"result":"SIGNED_REMOTE_RECEIPT_VERIFIED","proof_file":out,"source_peer_id":local,"target_peer_id":peer.to_string(),"manifest_id":mid,"shard_sha256":hash,"shard_bytes":encrypted.len()})
    );
    Ok(())
}
fn verify(path: &str) -> Result<(), String> {
    let mut p: serde_json::Value =
        serde_json::from_slice(&fs::read(path).map_err(|_| "PROOF_READ_FAILED")?)
            .map_err(|_| "PROOF_JSON_INVALID")?;
    let sig = p
        .get("source_signature")
        .and_then(|v| v.as_str())
        .ok_or("SOURCE_SIGNATURE_MISSING")?
        .to_owned();
    p.as_object_mut()
        .ok_or("PROOF_INVALID")?
        .remove("source_signature");
    let pubhex = p
        .get("source_public_key")
        .and_then(|v| v.as_str())
        .ok_or("SOURCE_KEY_MISSING")?;
    let pk: [u8; 32] = decode_hex(pubhex)?
        .as_slice()
        .try_into()
        .map_err(|_| "SOURCE_KEY_INVALID")?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| "SOURCE_KEY_INVALID")?;
    let signature =
        Signature::from_slice(&decode_hex(&sig)?).map_err(|_| "SOURCE_SIGNATURE_INVALID")?;
    let mut signed = PROOF_DOMAIN.to_vec();
    signed.extend_from_slice(&serde_json::to_vec(&p).map_err(|_| "PROOF_SERIALIZATION_FAILED")?);
    vk.verify(&signed, &signature)
        .map_err(|_| "SOURCE_PROOF_SIGNATURE_INVALID")?;
    let mut protobuf = vec![0x08, 0x01, 0x12, 0x20];
    protobuf.extend_from_slice(&pk);
    let source_peer = identity::PublicKey::try_decode_protobuf(&protobuf)
        .map_err(|_| "SOURCE_KEY_INVALID")?
        .to_peer_id()
        .to_string();
    if p.get("source_peer_id").and_then(|v| v.as_str()) != Some(source_peer.as_str()) {
        return Err("SOURCE_PEER_KEY_BINDING_INVALID".into());
    }
    let (target_addr, target_peer) = public_target(
        p.get("target_multiaddr")
            .and_then(|v| v.as_str())
            .ok_or("TARGET_MULTIADDR_MISSING")?,
    )?;
    let target = p
        .get("target_peer_id")
        .and_then(|v| v.as_str())
        .ok_or("TARGET_PEER_MISSING")?;
    if target_peer.to_string() != target {
        return Err("TARGET_MULTIADDR_PEER_BINDING_INVALID".into());
    }
    let desc = p
        .get("target_descriptor")
        .ok_or("TARGET_DESCRIPTOR_MISSING")?;
    let nonce = p
        .get("challenge_nonce")
        .and_then(|v| v.as_str())
        .ok_or("NONCE_MISSING")?;
    let net = p
        .get("network_id")
        .and_then(|v| v.as_str())
        .ok_or("NETWORK_ID_MISSING")?;
    if desc.get("peer_id").and_then(|v| v.as_str()) != Some(target)
        || desc.pointer("/consent/storage").and_then(|v| v.as_bool()) != Some(true)
        || desc
            .pointer("/consent/storage_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            == 0
        || !verify_self_signed_peer_descriptor(
            serde_json::to_string(desc).map_err(|_| "DESCRIPTOR_INVALID")?,
            net.to_owned(),
            nonce.to_owned(),
            p["observed_at"].as_i64().ok_or("OBSERVED_AT_MISSING")?,
        )
    {
        return Err("TARGET_IDENTITY_SIGNATURE_INVALID".into());
    }
    let mut manifest = p.get("manifest").cloned().ok_or("MANIFEST_MISSING")?;
    let manifest_sig = manifest
        .get("signature")
        .and_then(|v| v.as_str())
        .ok_or("MANIFEST_SIGNATURE_MISSING")?
        .to_owned();
    manifest
        .as_object_mut()
        .ok_or("MANIFEST_INVALID")?
        .remove("signature");
    let canonical = serde_json::to_vec(&manifest).map_err(|_| "MANIFEST_SERIALIZATION_FAILED")?;
    let mid = hex(&Sha256::digest(&canonical));
    if p.get("manifest_id").and_then(|v| v.as_str()) != Some(mid.as_str())
        || manifest.get("signing_public_key").and_then(|v| v.as_str()) != Some(pubhex)
        || manifest
            .pointer("/shards/0/sha256")
            .and_then(|v| v.as_str())
            != p.get("shard_sha256").and_then(|v| v.as_str())
        || manifest.pointer("/shards/0/bytes").and_then(|v| v.as_u64())
            != p.get("shard_bytes").and_then(|v| v.as_u64())
        || manifest
            .get("remote_code_execution")
            .and_then(|v| v.as_bool())
            != Some(false)
        || manifest
            .get("private_data_access")
            .and_then(|v| v.as_bool())
            != Some(false)
        || manifest.get("content_recovery").and_then(|v| v.as_str())
            != Some("owner_authorized_aes256gcm_v1")
        || manifest.get("replication_scope").and_then(|v| v.as_str())
            != Some("opaque_ciphertext_only")
        || p.pointer("/claims/opaque_ciphertext_only")
            .and_then(|v| v.as_bool())
            != Some(true)
        || p.pointer("/claims/owner_recovery_envelope_present")
            .and_then(|v| v.as_bool())
            != Some(true)
        || p.pointer("/claims/remote_content_recovery_observed")
            .and_then(|v| v.as_bool())
            != Some(true)
        || p.pointer("/claims/source_loss_recovery_proven")
            .and_then(|v| v.as_bool())
            != Some(false)
        || p.pointer("/remote_recovery/mode").and_then(|v| v.as_str())
            != Some("immediate_read_after_write_source_online")
        || p.pointer("/remote_recovery/source_was_online")
            .and_then(|v| v.as_bool())
            != Some(true)
        || p.pointer("/remote_recovery/source_loss_tested")
            .and_then(|v| v.as_bool())
            != Some(false)
        || p.pointer("/remote_recovery/manifest_fetched_from_peer")
            .and_then(|v| v.as_str())
            != Some(target)
        || p.pointer("/remote_recovery/ciphertext_fetched_from_peer")
            .and_then(|v| v.as_str())
            != Some(target)
        || p.pointer("/remote_recovery/recovered_plaintext_sha256")
            .and_then(|v| v.as_str())
            .map(|v| {
                v.len() == 64
                    && v.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
            != Some(true)
    {
        return Err("MANIFEST_CONTENT_BINDING_INVALID".into());
    }
    let envelope: RecoveryEnvelope = serde_json::from_value(
        manifest
            .get("recovery_envelope")
            .cloned()
            .ok_or("RECOVERY_ENVELOPE_MISSING")?,
    )
    .map_err(|_| "RECOVERY_ENVELOPE_INVALID")?;
    if envelope.ciphertext_sha256 != p.get("shard_sha256").and_then(|v| v.as_str()).unwrap_or("")
        || manifest
            .get("content_nonce")
            .and_then(|v| v.as_str())
            .map(|v| decode_hex(v).map(|b| b.len() == 12).unwrap_or(false))
            != Some(true)
    {
        return Err("RECOVERY_ENVELOPE_CONTENT_BINDING_INVALID".into());
    }
    let raw = STANDARD
        .decode(manifest_sig)
        .map_err(|_| "MANIFEST_SIGNATURE_INVALID")?;
    let msig = Signature::from_slice(&raw).map_err(|_| "MANIFEST_SIGNATURE_INVALID")?;
    let mut mmsg = MANIFEST_DOMAIN.to_vec();
    mmsg.extend_from_slice(&canonical);
    vk.verify(&mmsg, &msig)
        .map_err(|_| "MANIFEST_SIGNATURE_INVALID")?;
    let receipt = p.get("replica_receipt").ok_or("RECEIPT_MISSING")?;
    let receipt_key = receipt
        .get("public_key")
        .and_then(|v| v.as_str())
        .ok_or("RECEIPT_KEY_MISSING")?;
    if !verify_replica_receipt(
        serde_json::to_string(receipt).map_err(|_| "RECEIPT_INVALID")?,
        receipt_key.to_owned(),
        mid,
        0,
        p["shard_sha256"]
            .as_str()
            .ok_or("SHARD_HASH_MISSING")?
            .to_owned(),
        target.to_owned(),
    ) {
        return Err("REMOTE_RECEIPT_SIGNATURE_INVALID".into());
    }
    println!(
        "{}",
        serde_json::json!({"result":"PROOF_SIGNATURES_VALID","source_peer_id":source_peer,"target_peer_id":target,"target_address_public":true,"worldwide_autonomy_proven":false})
    );
    let _ = target_addr;
    Ok(())
}
fn mid_for_manifest(manifest: &serde_json::Value) -> Result<String, String> {
    let mut unsigned = manifest.clone();
    unsigned
        .as_object_mut()
        .ok_or("MANIFEST_INVALID")?
        .remove("signature")
        .ok_or("MANIFEST_SIGNATURE_MISSING")?;
    let canonical = serde_json::to_vec(&unsigned).map_err(|_| "MANIFEST_SERIALIZATION_FAILED")?;
    Ok(hex(&Sha256::digest(&canonical)))
}
fn main() {
    let a: Vec<String> = env::args().collect();
    let r = match a.get(1).map(String::as_str) {
        Some("--verify") => a
            .get(2)
            .ok_or_else(|| "PROOF_PATH_REQUIRED".to_owned())
            .and_then(|p| verify(p)),
        Some("--publisher-key") => publisher_key(),
        _ => run(),
    };
    if let Err(e) = r {
        eprintln!("IAOGPT_PEER_QUALIFICATION_BLOCKED:{e}");
        std::process::exit(2)
    }
}
