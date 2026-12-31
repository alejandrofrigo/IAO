use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use ed25519_dalek::{Signer, SigningKey};
use iaogpt_mobile_edge_core::{
    recover_content_from_signed_manifest, verify_replica_receipt, wrap_content_key, EdgeNode,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::PathBuf,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn unique_state_root() -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "iaogpt-libp2p-recovery-{}-{nonce}",
        std::process::id()
    ))
}

fn signed_manifest(
    publisher: &SigningKey,
    ciphertext: &[u8],
    recovery_envelope: serde_json::Value,
    nonce: &[u8; 12],
) -> serde_json::Value {
    use base64::{engine::general_purpose::STANDARD, Engine};

    let public = publisher.verifying_key().to_bytes();
    let public_hex = public
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let hash = format!("{:x}", Sha256::digest(ciphertext));
    let mut manifest = serde_json::json!({
        "schema": "iaogpt-encrypted-shards",
        "version": 1,
        "algorithm": "AES-256-GCM",
        "signing_public_key": public_hex,
        "content_recovery": "owner_authorized_aes256gcm_v1",
        "recovery_envelope": recovery_envelope,
        "content_nonce": nonce.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "remote_code_execution": false,
        "private_data_access": false,
        "shards": [{"sha256": hash, "bytes": ciphertext.len()}]
    });
    let canonical = serde_json::to_vec(&manifest).unwrap();
    let mut message = b"IAOGPT_EDGE_SHARD_MANIFEST_V1\0".to_vec();
    message.extend_from_slice(&canonical);
    let signature = publisher.sign(&message);
    manifest["signature"] = serde_json::Value::String(STANDARD.encode(signature.to_bytes()));
    manifest
}

fn connect_local(from: &EdgeNode, to: &EdgeNode) {
    let status = to.status();
    let tcp_address = status
        .listen_address
        .split(" ; ")
        .next()
        .expect("TCP listener address must be present")
        .replace("/ip4/0.0.0.0/", "/ip4/127.0.0.1/");
    let address = format!("{tcp_address}/p2p/{}", status.peer_id);
    from.bootstrap_peer(address)
        .expect("local libp2p dial must be queued");

    for _ in 0..100 {
        if from
            .status()
            .connected_peer_ids
            .iter()
            .any(|peer| peer == &status.peer_id)
        {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("independent libp2p Swarms did not establish an authenticated connection");
}

#[test]
fn two_independent_swarms_replicate_signed_ciphertext_and_recover_after_origin_loss() {
    let root = unique_state_root();
    let replica_path = root.join("replica-peer");
    fs::create_dir_all(&root).unwrap();

    let source_seed = [31u8; 32];
    let replica_seed = [32u8; 32];
    let recovery_seed = [33u8; 32];
    let owner_recovery_key = [43u8; 32];
    let publisher = SigningKey::from_bytes(&[34u8; 32]);
    let publisher_public_hex = publisher
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();

    // Opaque ciphertext fixture: the edge protocol stores and verifies bytes;
    // decryption keys and plaintext are deliberately never sent to the replica.
    let plaintext = (0..8192)
        .map(|index| ((index * 37 + 11) % 251) as u8)
        .collect::<Vec<_>>();
    let encryption_key = [41u8; 32];
    let nonce_bytes = [42u8; 12];
    let cipher = Aes256Gcm::new_from_slice(&encryption_key).unwrap();
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
        .unwrap();
    let envelope = wrap_content_key(&owner_recovery_key, &encryption_key, &ciphertext).unwrap();
    let manifest = signed_manifest(
        &publisher,
        &ciphertext,
        serde_json::to_value(envelope).unwrap(),
        &nonce_bytes,
    );
    let manifest_json = serde_json::to_string(&manifest).unwrap();
    let shard_hash = format!("{:x}", Sha256::digest(&ciphertext));

    let source = EdgeNode::new(source_seed.to_vec()).unwrap();
    let replica = EdgeNode::new(replica_seed.to_vec()).unwrap();
    source.start_node().unwrap();
    let replica_status = replica.start_node().unwrap();
    let replica_peer_id = replica_status.peer_id;
    connect_local(&source, &replica);

    // A peer that has not opted into storage must reject the transfer.
    assert!(source
        .store_shard_on_peer(
            replica_peer_id.clone(),
            manifest_json.clone(),
            0,
            ciphertext.clone()
        )
        .is_err());
    replica
        .enable_storage(
            replica_path.to_string_lossy().into_owned(),
            200_000,
            publisher_public_hex.clone(),
        )
        .unwrap();

    let receipt_json = source
        .store_shard_on_peer(
            replica_peer_id.clone(),
            manifest_json,
            0,
            ciphertext.clone(),
        )
        .expect("replica must return a valid signed durable receipt");
    let receipt: serde_json::Value = serde_json::from_str(&receipt_json).unwrap();
    let manifest_id = receipt["manifest_id"].as_str().unwrap().to_owned();
    assert_eq!(receipt["peer_id"].as_str(), Some(replica_peer_id.as_str()));
    let replica_public_key = receipt["public_key"].as_str().unwrap().to_owned();
    assert!(verify_replica_receipt(
        receipt_json,
        replica_public_key,
        manifest_id.clone(),
        0,
        shard_hash.clone(),
        replica_peer_id.clone(),
    ));

    // Remove the source from the mesh, then restart the storage peer with the
    // same identity and durable directory. The recovery peer has a third key.
    source.stop_node().unwrap();
    replica.stop_node().unwrap();

    let restarted_replica = EdgeNode::new(replica_seed.to_vec()).unwrap();
    restarted_replica
        .enable_storage(
            replica_path.to_string_lossy().into_owned(),
            200_000,
            manifest["signing_public_key"].as_str().unwrap().to_owned(),
        )
        .unwrap();
    let restarted_status = restarted_replica.start_node().unwrap();
    assert_eq!(restarted_status.peer_id, replica_peer_id);

    let recovery = EdgeNode::new(recovery_seed.to_vec()).unwrap();
    recovery.start_node().unwrap();
    connect_local(&recovery, &restarted_replica);
    let recovered = recovery
        .fetch_shard_from_peer(
            replica_peer_id,
            manifest_id,
            0,
            shard_hash,
            ciphertext.len() as u64,
        )
        .expect("a third peer must recover the exact shard after source loss");
    assert_eq!(recovered, ciphertext);
    let owner_key_hex = owner_recovery_key
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let recovered_plaintext = recover_content_from_signed_manifest(
        &serde_json::to_string(&manifest).unwrap(),
        &recovered,
        &owner_key_hex,
        &publisher_public_hex,
        0,
    )
    .expect("owner must recover plaintext from the replica's ciphertext");
    assert_eq!(
        Sha256::digest(recovered_plaintext.as_slice()),
        Sha256::digest(&plaintext)
    );
    let mut pending = vec![replica_path.clone()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                pending.push(entry.path());
            } else if entry.file_type().unwrap().is_file() {
                let bytes = fs::read(entry.path()).unwrap();
                assert!(
                    !bytes
                        .windows(owner_recovery_key.len())
                        .any(|window| window == owner_recovery_key.as_slice()),
                    "owner recovery key bytes must never be persisted by the replica"
                );
                assert!(
                    !String::from_utf8_lossy(&bytes).contains(&owner_key_hex),
                    "owner recovery key hex must never be persisted by the replica"
                );
            }
        }
    }

    recovery.stop_node().unwrap();
    restarted_replica.stop_node().unwrap();
    fs::remove_dir_all(root).unwrap();
}
