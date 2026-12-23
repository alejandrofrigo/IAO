use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

#[cfg(feature = "server-node")]
pub const MAX_DEVICE_STORAGE_BYTES: u64 = u64::MAX;
#[cfg(not(feature = "server-node"))]
pub const MAX_DEVICE_STORAGE_BYTES: u64 = 500_000;

// The node is a single process, but each request opens its own ShardStore.
// Serialize quota checks and atomic replacements across those instances.
static STORE_WRITE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug)]
pub enum StoreError {
    Disabled,
    Quota,
    Invalid,
    Io,
}

pub struct ShardStore {
    root: PathBuf,
    offered_bytes: u64,
}

impl ShardStore {
    pub fn open(root: impl AsRef<Path>, offered_bytes: u64) -> Result<Self, StoreError> {
        if offered_bytes == 0 {
            return Err(StoreError::Disabled);
        }
        if offered_bytes > MAX_DEVICE_STORAGE_BYTES {
            return Err(StoreError::Quota);
        }
        fs::create_dir_all(root.as_ref()).map_err(|_| StoreError::Io)?;
        #[cfg(unix)]
        fs::set_permissions(root.as_ref(), fs::Permissions::from_mode(0o700))
            .map_err(|_| StoreError::Io)?;
        {
            let _guard = STORE_WRITE_LOCK.lock().map_err(|_| StoreError::Io)?;
            // Remove crash leftovers before they can accumulate outside the quota.
            for entry in fs::read_dir(root.as_ref()).map_err(|_| StoreError::Io)? {
                let entry = entry.map_err(|_| StoreError::Io)?;
                if entry.file_type().map_err(|_| StoreError::Io)?.is_file()
                    && entry.path().extension().and_then(|v| v.to_str()) == Some("part")
                {
                    fs::remove_file(entry.path()).map_err(|_| StoreError::Io)?;
                }
            }
        }
        Ok(Self {
            root: root.as_ref().to_path_buf(),
            offered_bytes,
        })
    }

    pub fn put(
        &self,
        manifest_id: &str,
        index: u32,
        expected_hash: &str,
        expected_bytes: u64,
        ciphertext: &[u8],
    ) -> Result<(), StoreError> {
        if !valid_hex(manifest_id)
            || !valid_hex(expected_hash)
            || ciphertext.is_empty()
            || ciphertext.len() as u64 != expected_bytes
            || ciphertext.len() as u64 > self.offered_bytes
            || hex(&Sha256::digest(ciphertext)) != expected_hash
        {
            return Err(StoreError::Invalid);
        }
        let _guard = STORE_WRITE_LOCK.lock().map_err(|_| StoreError::Io)?;
        let used = self.used_bytes()?;
        let path = self.path(manifest_id, index);
        let old = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if used
            .saturating_sub(old)
            .saturating_add(ciphertext.len() as u64)
            > self.offered_bytes
        {
            return Err(StoreError::Quota);
        }
        atomic_write(&path, ciphertext)
    }

    pub fn get(
        &self,
        manifest_id: &str,
        index: u32,
        expected_hash: &str,
        expected_bytes: u64,
    ) -> Result<Vec<u8>, StoreError> {
        if !valid_hex(manifest_id) || !valid_hex(expected_hash) {
            return Err(StoreError::Invalid);
        }
        let bytes = fs::read(self.path(manifest_id, index)).map_err(|_| StoreError::Io)?;
        if bytes.len() as u64 != expected_bytes || hex(&Sha256::digest(&bytes)) != expected_hash {
            return Err(StoreError::Invalid);
        }
        Ok(bytes)
    }

    /// Read a persisted manifest by its content-addressed identifier.
    pub fn get_manifest(&self, manifest_id: &str) -> Result<String, StoreError> {
        if !valid_hex(manifest_id) {
            return Err(StoreError::Invalid);
        }
        let path = self.root.join(format!("{manifest_id}.manifest.json"));
        let bytes = fs::read(path).map_err(|_| StoreError::Io)?;
        if bytes.len() > 262_144 {
            return Err(StoreError::Invalid);
        }
        let manifest: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| StoreError::Invalid)?;
        let mut unsigned = manifest.as_object().cloned().ok_or(StoreError::Invalid)?;
        unsigned.remove("signature");
        let canonical = serde_json::to_vec(&serde_json::Value::Object(unsigned))
            .map_err(|_| StoreError::Invalid)?;
        if hex(&Sha256::digest(&canonical)) != manifest_id {
            return Err(StoreError::Invalid);
        }
        String::from_utf8(bytes).map_err(|_| StoreError::Invalid)
    }

    pub fn put_manifest(&self, manifest_id: &str, manifest_json: &str) -> Result<(), StoreError> {
        if !valid_hex(manifest_id) || manifest_json.len() > 262_144 {
            return Err(StoreError::Invalid);
        }
        let _guard = STORE_WRITE_LOCK.lock().map_err(|_| StoreError::Io)?;
        let path = self.root.join(format!("{manifest_id}.manifest.json"));
        let existing = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if self
            .used_bytes()?
            .saturating_sub(existing)
            .saturating_add(manifest_json.len() as u64)
            > self.offered_bytes
        {
            return Err(StoreError::Quota);
        }
        atomic_write(&path, manifest_json.as_bytes())
    }

    /// Returns only shards whose persisted manifest and ciphertext still verify.
    /// This is used to re-announce local DHT providers after a process restart.
    pub fn verified_shards(
        &self,
        trusted_manifest_key: &[u8; 32],
    ) -> Result<Vec<(String, u32)>, StoreError> {
        let mut verified = Vec::new();
        for entry in fs::read_dir(&self.root).map_err(|_| StoreError::Io)? {
            let entry = entry.map_err(|_| StoreError::Io)?;
            if !entry.file_type().map_err(|_| StoreError::Io)?.is_file()
                || entry.path().extension().and_then(|v| v.to_str()) != Some("json")
            {
                continue;
            }
            let Some(name) = entry
                .path()
                .file_name()
                .and_then(|v| v.to_str())
                .map(str::to_owned)
            else {
                continue;
            };
            let Some(manifest_id) = name.strip_suffix(".manifest.json") else {
                continue;
            };
            if !valid_hex(manifest_id) {
                continue;
            }
            let manifest: serde_json::Value =
                serde_json::from_slice(&fs::read(entry.path()).map_err(|_| StoreError::Io)?)
                    .map_err(|_| StoreError::Invalid)?;
            let Some(mut unsigned) = manifest.as_object().cloned() else {
                continue;
            };
            let Some(signature_b64) = unsigned
                .remove("signature")
                .and_then(|v| v.as_str().map(str::to_owned))
            else {
                continue;
            };
            let Ok(canonical) = serde_json::to_vec(&serde_json::Value::Object(unsigned)) else {
                continue;
            };
            if hex(&Sha256::digest(&canonical)) != manifest_id
                || manifest.get("schema").and_then(|v| v.as_str())
                    != Some("iaogpt-encrypted-shards")
                || manifest.get("version").and_then(|v| v.as_u64()) != Some(1)
                || manifest.get("algorithm").and_then(|v| v.as_str()) != Some("AES-256-GCM")
                || manifest
                    .get("remote_code_execution")
                    .and_then(|v| v.as_bool())
                    != Some(false)
                || manifest
                    .get("private_data_access")
                    .and_then(|v| v.as_bool())
                    != Some(false)
            {
                continue;
            }
            let Some(publisher_hex) = manifest.get("signing_public_key").and_then(|v| v.as_str())
            else {
                continue;
            };
            let publisher: Vec<u8> = (0..publisher_hex.len())
                .step_by(2)
                .filter_map(|i| {
                    publisher_hex
                        .get(i..i + 2)
                        .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                })
                .collect();
            if publisher_hex.len() != 64 || publisher.as_slice() != trusted_manifest_key {
                continue;
            }
            let Ok(signature_raw) =
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, signature_b64)
            else {
                continue;
            };
            let Ok(signature) = ed25519_dalek::Signature::from_slice(&signature_raw) else {
                continue;
            };
            let Ok(publisher_key_bytes) = <[u8; 32]>::try_from(publisher.as_slice()) else {
                continue;
            };
            let Ok(publisher_key) = ed25519_dalek::VerifyingKey::from_bytes(&publisher_key_bytes)
            else {
                continue;
            };
            let mut signed = b"IAOGPT_EDGE_SHARD_MANIFEST_V1\0".to_vec();
            signed.extend_from_slice(&canonical);
            if ed25519_dalek::Verifier::verify(&publisher_key, &signed, &signature).is_err() {
                continue;
            }
            let Some(shards) = manifest.get("shards").and_then(|v| v.as_array()) else {
                continue;
            };
            for (index, shard) in shards.iter().enumerate() {
                if shard.get("index").and_then(|v| v.as_u64()) != Some(index as u64) {
                    continue;
                }
                let Ok((hash, bytes)) = self.get_metadata(manifest_id, index as u32) else {
                    continue;
                };
                if self.get(manifest_id, index as u32, &hash, bytes).is_ok() {
                    verified.push((manifest_id.to_owned(), index as u32));
                }
            }
        }
        verified.sort();
        Ok(verified)
    }

    pub fn get_metadata(&self, manifest_id: &str, index: u32) -> Result<(String, u64), StoreError> {
        if !valid_hex(manifest_id) {
            return Err(StoreError::Invalid);
        }
        let path = self.root.join(format!("{manifest_id}.manifest.json"));
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(path).map_err(|_| StoreError::Io)?)
                .map_err(|_| StoreError::Invalid)?;
        let entry = manifest
            .get("shards")
            .and_then(|v| v.as_array())
            .and_then(|v| v.get(index as usize))
            .ok_or(StoreError::Invalid)?;
        let hash = entry
            .get("sha256")
            .and_then(|v| v.as_str())
            .ok_or(StoreError::Invalid)?
            .to_owned();
        let bytes = entry
            .get("bytes")
            .and_then(|v| v.as_u64())
            .ok_or(StoreError::Invalid)?;
        Ok((hash, bytes))
    }

    fn used_bytes(&self) -> Result<u64, StoreError> {
        let mut total = 0u64;
        for entry in fs::read_dir(&self.root).map_err(|_| StoreError::Io)? {
            let entry = entry.map_err(|_| StoreError::Io)?;
            if entry.file_type().map_err(|_| StoreError::Io)?.is_file()
                && matches!(
                    entry.path().extension().and_then(|v| v.to_str()),
                    Some("bin") | Some("json")
                )
            {
                total = total.saturating_add(entry.metadata().map_err(|_| StoreError::Io)?.len());
            }
        }
        Ok(total)
    }

    fn path(&self, manifest_id: &str, index: u32) -> PathBuf {
        self.root.join(format!("{manifest_id}-{index}.bin"))
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let temp = path.with_extension("part");
    let result = (|| {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&temp).map_err(|_| StoreError::Io)?;
        file.write_all(bytes).map_err(|_| StoreError::Io)?;
        file.sync_all().map_err(|_| StoreError::Io)?;
        fs::rename(&temp, path).map_err(|_| StoreError::Io)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn valid_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn hex(value: &[u8]) -> String {
    value.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concurrent_writes_cannot_exceed_quota_or_collide_on_temp_files() {
        let dir =
            std::env::temp_dir().join(format!("iao-shard-store-concurrent-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let payload = vec![7u8; 300_000];
        let hash = hex(&Sha256::digest(&payload));
        let workers: Vec<_> = ["a".repeat(64), "b".repeat(64)]
            .into_iter()
            .map(|manifest_id| {
                let dir = dir.clone();
                let payload = payload.clone();
                let hash = hash.clone();
                std::thread::spawn(move || {
                    let store = ShardStore::open(&dir, 500_000).unwrap();
                    store.put(&manifest_id, 0, &hash, payload.len() as u64, &payload)
                })
            })
            .collect();
        let outcomes: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
        let store = ShardStore::open(&dir, 500_000).unwrap();
        assert!(store.used_bytes().unwrap() <= 500_000);
        assert!(!fs::read_dir(&dir).unwrap().any(|entry| {
            entry.unwrap().path().extension().and_then(|v| v.to_str()) == Some("part")
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stores_only_hash_verified_ciphertext_within_consent_quota() {
        let dir = std::env::temp_dir().join(format!("iao-shard-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = ShardStore::open(&dir, 500_000).unwrap();
        let data = b"encrypted opaque bytes";
        let hash = hex(&Sha256::digest(data));
        use base64::{engine::general_purpose::STANDARD, Engine};
        use ed25519_dalek::{Signer, SigningKey};
        let publisher = SigningKey::from_bytes(&[41u8; 32]);
        let public = publisher.verifying_key().to_bytes();
        let public_hex = public
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let unsigned = serde_json::json!({
            "schema":"iaogpt-encrypted-shards","version":1,"model_version":"test-v1",
            "algorithm":"AES-256-GCM","signing_public_key":public_hex,
            "payload_sha256":"a".repeat(64),"payload_bytes":data.len(),"shard_count":1,
            "shards": [{"index":0,"sha256":hash,"bytes":data.len(),"plaintext_bytes":1,"aad":"test"}],
            "remote_code_execution":false,"private_data_access":false
        });
        let canonical = serde_json::to_vec(&unsigned).unwrap();
        let mut signed = b"IAOGPT_EDGE_SHARD_MANIFEST_V1\0".to_vec();
        signed.extend_from_slice(&canonical);
        let mut manifest_value = unsigned;
        manifest_value["signature"] =
            serde_json::Value::String(STANDARD.encode(publisher.sign(&signed).to_bytes()));
        let manifest_json = manifest_value.to_string();
        let manifest = hex(&Sha256::digest(&canonical));
        store.put_manifest(&manifest, &manifest_json).unwrap();
        store
            .put(
                &manifest,
                0,
                &hex(&Sha256::digest(data)),
                data.len() as u64,
                data,
            )
            .unwrap();
        assert_eq!(
            store
                .get(&manifest, 0, &hex(&Sha256::digest(data)), data.len() as u64)
                .unwrap(),
            data
        );
        let reopened = ShardStore::open(&dir, 500_000).unwrap();
        assert_eq!(
            reopened.verified_shards(&public).unwrap(),
            vec![(manifest.clone(), 0)]
        );
        let mut tampered = manifest_value;
        tampered["remote_code_execution"] = serde_json::Value::Bool(true);
        reopened
            .put_manifest(&manifest, &tampered.to_string())
            .unwrap();
        assert!(reopened.verified_shards(&public).unwrap().is_empty());
        assert!(matches!(
            store.put(&manifest, 1, &"b".repeat(64), 100, data),
            Err(StoreError::Invalid)
        ));
        #[cfg(not(feature = "server-node"))]
        assert!(matches!(
            ShardStore::open(&dir, MAX_DEVICE_STORAGE_BYTES.saturating_add(1)),
            Err(StoreError::Quota)
        ));
        #[cfg(feature = "server-node")]
        assert!(ShardStore::open(&dir, MAX_DEVICE_STORAGE_BYTES).is_ok());
        let _ = fs::remove_dir_all(dir);
    }
}

#[cfg(all(test, feature = "server-node"))]
mod standalone_server_quota_tests {
    use super::ShardStore;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn server_node_accepts_a_gigabyte_operator_quota_without_allocating_it() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("iao-server-quota-{nonce}"));
        let store = ShardStore::open(&path, 1_073_741_824);
        assert!(store.is_ok());
        fs::remove_dir_all(path).unwrap();
    }
}
