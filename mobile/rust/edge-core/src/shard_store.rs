use sha2::{Digest, Sha256};
use std::{fs, io::{self, Write}, path::{Path, PathBuf}};

pub const MAX_DEVICE_STORAGE_BYTES: u64 = 500_000;

#[derive(Debug)]
pub enum StoreError { Disabled, Quota, Invalid, Io }

pub struct ShardStore { root: PathBuf, offered_bytes: u64 }

impl ShardStore {
    pub fn open(root: impl AsRef<Path>, offered_bytes: u64) -> Result<Self, StoreError> {
        if offered_bytes == 0 { return Err(StoreError::Disabled); }
        if offered_bytes > MAX_DEVICE_STORAGE_BYTES { return Err(StoreError::Quota); }
        fs::create_dir_all(root.as_ref()).map_err(|_| StoreError::Io)?;
        Ok(Self { root: root.as_ref().to_path_buf(), offered_bytes })
    }

    pub fn put(&self, manifest_id: &str, index: u32, expected_hash: &str, expected_bytes: u64, ciphertext: &[u8]) -> Result<(), StoreError> {
        if !valid_hex(manifest_id) || !valid_hex(expected_hash) || ciphertext.is_empty()
            || ciphertext.len() as u64 != expected_bytes || ciphertext.len() as u64 > self.offered_bytes
            || hex(&Sha256::digest(ciphertext)) != expected_hash { return Err(StoreError::Invalid); }
        let used = self.used_bytes()?;
        let path = self.path(manifest_id, index);
        let old = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if used.saturating_sub(old).saturating_add(ciphertext.len() as u64) > self.offered_bytes {
            return Err(StoreError::Quota);
        }
        let temp = path.with_extension("part");
        let mut file = fs::File::create(&temp).map_err(|_| StoreError::Io)?;
        file.write_all(ciphertext).map_err(|_| StoreError::Io)?;
        file.sync_all().map_err(|_| StoreError::Io)?;
        fs::rename(&temp, &path).map_err(|_| StoreError::Io)?;
        Ok(())
    }

    pub fn get(&self, manifest_id: &str, index: u32, expected_hash: &str, expected_bytes: u64) -> Result<Vec<u8>, StoreError> {
        if !valid_hex(manifest_id) || !valid_hex(expected_hash) { return Err(StoreError::Invalid); }
        let bytes = fs::read(self.path(manifest_id, index)).map_err(|_| StoreError::Io)?;
        if bytes.len() as u64 != expected_bytes || hex(&Sha256::digest(&bytes)) != expected_hash {
            return Err(StoreError::Invalid);
        }
        Ok(bytes)
    }

    fn used_bytes(&self) -> Result<u64, StoreError> {
        let mut total = 0u64;
        for entry in fs::read_dir(&self.root).map_err(|_| StoreError::Io)? {
            let entry = entry.map_err(|_| StoreError::Io)?;
            if entry.file_type().map_err(|_| StoreError::Io)?.is_file()
                && entry.path().extension().and_then(|v| v.to_str()) == Some("bin") {
                total = total.saturating_add(entry.metadata().map_err(|_| StoreError::Io)?.len());
            }
        }
        Ok(total)
    }

    fn path(&self, manifest_id: &str, index: u32) -> PathBuf {
        self.root.join(format!("{manifest_id}-{index}.bin"))
    }
}

fn valid_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn hex(value: &[u8]) -> String { value.iter().map(|b| format!("{b:02x}")).collect() }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stores_only_hash_verified_ciphertext_within_consent_quota() {
        let dir = std::env::temp_dir().join(format!("iao-shard-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = ShardStore::open(&dir, 500_000).unwrap();
        let data = b"encrypted opaque bytes";
        let hash = hex(&Sha256::digest(data));
        let manifest = "a".repeat(64);
        store.put(&manifest, 0, &hash, data.len() as u64, data).unwrap();
        assert_eq!(store.get(&manifest, 0, &hash, data.len() as u64).unwrap(), data);
        assert!(matches!(store.put(&manifest, 1, &"b".repeat(64), 100, data), Err(StoreError::Invalid)));
        assert!(matches!(ShardStore::open(&dir, 500_001), Err(StoreError::Quota)));
        let _ = fs::remove_dir_all(dir);
    }
}
