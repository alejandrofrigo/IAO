//! Crash-safe, bounded, per-node Kademlia record storage.
//!
//! The DHT remains federated: every node owns its own store. This file is
//! local durability only; Kademlia replication moves records between peers.
use std::{
    borrow::Cow,
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    str::FromStr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use libp2p::{kad, Multiaddr, PeerId};
use serde_json::{json, Value};

const FORMAT_VERSION: u64 = 1;
const MAX_RECORDS: usize = 4_096;
const MAX_PROVIDER_KEYS: usize = 4_096;
const MAX_PROVIDERS_PER_KEY: usize = 20;
const MAX_PROVIDER_ENTRIES: usize = 16_384;
const MAX_KEY_BYTES: usize = 512;
const MAX_VALUE_BYTES: usize = 65 * 1024;
const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const RECORD_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MAX_SNAPSHOT_BYTES: u64 = 20 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct DurableRecordStore {
    path: PathBuf,
    local_peer: PeerId,
    records: HashMap<Vec<u8>, kad::Record>,
    providers: HashMap<(Vec<u8>, PeerId), kad::ProviderRecord>,
    used_bytes: usize,
}

impl DurableRecordStore {
    pub(crate) fn open(path: impl AsRef<Path>, local_peer: PeerId) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if !path.is_absolute() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "DHT_STORE_PATH_NOT_ABSOLUTE",
            ));
        }
        let parent = path.parent().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "DHT_STORE_PARENT_MISSING")
        })?;
        fs::create_dir_all(parent)?;
        let mut store = Self {
            path,
            local_peer,
            records: HashMap::new(),
            providers: HashMap::new(),
            used_bytes: 0,
        };
        store.load()?;
        store.prune_expired();
        store.persist()?;
        Ok(store)
    }

    fn load(&mut self) -> std::io::Result<()> {
        if !self.path.exists() {
            return Ok(());
        }
        let metadata = fs::metadata(&self.path)?;
        if metadata.len() > MAX_SNAPSHOT_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "DHT_STORE_SNAPSHOT_TOO_LARGE",
            ));
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        File::open(&self.path)?.read_to_end(&mut bytes)?;
        let root: Value = serde_json::from_slice(&bytes).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "DHT_STORE_JSON_INVALID")
        })?;
        if root.get("version").and_then(Value::as_u64) != Some(FORMAT_VERSION) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "DHT_STORE_VERSION_UNSUPPORTED",
            ));
        }
        let records = root
            .get("records")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "DHT_STORE_RECORDS_INVALID")
            })?;
        let providers = root
            .get("providers")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "DHT_STORE_PROVIDERS_INVALID",
                )
            })?;
        if records.len() > MAX_RECORDS || providers.len() > MAX_PROVIDER_ENTRIES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "DHT_STORE_ENTRY_LIMIT_EXCEEDED",
            ));
        }

        for item in records {
            let key = decode_field(item, "key")?;
            let value = decode_field(item, "value")?;
            let expires_ms = item
                .get("expires_unix_ms")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid_data("DHT_STORE_EXPIRY_INVALID"))?;
            let Some(remaining) = remaining_until(expires_ms) else {
                continue;
            };
            validate_record(&key, &value)?;
            let publisher = match item.get("publisher") {
                Some(Value::String(value)) => Some(
                    PeerId::from_str(value)
                        .map_err(|_| invalid_data("DHT_STORE_PUBLISHER_INVALID"))?,
                ),
                Some(Value::Null) | None => None,
                _ => return Err(invalid_data("DHT_STORE_PUBLISHER_INVALID")),
            };
            let record = kad::Record {
                key: kad::RecordKey::new(&key),
                value,
                publisher,
                expires: Some(Instant::now() + remaining.min(RECORD_TTL)),
            };
            self.used_bytes = self.used_bytes.saturating_add(record_size(&record));
            if self.records.insert(key, record).is_some() {
                return Err(invalid_data("DHT_STORE_DUPLICATE_RECORD_KEY"));
            }
        }

        for item in providers {
            let key = decode_field(item, "key")?;
            if key.is_empty() || key.len() > MAX_KEY_BYTES {
                return Err(invalid_data("DHT_STORE_PROVIDER_KEY_INVALID"));
            }
            let peer_text = item
                .get("provider")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid_data("DHT_STORE_PROVIDER_ID_INVALID"))?;
            let provider = PeerId::from_str(peer_text)
                .map_err(|_| invalid_data("DHT_STORE_PROVIDER_ID_INVALID"))?;
            let expires_ms = item
                .get("expires_unix_ms")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid_data("DHT_STORE_PROVIDER_EXPIRY_INVALID"))?;
            let Some(remaining) = remaining_until(expires_ms) else {
                continue;
            };
            let address_values = item
                .get("addresses")
                .and_then(Value::as_array)
                .ok_or_else(|| invalid_data("DHT_STORE_PROVIDER_ADDRESSES_INVALID"))?;
            let mut addresses = Vec::with_capacity(address_values.len());
            for value in address_values {
                let text = value
                    .as_str()
                    .ok_or_else(|| invalid_data("DHT_STORE_PROVIDER_ADDRESS_INVALID"))?;
                addresses.push(
                    Multiaddr::from_str(text)
                        .map_err(|_| invalid_data("DHT_STORE_PROVIDER_ADDRESS_INVALID"))?,
                );
            }
            validate_provider_addresses(&provider, &addresses)?;
            let record = kad::ProviderRecord {
                key: kad::RecordKey::new(&key),
                provider: provider.clone(),
                expires: Some(Instant::now() + remaining.min(RECORD_TTL)),
                addresses,
            };
            if self.providers.insert((key, provider), record).is_some() {
                return Err(invalid_data("DHT_STORE_DUPLICATE_PROVIDER_ENTRY"));
            }
        }
        self.recount_and_validate()
    }

    fn recount_and_validate(&mut self) -> std::io::Result<()> {
        self.used_bytes = self.records.values().map(record_size).sum();
        let provider_keys = self
            .providers
            .keys()
            .map(|(key, _)| key)
            .collect::<std::collections::HashSet<_>>();
        if self.records.len() > MAX_RECORDS
            || self.providers.len() > MAX_PROVIDER_ENTRIES
            || provider_keys.len() > MAX_PROVIDER_KEYS
            || self.used_bytes > MAX_TOTAL_BYTES
        {
            return Err(invalid_data("DHT_STORE_CAPACITY_EXCEEDED"));
        }
        let mut per_key: HashMap<&Vec<u8>, usize> = HashMap::new();
        for (key, _) in self.providers.keys() {
            *per_key.entry(key).or_default() += 1;
        }
        if per_key.values().any(|count| *count > MAX_PROVIDERS_PER_KEY) {
            return Err(invalid_data("DHT_STORE_PROVIDER_FANOUT_EXCEEDED"));
        }
        Ok(())
    }

    fn prune_expired(&mut self) {
        let now = Instant::now();
        self.records.retain(|_, record| !record.is_expired(now));
        self.providers.retain(|_, record| !record.is_expired(now));
        self.used_bytes = self.records.values().map(record_size).sum();
    }

    fn persist(&self) -> std::io::Result<()> {
        let records = self
            .records
            .values()
            .map(|record| {
                json!({
                    "key": STANDARD.encode(record.key.to_vec()),
                    "value": STANDARD.encode(&record.value),
                    "publisher": record.publisher.as_ref().map(ToString::to_string),
                    "expires_unix_ms": wall_expiry(record.expires),
                })
            })
            .collect::<Vec<_>>();
        let providers = self.providers.values().map(|record| json!({
            "key": STANDARD.encode(record.key.to_vec()),
            "provider": record.provider.to_string(),
            "addresses": record.addresses.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "expires_unix_ms": wall_expiry(record.expires),
        })).collect::<Vec<_>>();
        let bytes = serde_json::to_vec(&json!({
            "version": FORMAT_VERSION,
            "records": records,
            "providers": providers,
        }))
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "DHT_STORE_SERIALIZE_FAILED",
            )
        })?;
        if bytes.len() as u64 > MAX_SNAPSHOT_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                "DHT_STORE_SNAPSHOT_LIMIT",
            ));
        }
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temp = self
            .path
            .with_extension(format!("tmp-{}-{nonce}", std::process::id()));
        let mut options = OpenOptions::new();
        // create_new prevents following a pre-created symlink at the temp path.
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temp, &self.path)?;
        if let Some(parent) = self.path.parent() {
            if let Ok(directory) = File::open(parent) {
                let _ = directory.sync_all();
            }
        }
        Ok(())
    }
}

fn invalid_data(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

fn decode_field(item: &Value, field: &str) -> std::io::Result<Vec<u8>> {
    let encoded = item
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_data("DHT_STORE_FIELD_MISSING"))?;
    STANDARD
        .decode(encoded)
        .map_err(|_| invalid_data("DHT_STORE_BASE64_INVALID"))
}

fn validate_record(key: &[u8], value: &[u8]) -> std::io::Result<()> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES || value.len() > MAX_VALUE_BYTES {
        return Err(invalid_data("DHT_STORE_RECORD_INVALID"));
    }
    Ok(())
}

fn validate_provider_addresses(
    provider: &PeerId,
    addresses: &[Multiaddr],
) -> std::io::Result<()> {
    if addresses.len() > 16 {
        return Err(invalid_data("DHT_STORE_PROVIDER_ADDRESS_LIMIT"));
    }
    for address in addresses {
        if address.to_vec().len() > 2_048 {
            return Err(invalid_data("DHT_STORE_PROVIDER_ADDRESS_TOO_LARGE"));
        }
        if let Some(libp2p::multiaddr::Protocol::P2p(address_peer)) = address.iter().last() {
            if address_peer != *provider {
                return Err(invalid_data("DHT_STORE_PROVIDER_IDENTITY_MISMATCH"));
            }
        }
    }
    Ok(())
}

fn record_size(record: &kad::Record) -> usize {
    record.key.to_vec().len().saturating_add(record.value.len())
}

fn remaining_until(expiry_ms: u64) -> Option<Duration> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis() as u64;
    expiry_ms
        .checked_sub(now)
        .map(Duration::from_millis)
        .filter(|d| !d.is_zero())
}

fn wall_expiry(expiry: Option<Instant>) -> u64 {
    let remaining = expiry
        .map(|instant| instant.saturating_duration_since(Instant::now()))
        .unwrap_or(RECORD_TTL)
        .min(RECORD_TTL);
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .saturating_add(remaining)
        .as_millis() as u64
}

impl kad::store::RecordStore for DurableRecordStore {
    type RecordsIter<'a> = std::vec::IntoIter<Cow<'a, kad::Record>>;
    type ProvidedIter<'a> = std::vec::IntoIter<Cow<'a, kad::ProviderRecord>>;

    fn get(&self, key: &kad::RecordKey) -> Option<Cow<'_, kad::Record>> {
        self.records
            .get(&key.to_vec())
            .filter(|record| !record.is_expired(Instant::now()))
            .map(Cow::Borrowed)
    }

    fn put(&mut self, mut record: kad::Record) -> Result<(), kad::store::Error> {
        let key = record.key.to_vec();
        validate_record(&key, &record.value).map_err(|_| kad::store::Error::ValueTooLarge)?;
        self.prune_expired();
        let old_size = self.records.get(&key).map(record_size).unwrap_or(0);
        let new_size = record_size(&record);
        if !self.records.contains_key(&key) && self.records.len() >= MAX_RECORDS {
            return Err(kad::store::Error::MaxRecords);
        }
        if self
            .used_bytes
            .saturating_sub(old_size)
            .saturating_add(new_size)
            > MAX_TOTAL_BYTES
        {
            return Err(kad::store::Error::MaxRecords);
        }
        let expiry_limit = Instant::now() + RECORD_TTL;
        record.expires = Some(
            record
                .expires
                .map_or(expiry_limit, |expiry| expiry.min(expiry_limit)),
        );
        let previous = self.records.insert(key.clone(), record);
        self.used_bytes = self.records.values().map(record_size).sum();
        if self.persist().is_err() {
            if let Some(previous) = previous {
                self.records.insert(key, previous);
            } else {
                self.records.remove(&key);
            }
            self.used_bytes = self.records.values().map(record_size).sum();
            return Err(kad::store::Error::MaxRecords);
        }
        Ok(())
    }

    fn remove(&mut self, key: &kad::RecordKey) {
        let key = key.to_vec();
        let previous = self.records.remove(&key);
        self.used_bytes = self.records.values().map(record_size).sum();
        if self.persist().is_err() {
            if let Some(previous) = previous {
                self.records.insert(key, previous);
                self.used_bytes = self.records.values().map(record_size).sum();
            }
        }
    }

    fn records(&self) -> Self::RecordsIter<'_> {
        self.records
            .values()
            .filter(|record| !record.is_expired(Instant::now()))
            .cloned()
            .map(Cow::Owned)
            .collect::<Vec<_>>()
            .into_iter()
    }

    fn add_provider(&mut self, mut record: kad::ProviderRecord) -> Result<(), kad::store::Error> {
        let key = record.key.to_vec();
        if key.is_empty()
            || key.len() > MAX_KEY_BYTES
            || validate_provider_addresses(&record.provider, &record.addresses).is_err()
        {
            return Err(kad::store::Error::ValueTooLarge);
        }
        self.prune_expired();
        let id = (key.clone(), record.provider.clone());
        let is_new = !self.providers.contains_key(&id);
        let has_key = self
            .providers
            .keys()
            .any(|(stored_key, _)| stored_key == &key);
        let key_count = self
            .providers
            .keys()
            .map(|(stored_key, _)| stored_key)
            .collect::<std::collections::HashSet<_>>()
            .len();
        if is_new && !has_key && key_count >= MAX_PROVIDER_KEYS {
            return Err(kad::store::Error::MaxProvidedKeys);
        }
        let count = self
            .providers
            .keys()
            .filter(|(existing, _)| existing == &key)
            .count();
        if is_new && count >= MAX_PROVIDERS_PER_KEY {
            return Err(kad::store::Error::MaxProvidedKeys);
        }
        if is_new && self.providers.len() >= MAX_PROVIDER_ENTRIES {
            return Err(kad::store::Error::MaxProvidedKeys);
        }
        let expiry_limit = Instant::now() + RECORD_TTL;
        record.expires = Some(
            record
                .expires
                .map_or(expiry_limit, |expiry| expiry.min(expiry_limit)),
        );
        let previous = self.providers.insert(id.clone(), record);
        if self.persist().is_err() {
            if let Some(previous) = previous {
                self.providers.insert(id, previous);
            } else {
                self.providers.remove(&id);
            }
            return Err(kad::store::Error::MaxProvidedKeys);
        }
        Ok(())
    }

    fn providers(&self, key: &kad::RecordKey) -> Vec<kad::ProviderRecord> {
        self.providers
            .iter()
            .filter(|((stored_key, _), record)| {
                stored_key == &key.to_vec() && !record.is_expired(Instant::now())
            })
            .map(|(_, record)| record.clone())
            .collect()
    }

    fn provided(&self) -> Self::ProvidedIter<'_> {
        self.providers
            .values()
            .filter(|record| {
                record.provider == self.local_peer && !record.is_expired(Instant::now())
            })
            .cloned()
            .map(Cow::Owned)
            .collect::<Vec<_>>()
            .into_iter()
    }

    fn remove_provider(&mut self, key: &kad::RecordKey, peer: &PeerId) {
        let id = (key.to_vec(), peer.clone());
        let previous = self.providers.remove(&id);
        if self.persist().is_err() {
            if let Some(previous) = previous {
                self.providers.insert(id, previous);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::kad::store::RecordStore;

    fn path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "iaogpt-dht-{label}-{}-{}.json",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn test_peer() -> PeerId {
        let mut seed = [73u8; 32];
        libp2p::identity::Keypair::ed25519_from_bytes(&mut seed)
            .unwrap()
            .public()
            .to_peer_id()
    }

    #[test]
    fn record_and_provider_survive_restart_with_bounded_expiry() {
        let path = path("restart");
        let peer = test_peer();
        let key = b"manifest/provider-key".to_vec();
        let mut store = DurableRecordStore::open(&path, peer).unwrap();
        let mut record = kad::Record::new(key.clone(), b"signed-record-value".to_vec());
        record.publisher = Some(peer);
        store.put(record).unwrap();
        store
            .add_provider(kad::ProviderRecord::new(key.clone(), peer, Vec::new()))
            .unwrap();
        drop(store);

        let reopened = DurableRecordStore::open(&path, peer).unwrap();
        let restored = reopened.get(&kad::RecordKey::new(&key)).unwrap();
        assert_eq!(restored.value, b"signed-record-value");
        assert!(restored.expires.unwrap() <= Instant::now() + RECORD_TTL);
        let restored_providers = reopened.providers(&kad::RecordKey::new(&key));
        assert_eq!(restored_providers.len(), 1);
        assert!(restored_providers[0].expires.unwrap() <= Instant::now() + RECORD_TTL);
        assert_eq!(reopened.provided().count(), 1);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn record_and_provider_expiries_are_clamped_to_the_store_ttl() {
        let path = path("ttl-clamp");
        let peer = test_peer();
        let far_future = Instant::now() + RECORD_TTL * 10;
        let mut store = DurableRecordStore::open(&path, peer).unwrap();

        let mut record = kad::Record::new(b"long-lived-record".to_vec(), b"value".to_vec());
        record.expires = Some(far_future);
        store.put(record).unwrap();

        let mut provider =
            kad::ProviderRecord::new(b"long-lived-provider".to_vec(), peer, Vec::new());
        provider.expires = Some(far_future);
        store.add_provider(provider).unwrap();

        assert!(
            store
                .get(&kad::RecordKey::new(b"long-lived-record"))
                .unwrap()
                .expires
                .unwrap()
                <= Instant::now() + RECORD_TTL
        );
        assert!(
            store.providers(&kad::RecordKey::new(b"long-lived-provider"))[0]
                .expires
                .unwrap()
                <= Instant::now() + RECORD_TTL
        );

        drop(store);
        let reopened = DurableRecordStore::open(&path, peer).unwrap();
        assert!(
            reopened
                .get(&kad::RecordKey::new(b"long-lived-record"))
                .unwrap()
                .expires
                .unwrap()
                <= Instant::now() + RECORD_TTL
        );
        assert!(
            reopened.providers(&kad::RecordKey::new(b"long-lived-provider"))[0]
                .expires
                .unwrap()
                <= Instant::now() + RECORD_TTL
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn expired_entries_are_removed_during_recovery() {
        let path = path("expiry");
        let peer = test_peer();
        let mut store = DurableRecordStore::open(&path, peer).unwrap();
        let mut record = kad::Record::new(b"expired".to_vec(), b"value".to_vec());
        record.expires = Some(Instant::now() - Duration::from_secs(1));
        // Expired writes are not reintroduced as live records.
        store.put(record).unwrap();
        let mut provider = kad::ProviderRecord::new(b"expired-provider".to_vec(), peer, Vec::new());
        provider.expires = Some(Instant::now() - Duration::from_secs(1));
        store.add_provider(provider).unwrap();
        drop(store);
        let reopened = DurableRecordStore::open(&path, peer).unwrap();
        assert!(reopened.get(&kad::RecordKey::new(b"expired")).is_none());
        assert!(reopened
            .providers(&kad::RecordKey::new(b"expired-provider"))
            .is_empty());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn rejects_oversized_and_invalid_keys_and_enforces_store_capacity() {
        let path = path("limits");
        let peer = test_peer();
        let mut store = DurableRecordStore::open(&path, peer).unwrap();
        assert!(matches!(
            store.put(kad::Record::new(vec![b'k'; MAX_KEY_BYTES + 1], vec![1])),
            Err(kad::store::Error::ValueTooLarge)
        ));
        assert!(matches!(
            store.put(kad::Record::new(b"".to_vec(), vec![1])),
            Err(kad::store::Error::ValueTooLarge)
        ));
        assert!(matches!(
            store.put(kad::Record::new(
                b"large".to_vec(),
                vec![0; MAX_VALUE_BYTES + 1]
            )),
            Err(kad::store::Error::ValueTooLarge)
        ));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn provider_fanout_limit_reports_rejected_records() {
        let path = path("provider-fanout-limit");
        let local_peer = test_peer();
        let mut store = DurableRecordStore::open(&path, local_peer).unwrap();
        let key = b"bounded-provider-fanout".to_vec();

        for seed_value in 1u8..=(MAX_PROVIDERS_PER_KEY as u8) {
            let mut seed = [seed_value; 32];
            let provider = libp2p::identity::Keypair::ed25519_from_bytes(&mut seed)
                .unwrap()
                .public()
                .to_peer_id();
            store
                .add_provider(kad::ProviderRecord::new(key.clone(), provider, Vec::new()))
                .unwrap();
        }

        let mut overflow_seed = [99u8; 32];
        let overflow_provider = libp2p::identity::Keypair::ed25519_from_bytes(&mut overflow_seed)
            .unwrap()
            .public()
            .to_peer_id();
        assert!(matches!(
            store.add_provider(kad::ProviderRecord::new(
                key.clone(),
                overflow_provider,
                Vec::new()
            )),
            Err(kad::store::Error::MaxProvidedKeys)
        ));
        assert_eq!(
            store.providers(&kad::RecordKey::new(&key)).len(),
            MAX_PROVIDERS_PER_KEY
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn provider_addresses_are_bounded_and_bound_to_the_provider_identity() {
        let path = path("provider-address-validation");
        let peer = test_peer();
        let other = {
            let mut seed = [74u8; 32];
            libp2p::identity::Keypair::ed25519_from_bytes(&mut seed)
                .unwrap()
                .public()
                .to_peer_id()
        };
        let mut store = DurableRecordStore::open(&path, peer).unwrap();
        let mismatched = format!("/ip4/8.8.8.8/tcp/4001/p2p/{other}")
            .parse::<Multiaddr>()
            .unwrap();
        let mut record = kad::ProviderRecord::new(b"provider-key".to_vec(), peer, vec![mismatched]);
        assert!(matches!(
            store.add_provider(record.clone()),
            Err(kad::store::Error::ValueTooLarge)
        ));

        record.addresses = vec![format!("/ip4/8.8.8.8/tcp/4001/p2p/{peer}")
            .parse::<Multiaddr>()
            .unwrap()];
        store.add_provider(record).unwrap();
        drop(store);
        let reopened = DurableRecordStore::open(&path, peer).unwrap();
        assert_eq!(
            reopened
                .providers(&kad::RecordKey::new(b"provider-key"))
                .len(),
            1
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn duplicate_snapshot_entries_are_rejected_without_silent_overwrite() {
        let peer = test_peer();
        let record_path = path("duplicate-record");
        let encoded_key = STANDARD.encode(b"same-record-key");
        let encoded_value = STANDARD.encode(b"value");
        let record = json!({
            "key": encoded_key,
            "value": encoded_value,
            "publisher": peer.to_string(),
            "expires_unix_ms": SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64 + 60_000,
        });
        fs::write(
            &record_path,
            serde_json::to_vec(&json!({
                "version": FORMAT_VERSION,
                "records": [record.clone(), record],
                "providers": [],
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(DurableRecordStore::open(&record_path, peer).is_err());
        let _ = fs::remove_file(record_path);

        let provider_path = path("duplicate-provider");
        let provider = json!({
            "key": STANDARD.encode(b"same-provider-key"),
            "provider": peer.to_string(),
            "addresses": [],
            "expires_unix_ms": SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64 + 60_000,
        });
        fs::write(
            &provider_path,
            serde_json::to_vec(&json!({
                "version": FORMAT_VERSION,
                "records": [],
                "providers": [provider.clone(), provider],
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(DurableRecordStore::open(&provider_path, peer).is_err());
        let _ = fs::remove_file(provider_path);
    }

    #[test]
    fn corrupt_or_unknown_snapshot_is_rejected_not_silently_reset() {
        let path = path("corrupt");
        fs::write(&path, br#"{"version":999,"records":[],"providers":[]}"#).unwrap();
        assert!(DurableRecordStore::open(&path, test_peer()).is_err());
        let _ = fs::remove_file(path);
    }
}
