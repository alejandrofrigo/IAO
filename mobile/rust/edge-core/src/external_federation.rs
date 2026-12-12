//! Interoperable signed advertisements for peers that are not IAOGPT nodes.
//! Discovery is public/read-only; resource use is gated by the owner's signed grants.
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use libp2p::{identity, Multiaddr, PeerId};
use serde_json::{json, Value};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::Path,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

const DOMAIN: &[u8] = b"IAOGPT-EXTERNAL-PEER-OFFER-V1\0";
const MAX_TTL: i64 = 7 * 24 * 60 * 60;
const MAX_OFFERS: usize = 512;
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_OFFER_BYTES: usize = 64 * 1024;
const MAX_STORAGE_BYTES: u64 = 500_000;

// Serialize read-modify-write catalog updates within this process. Atomic rename
// protects readers from partial files, but alone does not prevent lost updates.
static EXTERNAL_CATALOG_WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ExternalFederationError {
    #[error("EXTERNAL_OFFER_INVALID")]
    InvalidOffer,
    #[error("EXTERNAL_OFFER_SIGNATURE_INVALID")]
    InvalidSignature,
    #[error("EXTERNAL_CATALOG_PATH_INVALID")]
    InvalidPath,
    #[error("EXTERNAL_CATALOG_IO_FAILED")]
    IoFailed,
    #[error("EXTERNAL_CATALOG_LIMIT_EXCEEDED")]
    LimitExceeded,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0
        || !s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}
fn valid_token(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
}
fn valid_address_for_peer(address: &str, expected_peer: &PeerId) -> bool {
    if let Some(rest) = address.strip_prefix("tor://") {
        let mut parts = rest.split('/');
        let host = parts.next().unwrap_or("");
        let advertised_peer = parts.next().and_then(|value| PeerId::from_str(value).ok());
        return valid_address(address)
            && !host.is_empty()
            && advertised_peer.as_ref() == Some(expected_peer)
            && parts.next().is_none();
    }
    let Ok(multiaddr) = Multiaddr::from_str(address) else {
        return false;
    };
    matches!(
        multiaddr.iter().last(),
        Some(libp2p::multiaddr::Protocol::P2p(address_peer))
            if address_peer == *expected_peer
    )
}

fn valid_address(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("tor://") {
        let mut parts = rest.split('/');
        let host = parts.next().unwrap_or("");
        let label = host.strip_suffix(".onion").unwrap_or("");
        return label.len() == 56
            && label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
            && parts
                .next()
                .map(|peer| valid_token(peer, 128))
                .unwrap_or(false)
            && parts.next().is_none();
    }
    Multiaddr::from_str(s).is_ok()
}

#[uniffi::export]
pub fn create_external_peer_offer(
    identity_seed: Vec<u8>,
    platform: String,
    protocol: String,
    addresses: Vec<String>,
    capabilities: Vec<String>,
    network_grant: bool,
    storage_bytes: u64,
    compute_grant: bool,
    inference_grant: bool,
    created_at: i64,
    expires_at: i64,
    nonce: String,
) -> Result<String, ExternalFederationError> {
    if identity_seed.len() != 32
        || !["windows", "macos", "linux", "android", "unknown"].contains(&platform.as_str())
        || !valid_token(&protocol, 64)
        || addresses.len() > 16
        || addresses.iter().any(|a| !valid_address(a))
        || capabilities.len() > 32
        || capabilities.iter().any(|c| !valid_token(c, 64))
        || storage_bytes > MAX_STORAGE_BYTES
        || (storage_bytes > 0 && !network_grant)
        || created_at <= 0
        || expires_at <= created_at
        || expires_at - created_at > MAX_TTL
        || nonce.len() != 64
        || decode_hex(&nonce).is_none()
    {
        return Err(ExternalFederationError::InvalidOffer);
    }
    let seed: [u8; 32] = identity_seed
        .as_slice()
        .try_into()
        .map_err(|_| ExternalFederationError::InvalidOffer)?;
    let signing = SigningKey::from_bytes(&seed);
    let public = signing.verifying_key().to_bytes();
    let mut protobuf = vec![0x08, 0x01, 0x12, 0x20];
    protobuf.extend_from_slice(&public);
    let peer_id_value = identity::PublicKey::try_decode_protobuf(&protobuf)
        .map_err(|_| ExternalFederationError::InvalidOffer)?
        .to_peer_id();
    if addresses
        .iter()
        .any(|address| !valid_address_for_peer(address, &peer_id_value))
    {
        return Err(ExternalFederationError::InvalidOffer);
    }
    let peer_id = peer_id_value.to_string();
    let mut addresses = addresses;
    addresses.sort();
    addresses.dedup();
    let mut capabilities = capabilities;
    capabilities.sort();
    capabilities.dedup();
    let body = json!({
        "schema":"iaogpt-external-peer-offer",
        "version":1,
        "peer_id":peer_id,
        "public_key":hex(&public),
        "platform":platform,
        "protocol":protocol,
        "addresses":addresses,
        "capabilities":capabilities,
        "grants":{
            "network":network_grant,
            "storage_bytes":storage_bytes,
            "compute":compute_grant,
            "inference":inference_grant,
            "code_execution":false,
            "private_data_access":false
        },
        "created_at":created_at,
        "expires_at":expires_at,
        "nonce":nonce
    });
    let canonical = serde_json::to_vec(&body).map_err(|_| ExternalFederationError::InvalidOffer)?;
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(&canonical);
    let mut offer = body;
    offer["signature"] = Value::String(hex(&signing.sign(&message).to_bytes()));
    serde_json::to_string(&offer).map_err(|_| ExternalFederationError::InvalidOffer)
}

fn verify_offer(value: &mut Value, now: i64) -> bool {
    let signature_hex = {
        let Some(fields) = value.as_object_mut() else {
            return false;
        };
        let Some(signature) = fields
            .remove("signature")
            .and_then(|v| v.as_str().map(str::to_owned))
        else {
            return false;
        };
        if fields.len() != 12 {
            return false;
        }
        signature
    };
    if value.get("schema").and_then(Value::as_str) != Some("iaogpt-external-peer-offer")
        || value.get("version").and_then(Value::as_u64) != Some(1)
    {
        return false;
    }
    let Some(created) = value.get("created_at").and_then(Value::as_i64) else {
        return false;
    };
    let Some(expires) = value.get("expires_at").and_then(Value::as_i64) else {
        return false;
    };
    if now <= 0
        || created <= 0
        || created > now
        || expires <= now
        || expires <= created
        || expires - created > MAX_TTL
    {
        return false;
    }
    let Some(platform) = value.get("platform").and_then(Value::as_str) else {
        return false;
    };
    if !["windows", "macos", "linux", "android", "unknown"].contains(&platform) {
        return false;
    }
    let Some(protocol) = value.get("protocol").and_then(Value::as_str) else {
        return false;
    };
    if !valid_token(protocol, 64) {
        return false;
    }
    let Some(addresses) = value.get("addresses").and_then(Value::as_array) else {
        return false;
    };
    if addresses.len() > 16
        || addresses
            .iter()
            .any(|a| a.as_str().map(|s| !valid_address(s)).unwrap_or(true))
    {
        return false;
    }
    let Some(capabilities) = value.get("capabilities").and_then(Value::as_array) else {
        return false;
    };
    if capabilities.len() > 32
        || capabilities
            .iter()
            .any(|c| c.as_str().map(|s| !valid_token(s, 64)).unwrap_or(true))
    {
        return false;
    }
    let Some(grants) = value.get("grants").and_then(Value::as_object) else {
        return false;
    };
    if grants.len() != 6
        || grants.get("network").and_then(Value::as_bool).is_none()
        || grants.get("compute").and_then(Value::as_bool).is_none()
        || grants.get("inference").and_then(Value::as_bool).is_none()
        || grants.get("code_execution").and_then(Value::as_bool) != Some(false)
        || grants.get("private_data_access").and_then(Value::as_bool) != Some(false)
    {
        return false;
    }
    let Some(storage) = grants.get("storage_bytes").and_then(Value::as_u64) else {
        return false;
    };
    if storage > MAX_STORAGE_BYTES
        || (storage > 0 && grants.get("network").and_then(Value::as_bool) != Some(true))
    {
        return false;
    }
    let Some(nonce) = value.get("nonce").and_then(Value::as_str) else {
        return false;
    };
    if nonce.len() != 64 || decode_hex(nonce).is_none() {
        return false;
    }
    let Some(peer_text) = value.get("peer_id").and_then(Value::as_str) else {
        return false;
    };
    let Ok(expected_peer) = PeerId::from_str(peer_text) else {
        return false;
    };
    if addresses.iter().any(|address| {
        address
            .as_str()
            .map(|value| !valid_address_for_peer(value, &expected_peer))
            .unwrap_or(true)
    }) {
        return false;
    }
    let Some(public_hex) = value.get("public_key").and_then(Value::as_str) else {
        return false;
    };
    let Some(public_bytes) = decode_hex(public_hex) else {
        return false;
    };
    let Ok(public_array) = <[u8; 32]>::try_from(public_bytes.as_slice()) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&public_array) else {
        return false;
    };
    let Some(signature_bytes) = decode_hex(&signature_hex) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&signature_bytes) else {
        return false;
    };
    let mut protobuf = vec![0x08, 0x01, 0x12, 0x20];
    protobuf.extend_from_slice(&public_array);
    let Ok(public_key) = identity::PublicKey::try_decode_protobuf(&protobuf) else {
        return false;
    };
    if value.get("peer_id").and_then(Value::as_str)
        != Some(public_key.to_peer_id().to_string().as_str())
    {
        return false;
    }
    let Ok(canonical) = serde_json::to_vec(value) else {
        return false;
    };
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(&canonical);
    let verified = key.verify(&message, &signature).is_ok();
    if let Some(fields) = value.as_object_mut() {
        fields.insert("signature".into(), Value::String(signature_hex));
    }
    verified
}

/// Verifies an externally published offer. A valid signature proves key ownership,
/// not that the peer is reachable or that its advertised service works.
#[uniffi::export]
pub fn verify_external_peer_offer(offer_json: String, now: i64) -> bool {
    if offer_json.len() > MAX_OFFER_BYTES {
        return false;
    }
    let Ok(mut offer) = serde_json::from_str::<Value>(&offer_json) else {
        return false;
    };
    verify_offer(&mut offer, now)
}

/// Extract globally routable libp2p dial addresses only after verifying the signed offer.
/// Tor URIs remain advertisements until a native Tor transport is integrated.
pub(crate) fn verified_external_peer_addresses(
    offer_json: &str,
    now: i64,
) -> Result<Vec<String>, ExternalFederationError> {
    if offer_json.len() > MAX_OFFER_BYTES {
        return Err(ExternalFederationError::InvalidOffer);
    }
    let mut offer: Value =
        serde_json::from_str(offer_json).map_err(|_| ExternalFederationError::InvalidOffer)?;
    if !verify_offer(&mut offer, now) {
        return Err(ExternalFederationError::InvalidSignature);
    }
    let addresses = offer
        .get("addresses")
        .and_then(Value::as_array)
        .ok_or(ExternalFederationError::InvalidOffer)?;
    let dialable = addresses
        .iter()
        .filter_map(Value::as_str)
        .filter(|address| !address.starts_with("tor://"))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if dialable.is_empty() {
        return Err(ExternalFederationError::InvalidOffer);
    }
    Ok(dialable)
}

/// Durable local cache of public external advertisements; it grants no resource access.
#[uniffi::export]
pub fn cache_external_peer_offer(
    path: String,
    offer_json: String,
    now: i64,
) -> Result<u32, ExternalFederationError> {
    if offer_json.len() > MAX_OFFER_BYTES || !Path::new(&path).is_absolute() {
        return Err(ExternalFederationError::InvalidPath);
    }
    let mut offer: Value =
        serde_json::from_str(&offer_json).map_err(|_| ExternalFederationError::InvalidOffer)?;
    if !verify_offer(&mut offer, now) {
        return Err(ExternalFederationError::InvalidSignature);
    }
    let peer_id = offer
        .get("peer_id")
        .and_then(Value::as_str)
        .ok_or(ExternalFederationError::InvalidOffer)?
        .to_owned();
    let _catalog_guard = EXTERNAL_CATALOG_WRITE_LOCK
        .lock()
        .map_err(|_| ExternalFederationError::IoFailed)?;
    let path = Path::new(&path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|_| ExternalFederationError::IoFailed)?;
    }
    let mut offers: Vec<Value> = if path.exists() {
        let meta = fs::metadata(path).map_err(|_| ExternalFederationError::IoFailed)?;
        if meta.len() > MAX_FILE_BYTES {
            return Err(ExternalFederationError::LimitExceeded);
        }
        let mut bytes = Vec::new();
        fs::File::open(path)
            .and_then(|mut f| f.read_to_end(&mut bytes))
            .map_err(|_| ExternalFederationError::IoFailed)?;
        serde_json::from_slice(&bytes).map_err(|_| ExternalFederationError::IoFailed)?
    } else {
        Vec::new()
    };
    if offers.len() > MAX_OFFERS {
        return Err(ExternalFederationError::LimitExceeded);
    }
    offers.retain(|existing| {
        existing.get("peer_id").and_then(Value::as_str) != Some(peer_id.as_str())
    });
    offers.push(offer);
    if offers.len() > MAX_OFFERS {
        return Err(ExternalFederationError::LimitExceeded);
    }
    let bytes = serde_json::to_vec(&offers).map_err(|_| ExternalFederationError::IoFailed)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(ExternalFederationError::LimitExceeded);
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp = path.with_extension(format!("tmp-{}-{nonce}", std::process::id()));
    let mut options = OpenOptions::new();
    // create_new prevents following a pre-created symlink at the temp path.
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temp)
        .map_err(|_| ExternalFederationError::IoFailed)?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| ExternalFederationError::IoFailed)?;
    fs::rename(&temp, path).map_err(|_| ExternalFederationError::IoFailed)?;
    // Make the directory entry durable where the platform supports directory fsync.
    if let Some(parent) = path.parent() {
        if let Ok(directory) = fs::File::open(parent) {
            let _ = directory.sync_all();
        }
    }
    Ok(offers.len() as u32)
}

#[uniffi::export]
pub fn list_external_peer_offers(
    path: String,
    now: i64,
) -> Result<Vec<String>, ExternalFederationError> {
    if !Path::new(&path).is_absolute() {
        return Err(ExternalFederationError::InvalidPath);
    }
    let path = Path::new(&path);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let meta = fs::metadata(path).map_err(|_| ExternalFederationError::IoFailed)?;
    if meta.len() > MAX_FILE_BYTES {
        return Err(ExternalFederationError::LimitExceeded);
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|mut f| f.read_to_end(&mut bytes))
        .map_err(|_| ExternalFederationError::IoFailed)?;
    let offers: Vec<Value> =
        serde_json::from_slice(&bytes).map_err(|_| ExternalFederationError::IoFailed)?;
    let mut valid = Vec::new();
    for mut offer in offers {
        if verify_offer(&mut offer, now) {
            valid.push(
                serde_json::to_string(&offer).map_err(|_| ExternalFederationError::IoFailed)?,
            );
        }
    }
    Ok(valid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer_for(seed_byte: u8, nonce_byte: u8) -> String {
        let mut seed = vec![seed_byte; 32];
        let keypair = identity::Keypair::ed25519_from_bytes(&mut seed).unwrap();
        let peer = keypair.public().to_peer_id();
        create_external_peer_offer(
            vec![seed_byte; 32],
            "linux".into(),
            "libp2p/0.56".into(),
            vec![format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}")],
            vec!["knowledge.search".into()],
            true,
            0,
            false,
            false,
            100,
            200,
            format!("{:02x}", nonce_byte).repeat(32),
        )
        .unwrap()
    }

    fn offer() -> String {
        offer_for(23, 0xab)
    }

    #[test]
    fn verified_offer_exposes_only_libp2p_dial_addresses() {
        let signed = offer();
        let addresses = verified_external_peer_addresses(&signed, 150).unwrap();
        assert_eq!(addresses.len(), 1);
        assert!(addresses[0].starts_with("/ip4/127.0.0.1/tcp/4001/p2p/"));
        assert!(verified_external_peer_addresses(&signed, 201).is_err());
    }

    #[test]
    fn tor_offer_address_is_bound_to_the_signing_peer_id() {
        let mut seed = vec![23; 32];
        let peer = identity::Keypair::ed25519_from_bytes(&mut seed)
            .unwrap()
            .public()
            .to_peer_id();
        let address = format!("tor://{}.onion/{peer}", "a".repeat(56));
        let signed = create_external_peer_offer(
            vec![23; 32],
            "linux".into(),
            "libp2p/0.56".into(),
            vec![address],
            vec!["knowledge.search".into()],
            true,
            0,
            false,
            false,
            100,
            200,
            "ef".repeat(32),
        )
        .unwrap();
        assert!(verify_external_peer_offer(signed, 150));
    }

    #[test]
    fn rejects_tor_address_bound_to_a_different_peer_id() {
        let mut seed = vec![23; 32];
        let signing_peer = identity::Keypair::ed25519_from_bytes(&mut seed)
            .unwrap()
            .public()
            .to_peer_id();
        let mut other_seed = vec![24; 32];
        let other_peer = identity::Keypair::ed25519_from_bytes(&mut other_seed)
            .unwrap()
            .public()
            .to_peer_id();
        let address = format!("tor://{}.onion/{other_peer}", "b".repeat(56));
        assert_ne!(signing_peer, other_peer);
        assert_eq!(
            create_external_peer_offer(
                vec![23; 32],
                "linux".into(),
                "libp2p/0.56".into(),
                vec![address],
                vec!["knowledge.search".into()],
                true,
                0,
                false,
                false,
                100,
                200,
                "cd".repeat(32),
            )
            .unwrap_err()
            .to_string(),
            "EXTERNAL_OFFER_INVALID"
        );
    }

    #[test]
    fn signed_offer_verifies_and_expires() {
        let signed = offer();
        assert!(verify_external_peer_offer(signed.clone(), 150));
        assert!(!verify_external_peer_offer(signed, 200));
    }

    #[test]
    fn rejects_tampering_and_ungranted_execution() {
        let mut value: Value = serde_json::from_str(&offer()).unwrap();
        value["platform"] = Value::String("windows".into());
        assert!(!verify_external_peer_offer(value.to_string(), 150));
        let mut value: Value = serde_json::from_str(&offer()).unwrap();
        value["grants"]["code_execution"] = Value::Bool(true);
        assert!(!verify_external_peer_offer(value.to_string(), 150));
    }

    #[test]
    fn catalog_persists_and_replaces_by_peer_identity() {
        let path =
            std::env::temp_dir().join(format!("iao-external-catalog-{}.json", std::process::id()));
        let _ = fs::remove_file(&path);
        let signed = offer();
        assert_eq!(
            cache_external_peer_offer(path.to_string_lossy().into(), signed.clone(), 150).unwrap(),
            1
        );
        assert_eq!(
            cache_external_peer_offer(path.to_string_lossy().into(), signed, 150).unwrap(),
            1
        );
        assert_eq!(
            list_external_peer_offers(path.to_string_lossy().into(), 150)
                .unwrap()
                .len(),
            1
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn concurrent_catalog_writers_preserve_distinct_peer_offers() {
        let path = std::env::temp_dir().join(format!(
            "iao-external-catalog-concurrent-{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);
        let path_text = path.to_string_lossy().into_owned();
        let writers = (30u8..38)
            .map(|seed| {
                let path = path_text.clone();
                std::thread::spawn(move || {
                    cache_external_peer_offer(path, offer_for(seed, seed), 150).unwrap();
                })
            })
            .collect::<Vec<_>>();
        for writer in writers {
            writer.join().unwrap();
        }
        let offers = list_external_peer_offers(path_text, 150).unwrap();
        assert_eq!(offers.len(), 8, "no concurrent peer offer may be lost");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn rejects_non_absolute_catalog_path_and_expired_offer() {
        assert!(cache_external_peer_offer("relative.json".into(), offer(), 150).is_err());
        assert!(!verify_external_peer_offer(offer(), 201));
    }
}
