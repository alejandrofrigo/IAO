//! Fire-and-forget liveness payloads carried by signed libp2p Gossipsub.
use std::{
    collections::HashMap,
    fs,
    io::{self, ErrorKind, Write},
    path::Path,
};

pub const PULSE_TOPIC: &str = "iaogpt/network-pulse/1";
pub const PULSE_TTL_SECONDS: u64 = 90;
pub const PULSE_MAX_CLOCK_SKEW_SECONDS: u64 = 30;

/// Persist and advance a per-node sequence before each transmission attempt.
/// A failed/no-peer publish still consumes the sequence, preventing reuse.
pub fn next_sequence(path: &Path) -> io::Result<u64> {
    let previous = match fs::read_to_string(path) {
        Ok(value) => value
            .trim()
            .parse::<u64>()
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "PULSE_SEQUENCE_STATE_CORRUPT"))?,
        Err(error) if error.kind() == ErrorKind::NotFound => 0,
        Err(error) => return Err(error),
    };
    let next = previous
        .checked_add(1)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "PULSE_SEQUENCE_EXHAUSTED"))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension(format!("pulse-tmp-{}", std::process::id()));
    let mut file = fs::File::create(&temp)?;
    writeln!(file, "{next}")?;
    file.sync_all()?;
    fs::rename(&temp, path)?;
    if let Some(parent) = path.parent() {
        if let Ok(directory) = fs::File::open(parent) {
            let _ = directory.sync_all();
        }
    }
    Ok(next)
}

/// Gossipsub signs the complete message with the local libp2p Ed25519 identity.
pub fn encode_payload(peer_id: &str, sequence: u64, timestamp: u64) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schema": "iaogpt-network-pulse",
        "version": 1,
        "peer_id": peer_id,
        "sequence": sequence,
        "timestamp": timestamp,
        "ttl_seconds": PULSE_TTL_SECONDS,
    }))
    .expect("fixed pulse payload is serializable")
}

/// Accept only signed-source-bound, fresh, strictly increasing peer pulses.
pub fn accept_payload(
    data: &[u8],
    authenticated_source: &str,
    now: u64,
    latest: &mut HashMap<String, u64>,
) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) else {
        return false;
    };
    if value.get("schema").and_then(|v| v.as_str()) != Some("iaogpt-network-pulse")
        || value.get("version").and_then(|v| v.as_u64()) != Some(1)
        || value.get("peer_id").and_then(|v| v.as_str()) != Some(authenticated_source)
        || value.get("ttl_seconds").and_then(|v| v.as_u64()) != Some(PULSE_TTL_SECONDS)
    {
        return false;
    }
    let Some(sequence) = value.get("sequence").and_then(|v| v.as_u64()) else {
        return false;
    };
    let Some(timestamp) = value.get("timestamp").and_then(|v| v.as_u64()) else {
        return false;
    };
    if sequence == 0
        || timestamp > now.saturating_add(PULSE_MAX_CLOCK_SKEW_SECONDS)
        || now > timestamp.saturating_add(PULSE_TTL_SECONDS)
        || latest
            .get(authenticated_source)
            .is_some_and(|seen| sequence <= *seen)
    {
        return false;
    }
    latest.insert(authenticated_source.to_owned(), sequence);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_survives_restart_and_advances_on_every_attempt() {
        let dir = std::env::temp_dir().join(format!(
            "iaogpt-pulse-sequence-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("sequence");
        assert_eq!(next_sequence(&path).unwrap(), 1);
        assert_eq!(next_sequence(&path).unwrap(), 2);
        drop(fs::read_to_string(&path).unwrap());
        assert_eq!(next_sequence(&path).unwrap(), 3);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn payload_requires_authenticated_source_freshness_and_monotonic_sequence() {
        let payload = encode_payload("peer-a", 1, 100);
        let mut latest = HashMap::new();
        assert!(accept_payload(&payload, "peer-a", 110, &mut latest));
        assert!(!accept_payload(&payload, "peer-a", 111, &mut latest));
        assert!(!accept_payload(&payload, "peer-b", 110, &mut latest));
        let expired = encode_payload("peer-a", 2, 100);
        assert!(!accept_payload(&expired, "peer-a", 191, &mut latest));
    }
}
