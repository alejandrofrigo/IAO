//! Standalone IAOGPT storage-node daemon.
//!
//! The libp2p listener is separate from the small HTTP health/identity listener.
//! Storage remains disabled unless the operator explicitly sets
//! IAO_EDGE_STORAGE_CONSENT=true and pins a trusted manifest publisher key.
use iaogpt_mobile_edge_core::EdgeNode;
use rand::{rngs::OsRng, RngCore};
use serde_json::json;
use std::{
    env, fs,
    fs::OpenOptions,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if value.len() % 2 != 0 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("IDENTITY_SEED_HEX_INVALID".into());
    }
    (0..value.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| "IDENTITY_SEED_HEX_INVALID".into())
        })
        .collect()
}

fn read_identity_seed(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "IDENTITY_SEED_FILE_UNAVAILABLE")?;
    if !metadata.file_type().is_file() {
        return Err("IDENTITY_SEED_FILE_MUST_BE_REGULAR".into());
    }
    let bytes = fs::read(path).map_err(|_| "IDENTITY_SEED_FILE_UNREADABLE")?;
    if bytes.len() != 32 {
        return Err("IDENTITY_SEED_FILE_MUST_BE_32_BYTES".into());
    }
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|_| "IDENTITY_SEED_PERMISSIONS_FAILED")?;
    Ok(Zeroizing::new(bytes))
}

/// Create a stable node identity on first start and keep it in durable local state.
fn load_or_create_identity_seed(state_dir: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let path = state_dir.join("identity.seed");
    if path.exists() {
        return read_identity_seed(&path);
    }
    let mut seed = Zeroizing::new(match env::var("IAO_NODE_IDENTITY_SEED_HEX") {
        Ok(value) => decode_hex(&value)?,
        Err(env::VarError::NotPresent) => {
            let mut generated = vec![0u8; 32];
            OsRng.fill_bytes(&mut generated);
            generated
        }
        Err(_) => return Err("IDENTITY_SEED_ENV_INVALID".into()),
    });
    if seed.len() != 32 {
        seed.fill(0);
        return Err("IDENTITY_SEED_MUST_BE_32_BYTES".into());
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    match options.open(&path) {
        Ok(mut file) => {
            file.write_all(&seed)
                .map_err(|_| "IDENTITY_SEED_PERSIST_FAILED")?;
            file.sync_all().map_err(|_| "IDENTITY_SEED_SYNC_FAILED")?;
            Ok(seed)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            seed.fill(0);
            read_identity_seed(&path)
        }
        Err(_) => {
            seed.fill(0);
            Err("IDENTITY_SEED_PERSIST_FAILED".into())
        }
    }
}

fn truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn onion_peer_uri(hostname: &str, peer_id: &str) -> Option<String> {
    let host = hostname.trim().to_ascii_lowercase();
    let label = host.strip_suffix(".onion")?;
    if label.len() != 56
        || !label
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'2'..=b'7'))
        || peer_id.is_empty()
    {
        return None;
    }
    Some(format!("tor://{host}/{peer_id}"))
}

fn response(stream: &mut TcpStream, status: &str, body: &str) {
    let bytes = body.as_bytes();
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        bytes.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(bytes);
}

fn serve_health(
    mut stream: TcpStream,
    node: &EdgeNode,
    storage_enabled: bool,
    quota: u64,
    advertised: String,
) {
    // A public health socket must not let idle clients pin handler threads.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut request = [0u8; 2048];
    let size = stream.read(&mut request).unwrap_or(0);
    let first_line = String::from_utf8_lossy(&request[..size])
        .lines()
        .next()
        .unwrap_or("")
        .to_owned();
    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
    let status = node.status();
    let onion_file = env::var("IAO_TOR_ONION_HOSTNAME_FILE")
        .unwrap_or_else(|_| "/etc/iaogpt/onion-hostname".into());
    let onion_address = fs::read_to_string(onion_file)
        .ok()
        .and_then(|hostname| onion_peer_uri(&hostname, &status.peer_id));
    let identity = json!({
        "schema": "iaogpt-edge-node-identity",
        "version": 1,
        "role": "storage-peer",
        "peer_id": status.peer_id.clone(),
        "listen_addresses": status.listen_address.split(" ; ").collect::<Vec<_>>(),
        "advertised_multiaddr": advertised,
        "onion_address": onion_address,
        "active_connections": status.active_connections,
        "connected_peer_ids": status.connected_peer_ids,
        "storage_enabled": storage_enabled,
        "storage_quota_bytes": if storage_enabled { quota } else { 0 },
        "code_execution": false,
        "private_data_access": false
    });
    match path {
        "/health/live" => response(
            &mut stream,
            if status.running {
                "200 OK"
            } else {
                "503 Service Unavailable"
            },
            &json!({"status":if status.running {"live"} else {"stopped"}}).to_string(),
        ),
        "/health/ready" => {
            // Network readiness and storage opt-in are separate dimensions.
            // A healthy network-only peer must not be reported as unavailable.
            let ready = status.running && !status.peer_id.is_empty();
            response(
                &mut stream,
                if ready {
                    "200 OK"
                } else {
                    "503 Service Unavailable"
                },
                &json!({
                    "ready": ready,
                    "storage_enabled": storage_enabled,
                    "peer_id_present": !status.peer_id.is_empty()
                })
                .to_string(),
            );
        }
        "/fed/v1/identity" => response(&mut stream, "200 OK", &identity.to_string()),
        _ => response(
            &mut stream,
            "404 Not Found",
            &json!({"error":"NOT_FOUND"}).to_string(),
        ),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Generate the peer identity once and persist it locally. A seed may be
    // imported on first start, but no central secret store is required.
    let configured_state_dir =
        PathBuf::from(env::var("IAO_STATE_DIR").unwrap_or_else(|_| "./iao-peer-state".into()));
    fs::create_dir_all(&configured_state_dir)?;
    let state_dir = fs::canonicalize(&configured_state_dir)?;
    #[cfg(unix)]
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))?;
    let seed = load_or_create_identity_seed(&state_dir)?;

    // Opening a public P2P listener is a separate operator permission from
    // allowing this node to store encrypted shards.
    let network_enabled = env::var("IAO_EDGE_NETWORK_CONSENT")
        .map(|value| truthy(&value))
        .unwrap_or(false);
    if !network_enabled {
        return Err("EDGE_NETWORK_CONSENT_REQUIRED".into());
    }

    let storage_enabled = env::var("IAO_EDGE_STORAGE_CONSENT")
        .map(|value| truthy(&value))
        .unwrap_or(false);
    let quota = env::var("IAO_EDGE_STORAGE_QUOTA_BYTES")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    let trusted_key = env::var("IAO_EDGE_TRUSTED_MANIFEST_KEY_HEX").unwrap_or_default();

    // Stable ports are for server/VPS/container nodes. Mobile apps retain the
    // ephemeral defaults unless these process variables are explicitly set.
    env::set_var(
        "IAO_P2P_TCP_LISTEN",
        env::var("IAO_P2P_TCP_LISTEN").unwrap_or_else(|_| "/ip4/0.0.0.0/tcp/4001".into()),
    );
    env::set_var(
        "IAO_P2P_QUIC_LISTEN",
        env::var("IAO_P2P_QUIC_LISTEN").unwrap_or_else(|_| "/ip4/0.0.0.0/udp/4001/quic-v1".into()),
    );

    let node = Arc::new(EdgeNode::new(seed.to_vec())?);
    node.configure_peer_cache(
        state_dir
            .join("peer-cache.json")
            .to_string_lossy()
            .to_string(),
    )?;
    let status = node.start_node()?;
    if storage_enabled {
        if quota == 0 || quota > iaogpt_mobile_edge_core::MAX_DEVICE_STORAGE_BYTES {
            return Err("EDGE_STORAGE_QUOTA_OUT_OF_RANGE".into());
        }
        if trusted_key.len() != 64 {
            return Err("EDGE_TRUSTED_MANIFEST_KEY_REQUIRED".into());
        }
        node.enable_storage(
            state_dir.join("replicas").to_string_lossy().to_string(),
            quota,
            trusted_key,
        )?;
    }

    let bootstrap = env::var("IAO_BOOTSTRAP_PEERS").unwrap_or_default();
    let bootstrap_peers: Vec<String> = bootstrap
        .split(',')
        .map(str::trim)
        .filter(|address| !address.is_empty())
        .map(str::to_owned)
        .collect();
    for address in &bootstrap_peers {
        node.bootstrap_peer(address.clone())?;
    }
    // Retry pinned Tor bootstrap peers after temporary onion outages.
    if !bootstrap_peers.is_empty() {
        let retry_node = Arc::clone(&node);
        std::thread::Builder::new()
            .name("iaogpt-tor-bootstrap-retry".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(30));
                for address in &bootstrap_peers {
                    let _ = retry_node.bootstrap_peer(address.clone());
                }
            })?;
    }

    let port = env::var("PORT").unwrap_or_else(|_| "8080".into());
    let health_bind = env::var("IAO_HEALTH_BIND").unwrap_or_else(|_| "127.0.0.1".into());
    let health_ip = health_bind
        .parse::<std::net::IpAddr>()
        .map_err(|_| "IAO_HEALTH_BIND_MUST_BE_AN_IP_ADDRESS")?;
    let listener = TcpListener::bind((health_ip, port.parse::<u16>()?))?;
    let advertised = env::var("IAO_P2P_PUBLIC_MULTIADDR").unwrap_or_default();
    eprintln!(
        "IAOGPT_EDGE_NODE_STARTED peer_id={} listen_addresses={} storage_enabled={} http_port={}",
        status.peer_id, status.listen_address, storage_enabled, port
    );

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                // Health/identity requests are small and infrequent. Serve them
                // sequentially with a bounded read timeout rather than spawning
                // an unbounded thread for every inbound connection.
                serve_health(stream, &node, storage_enabled, quota, advertised.clone());
            }
            Err(error) => {
                eprintln!("IAOGPT_EDGE_NODE_HTTP_ACCEPT_ERROR type={}", error.kind())
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod identity_seed_tests {
    use super::load_or_create_identity_seed;
    use std::{
        fs,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn temp_state() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("iao-peer-identity-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn identity_is_created_once_and_survives_restart() {
        let root = temp_state();
        let first = load_or_create_identity_seed(&root).unwrap();
        let second = load_or_create_identity_seed(&root).unwrap();
        assert_eq!(first.as_slice(), second.as_slice());
        assert_eq!(fs::read(root.join("identity.seed")).unwrap().len(), 32);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn malformed_persisted_identity_fails_closed() {
        let root = temp_state();
        fs::write(root.join("identity.seed"), b"bad").unwrap();
        assert_eq!(
            load_or_create_identity_seed(&root).unwrap_err(),
            "IDENTITY_SEED_FILE_MUST_BE_32_BYTES"
        );
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod onion_address_tests {
    use super::onion_peer_uri;

    #[test]
    fn builds_a_tor_dial_uri_only_for_valid_v3_onion_names() {
        let host = format!("{}.onion", "a".repeat(56));
        assert_eq!(
            onion_peer_uri(&host, "12D3KooWPeerIdentity"),
            Some(format!("tor://{host}/12D3KooWPeerIdentity")),
        );
        assert!(onion_peer_uri("example.com", "peer").is_none());
        assert!(onion_peer_uri(&format!("{}.onion", "a".repeat(55)), "peer").is_none());
    }
}
