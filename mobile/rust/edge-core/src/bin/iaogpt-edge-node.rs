//! Standalone IAOGPT storage-node daemon.
//!
//! The libp2p listener is separate from the small HTTP health/identity listener.
//! Storage remains disabled unless the operator explicitly sets
//! IAO_EDGE_STORAGE_CONSENT=true and pins a trusted manifest publisher key.
use iaogpt_mobile_edge_core::{create_signed_peer_announcement, derive_mesh_network_id, EdgeNode};
use serde_json::json;
use std::{
    env, fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;

fn required(name: &str) -> Result<String, String> {
    env::var(name).map_err(|_| format!("MISSING_REQUIRED_CONFIG:{name}"))
}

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

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn serve_health(
    mut stream: TcpStream,
    node: &EdgeNode,
    storage_enabled: bool,
    quota: u64,
    advertised: String,
    identity_seed: &[u8],
    control_token: Option<&str>,
) {
    // A public health socket must not let idle clients pin handler threads.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut request = [0u8; 8192];
    let mut size = stream.read(&mut request).unwrap_or(0);
    if let Some(header_end) = request[..size]
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
    {
        let header_text = String::from_utf8_lossy(&request[..header_end]);
        let content_length = header_text
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0)
            .min(4096);
        let expected = header_end + 4 + content_length;
        while size < expected && size < request.len() {
            let buffer_len = request.len();
            let read_end = expected.min(buffer_len);
            match stream.read(&mut request[size..read_end]) {
                Ok(0) | Err(_) => break,
                Ok(read) => size += read,
            }
        }
    }
    let first_line = String::from_utf8_lossy(&request[..size])
        .lines()
        .next()
        .unwrap_or("")
        .to_owned();
    let request_text = String::from_utf8_lossy(&request[..size]);
    let method = first_line.split_whitespace().next().unwrap_or("");
    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
    if path == "/fed/v1/connect" {
        let authorized = control_token.is_some_and(|token| {
            let supplied = request_text
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if !name.eq_ignore_ascii_case("authorization") {
                        return None;
                    }
                    let value = value.trim();
                    value
                        .get(..7)
                        .filter(|scheme| scheme.eq_ignore_ascii_case("Bearer "))
                        .map(|_| value[7..].trim())
                })
                .unwrap_or("");
            !token.is_empty() && constant_time_eq(supplied.as_bytes(), token.as_bytes())
        });
        if method != "POST" || !authorized {
            response(
                &mut stream,
                "403 Forbidden",
                &json!({"error":"LOCAL_CONTROL_AUTH_REQUIRED"}).to_string(),
            );
            return;
        }
        let body = request_text.split("\r\n\r\n").nth(1).unwrap_or("");
        if body.len() > 4096 {
            response(
                &mut stream,
                "413 Content Too Large",
                &json!({"error":"REQUEST_TOO_LARGE"}).to_string(),
            );
            return;
        }
        let parsed: serde_json::Value = match serde_json::from_str(body) {
            Ok(value) => value,
            Err(_) => {
                response(
                    &mut stream,
                    "400 Bad Request",
                    &json!({"error":"INVALID_JSON"}).to_string(),
                );
                return;
            }
        };
        let address = parsed
            .get("multiaddr")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let network = derive_mesh_network_id(
            r#"{"crypto":"ed25519","network":"opaque-peer-mesh","protocol":1}"#.to_owned(),
        )
        .unwrap_or_default();
        match node.connect_and_admit_peer(address.to_owned(), network) {
            Ok(descriptor) => response(
                &mut stream,
                "200 OK",
                &json!({
                    "status":"ADMITTED", "descriptor":descriptor
                })
                .to_string(),
            ),
            Err(_) => response(
                &mut stream,
                "409 Conflict",
                &json!({"status":"REJECTED_OR_UNREACHABLE"}).to_string(),
            ),
        }
        return;
    }
    let status = node.status();
    let onion_file = env::var("IAO_TOR_ONION_HOSTNAME_FILE")
        .unwrap_or_else(|_| "/etc/iaogpt/onion-hostname".into());
    let onion_address = fs::read_to_string(onion_file)
        .ok()
        .and_then(|hostname| onion_peer_uri(&hostname, &status.peer_id));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let network_id = derive_mesh_network_id(
        r#"{"crypto":"ed25519","network":"opaque-peer-mesh","protocol":1}"#.to_owned(),
    )
    .ok();
    let advertised_addresses = advertised
        .split(';')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let signed_peer_announcement = network_id.and_then(|network| {
        if advertised_addresses.is_empty() {
            return None;
        }
        create_signed_peer_announcement(
            identity_seed.to_vec(),
            network,
            advertised_addresses,
            now,
            now + 3600,
        )
        .ok()
    });
    let identity = json!({
        "schema": "iaogpt-edge-node-identity",
        "version": 1,
        "role": "storage-peer",
        "peer_id": status.peer_id.clone(),
        "listen_addresses": status.listen_address.split(" ; ").collect::<Vec<_>>(),
        "advertised_multiaddr": advertised,
        "signed_peer_announcement": signed_peer_announcement,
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
            let ready = status.running && storage_enabled && !status.peer_id.is_empty();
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

fn run_gpt_interop_probe() -> Result<(), Box<dyn std::error::Error>> {
    let seed = Zeroizing::new(decode_hex(&required("IAO_NODE_IDENTITY_SEED_HEX")?)?);
    if seed.len() != 32 {
        return Err("IDENTITY_SEED_MUST_BE_32_BYTES".into());
    }
    let provider_address = required("IAO_GPT_INTEROP_PROVIDER_MULTIADDR")?;
    let provider_peer_id = provider_address
        .rsplit_once("/p2p/")
        .map(|(_, peer)| peer)
        .filter(|peer| !peer.is_empty())
        .ok_or("GPT_INTEROP_PROVIDER_PEER_ID_REQUIRED")?
        .to_owned();

    let node = EdgeNode::new(seed.to_vec())?;
    node.start_node()?;
    node.bootstrap_peer(provider_address)?;

    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut connected = false;
    while std::time::Instant::now() < deadline {
        if node.status().connected_peer_ids.contains(&provider_peer_id) {
            connected = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !connected {
        return Err("GPT_INTEROP_LIBP2P_CONNECTION_NOT_ESTABLISHED".into());
    }

    // This call signs the request and verifies the provider signature,
    // transport PeerID, response nonce, request ID and timestamp in Rust.
    let live_model = env::var("IAO_GPT_INTEROP_EXPECT_LIVE_MODEL")
        .map(|value| truthy(&value))
        .unwrap_or(false);
    let model_id = env::var("IAO_GPT_INTEROP_MODEL_ID")
        .unwrap_or_else(|_| "IAOGPT-CI-Python-Provider".to_owned());
    let signed_response = node.request_gpt_reasoning(
        provider_peer_id.clone(),
        "IAOGPT cross-runtime verification".to_owned(),
        model_id,
    )?;
    let response: serde_json::Value = serde_json::from_str(&signed_response)?;
    let result_text = response
        .get("result")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let response_model = response
        .get("model")
        .and_then(|value| value.as_str())
        .unwrap_or("unknown");
    let result_valid = if live_model {
        !result_text.trim().is_empty()
            && result_text != "IAOGPT_CROSS_RUNTIME_SIGNED_RESPONSE_OK"
            && response_model == "distilgpt2"
    } else {
        result_text == "IAOGPT_CROSS_RUNTIME_SIGNED_RESPONSE_OK"
    };
    if response.get("type").and_then(|value| value.as_str()) != Some("reasoning.response")
        || !result_valid
        || response
            .get("libp2p_peer_id")
            .and_then(|value| value.as_str())
            != Some(provider_peer_id.as_str())
    {
        return Err("GPT_INTEROP_SIGNED_RESPONSE_ASSERTION_FAILED".into());
    }

    if live_model {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(result_text.as_bytes());
        let digest_hex = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        println!(
            "IAOGPT_LIVE_MODEL_INFERENCE_VERIFIED peer_id={} model={} output_chars={} output_sha256={}",
            provider_peer_id, response_model, result_text.chars().count(), digest_hex,
        );
    } else {
        println!(
            "IAOGPT_CROSS_RUNTIME_GPT_VERIFIED peer_id={} model={}",
            provider_peer_id, response_model,
        );
    }
    node.stop_node()?;
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if env::var("IAO_GPT_INTEROP_PROBE")
        .map(|value| truthy(&value))
        .unwrap_or(false)
    {
        return run_gpt_interop_probe();
    }

    let seed = Zeroizing::new(decode_hex(&required("IAO_NODE_IDENTITY_SEED_HEX")?)?);
    if seed.len() != 32 {
        return Err("IDENTITY_SEED_MUST_BE_32_BYTES".into());
    }

    // Opening a public P2P listener is a separate operator permission from
    // allowing this node to store encrypted shards.
    let network_enabled = env::var("IAO_EDGE_NETWORK_CONSENT")
        .map(|value| truthy(&value))
        .unwrap_or(false);
    if !network_enabled {
        return Err("EDGE_NETWORK_CONSENT_REQUIRED".into());
    }

    let state_dir =
        PathBuf::from(env::var("IAO_STATE_DIR").unwrap_or_else(|_| "/var/lib/iao-edge".into()));
    fs::create_dir_all(&state_dir)?;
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
        if quota == 0 || quota > 500_000 {
            return Err("EDGE_STORAGE_QUOTA_MUST_BE_1_TO_500000".into());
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
    let control_token = env::var("IAO_LOCAL_CONTROL_TOKEN").ok();
    if control_token
        .as_ref()
        .is_some_and(|token| !token.is_empty())
        && !health_ip.is_loopback()
    {
        return Err("LOCAL_CONTROL_REQUIRES_LOOPBACK_HEALTH_BIND".into());
    }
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
                serve_health(
                    stream,
                    &node,
                    storage_enabled,
                    quota,
                    advertised.clone(),
                    &seed,
                    control_token.as_deref(),
                );
            }
            Err(error) => {
                eprintln!("IAOGPT_EDGE_NODE_HTTP_ACCEPT_ERROR type={}", error.kind())
            }
        }
    }
    Ok(())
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
