//! Standalone Iroh + Mainline discovery sidecar for IAOGPT.
//!
//! This process is intentionally isolated from the Rust 1.83 mobile core.
//! Mainline results are untrusted endpoint candidates, never federation
//! membership. The sidecar does not grant capabilities or execute peer code.
use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

use iroh::{
    Endpoint, SecretKey,
    endpoint::{RelayMode, presets},
};
use iroh_mainline_endpoint_discovery::{
    AddrIndex, Hash, Publisher, Resolver, infohash_from_blake3,
};
use n0_future::StreamExt;
use n0_mainline::{Dht, Id};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use zeroize::Zeroize;

const ALPN: &[u8] = b"iaogpt/federation/iroh-mainline/1";
const INDEX_RENDEZVOUS_HASH: [u8; 20] = [
    0xb8, 0x6c, 0x3d, 0x91, 0x0e, 0x1a, 0x67, 0xec, 0x9b, 0xa8, 0xa6, 0x9a, 0x95, 0xbd, 0x7f, 0x8b,
    0x08, 0xbe, 0x92, 0x3b,
];
const MAX_IPC_LINE: usize = 16 * 1024;
const MAX_CANDIDATES: usize = 128;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    op: String,
    namespace: Option<String>,
    limit: Option<usize>,
}

#[derive(Serialize)]
struct Response {
    schema: &'static str,
    status: &'static str,
    endpoint_id: String,
    endpoint_addr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    candidates: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    membership_granted: bool,
    capabilities_granted: Vec<String>,
}

fn load_or_create_secret(path: &Path) -> Result<SecretKey, Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = if path.exists() {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file() {
            return Err("IROH_KEY_MUST_BE_REGULAR_FILE".into());
        }
        let bytes = fs::read(path)?;
        if bytes.len() != 32 {
            return Err("IROH_KEY_MUST_BE_32_BYTES".into());
        }
        bytes
    } else {
        let secret = SecretKey::generate();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        file.write_all(&secret.to_bytes())?;
        file.sync_all()?;
        return Ok(secret);
    };
    let array: [u8; 32] = bytes.as_slice().try_into()?;
    let secret = SecretKey::from_bytes(&array);
    // The library owns its own key copy; erase the temporary input buffer.
    let mut wipe = bytes;
    wipe.zeroize();
    Ok(secret)
}

fn infohash_for_namespace(namespace: &str) -> Id {
    let digest = blake3::hash(namespace.as_bytes());
    let hash = Hash::from_bytes(*digest.as_bytes());
    Id::from(infohash_from_blake3(&hash))
}

async fn resolve_candidates(resolver: &Resolver, namespace: &str, limit: usize) -> Vec<String> {
    let mut stream = resolver.resolve_stream(infohash_for_namespace(namespace));
    let mut candidates = std::collections::BTreeSet::new();
    while let Some(endpoint_id) = stream.next().await {
        candidates.insert(endpoint_id.to_string());
        if candidates.len() >= limit {
            break;
        }
    }
    candidates.into_iter().collect()
}

fn response(
    status: &'static str,
    endpoint_id: String,
    endpoint_addr: String,
    namespace: Option<String>,
    candidates: Option<Vec<String>>,
    error: Option<String>,
) -> Response {
    Response {
        schema: "iaogpt-iroh-mainline-ipc-v1",
        status,
        endpoint_id,
        endpoint_addr,
        namespace,
        candidates,
        error,
        membership_granted: false,
        capabilities_granted: Vec::new(),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let state_root = PathBuf::from(
        env::var("IAO_IROH_MAINLINE_STATE_DIR").unwrap_or_else(|_| "./iao-iroh-state".into()),
    );
    fs::create_dir_all(&state_root)?;
    let key_path = state_root.join("endpoint.key");
    let secret = load_or_create_secret(&key_path)?;

    // No N0 relay, N0 address lookup, or curated N0 index list is enabled here.
    // The endpoint advertises direct addresses; operators may add independent
    // relay configuration in a later, separately validated stage.
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(secret.clone())
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;

    let dht = Dht::client()?;
    let index = AddrIndex::builder(dht.clone())
        .rendezvous_hash(INDEX_RENDEZVOUS_HASH)
        .build()
        .await?;
    let publisher = Publisher::new(secret, dht.clone(), index.clone());

    let namespace = env::var("IAO_IROH_MAINLINE_NAMESPACE")
        .unwrap_or_else(|_| "iaogpt/federation/bootstrap/v1".to_owned());
    publisher.add_infohash(infohash_for_namespace(&namespace));
    tokio::time::timeout(Duration::from_secs(45), publisher.wait_published()).await?;

    let endpoint_id = endpoint.id().to_string();
    let endpoint_addr = serde_json::to_string(&endpoint.addr())?;

    // Accept and hold authenticated Iroh transport connections. This stage
    // deliberately does not equate a QUIC handshake with BASIC admission.
    let accept_endpoint = endpoint.clone();
    tokio::spawn(async move {
        while let Some(connecting) = accept_endpoint.accept().await {
            if let Ok(connection) = connecting.await {
                let _remote_endpoint_id = connection.remote_id();
                // Until the signed IAOGPT admission protocol is wired through
                // the IPC contract, keep transport authentication provisional.
                connection.closed().await;
            }
        }
    });

    let stdout = tokio::io::stdout();
    let mut output = tokio::io::BufWriter::new(stdout);
    let stdin = tokio::io::stdin();
    let mut input = BufReader::new(stdin);
    let mut line = String::new();

    // Emit a startup record so a supervisor can persist the endpoint ticket.
    let startup = response(
        "ready",
        endpoint_id.clone(),
        endpoint_addr.clone(),
        Some(namespace),
        None,
        None,
    );
    output
        .write_all(serde_json::to_string(&startup)?.as_bytes())
        .await?;
    output.write_all(b"\n").await?;
    output.flush().await?;

    loop {
        line.clear();
        // Bound allocation before reading untrusted IPC input. If a frame
        // exceeds the limit, emit one error and terminate rather than trying
        // to resynchronize on attacker-controlled, potentially unbounded data.
        let read = {
            let mut bounded = (&mut input).take((MAX_IPC_LINE + 1) as u64);
            bounded.read_line(&mut line).await?
        };
        if read == 0 {
            break;
        }
        if line.len() > MAX_IPC_LINE {
            let reply = response(
                "error",
                endpoint_id.clone(),
                endpoint_addr.clone(),
                None,
                None,
                Some("IPC_FRAME_TOO_LARGE".into()),
            );
            output
                .write_all(serde_json::to_string(&reply)?.as_bytes())
                .await?;
            output.write_all(b"\n").await?;
            output.flush().await?;
            break;
        }
        let parsed = serde_json::from_str::<Request>(&line);
        let reply = match parsed {
            Ok(request) if request.op == "resolve" => {
                let topic = request.namespace.unwrap_or_default();
                if topic.is_empty() || topic.len() > 512 {
                    response(
                        "error",
                        endpoint_id.clone(),
                        endpoint_addr.clone(),
                        None,
                        None,
                        Some("NAMESPACE_INVALID".into()),
                    )
                } else {
                    let limit = request.limit.unwrap_or(32).clamp(1, MAX_CANDIDATES);
                    let resolver = Resolver::new(dht.clone(), index.clone());
                    let candidates = resolve_candidates(&resolver, &topic, limit).await;
                    response(
                        "candidates_only",
                        endpoint_id.clone(),
                        endpoint_addr.clone(),
                        Some(topic),
                        Some(candidates),
                        None,
                    )
                }
            }
            Ok(_) => response(
                "error",
                endpoint_id.clone(),
                endpoint_addr.clone(),
                None,
                None,
                Some("IPC_OPERATION_UNSUPPORTED".into()),
            ),
            Err(_) => response(
                "error",
                endpoint_id.clone(),
                endpoint_addr.clone(),
                None,
                None,
                Some("IPC_JSON_INVALID".into()),
            ),
        };
        output
            .write_all(serde_json::to_string(&reply)?.as_bytes())
            .await?;
        output.write_all(b"\n").await?;
        output.flush().await?;
    }

    endpoint.close().await;
    drop(publisher);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_hash_is_stable_and_scoped() {
        let first = infohash_for_namespace("iaogpt/federation/bootstrap/v1");
        let second = infohash_for_namespace("iaogpt/federation/bootstrap/v1");
        let other = infohash_for_namespace("iaogpt/federation/other/v1");
        assert_eq!(first, second);
        assert_ne!(first, other);
    }

    #[test]
    fn mainline_index_uses_non_n0_rendezvous_configuration() {
        assert_ne!(INDEX_RENDEZVOUS_HASH, [0u8; 20]);
    }

    #[test]
    fn ipc_never_grants_membership_or_capabilities() {
        let reply = response(
            "candidates_only",
            "endpoint-id".into(),
            "endpoint-addr".into(),
            Some("test".into()),
            Some(vec!["candidate".into()]),
            None,
        );
        assert!(!reply.membership_granted);
        assert!(reply.capabilities_granted.is_empty());
    }

    #[tokio::test]
    async fn publishes_and_resolves_endpoint_through_self_operated_index() {
        // A local three-node Mainline testnet exercises the exact rendezvous
        // protocol used by the separately built address-index service.
        let network = n0_mainline::Testnet::new(3).await.unwrap();
        let index_server = udp_addr_index::Server::default();
        let _service = index_server
            .attach_with_rendezvous(
                network.nodes[0].clone(),
                Some(INDEX_RENDEZVOUS_HASH),
            )
            .await
            .unwrap();

        let dht = Dht::builder()
            .bootstrap(&network.bootstrap)
            .port(0)
            .build()
            .unwrap();
        let index = AddrIndex::builder(dht.clone())
            .rendezvous_hash(INDEX_RENDEZVOUS_HASH)
            .build()
            .await
            .unwrap();

        let secret = SecretKey::generate();
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(secret.clone())
            .relay_mode(RelayMode::Disabled)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let expected_endpoint_id = endpoint.id().to_string();

        let publisher = Publisher::new(secret, dht.clone(), index.clone());
        let namespace = "iaogpt/federation/local-index-integration-test/v1";
        publisher.add_infohash(infohash_for_namespace(namespace));
        tokio::time::timeout(Duration::from_secs(15), publisher.wait_published())
            .await
            .expect("endpoint record publication timed out");

        let resolver = Resolver::new(dht, index);
        let mut candidates = resolver.resolve_stream(infohash_for_namespace(namespace));
        let found = tokio::time::timeout(Duration::from_secs(15), async {
            while let Some(candidate) = candidates.next().await {
                if candidate.to_string() == expected_endpoint_id {
                    return true;
                }
            }
            false
        })
        .await
        .expect("endpoint resolution timed out");
        assert!(found, "published endpoint was not returned by the index");
        endpoint.close().await;
    }
}
