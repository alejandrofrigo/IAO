//! Iroh + Mainline discovery and durable read-only document replication.
//! Discovery and transport never grant IAOGPT federation membership.
use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use iroh::{
    Endpoint, EndpointAddr, EndpointId, SecretKey,
    endpoint::{RelayMode, presets},
    protocol::Router,
};
use iroh_blobs::{ALPN as BLOBS_ALPN, BlobsProtocol, store::fs::FsStore};
use iroh_docs::{
    ALPN as DOCS_ALPN, Capability, DocTicket,
    api::protocol::{AddrInfoOptions, ShareMode},
    protocol::Docs,
};
use iroh_gossip::{ALPN as GOSSIP_ALPN, net::Gossip};
use iroh_mainline_endpoint_discovery::{
    AddrIndex, Hash, Publisher, Resolver, infohash_from_blake3,
};
use n0_future::StreamExt;
use n0_mainline::{Dht, Id, MutableItem, SigningKey};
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
const MAX_REPLICA_VALUE: usize = 8 * 1024;
const ADDRESS_RECORD_SALT: &[u8] = b"iaogpt/iroh/endpoint-address/v1";
const ADDRESS_RECORD_SCHEMA: &str = "iaogpt-iroh-endpoint-address-v1";
const ADDRESS_RECORD_TTL_MS: u64 = 2 * 60 * 60 * 1000;
const ADDRESS_RECORD_REFRESH_SECS: u64 = 30 * 60;
const MAX_ADDRESS_RECORD_BYTES: usize = 900;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    op: String,
    namespace: Option<String>,
    limit: Option<usize>,
    replica_id: Option<String>,
    key: Option<String>,
    value: Option<String>,
    ticket: Option<String>,
    endpoint_id: Option<String>,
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
    replica_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ticket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    content_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resolved_address: Option<EndpointAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address_record_seq: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address_record_expires_at_unix_ms: Option<u64>,
    address_record_published: bool,
    address_record_verified: bool,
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

#[allow(clippy::too_many_arguments)]
fn response(
    status: &'static str,
    endpoint_id: &str,
    endpoint_addr: &str,
    namespace: Option<String>,
    candidates: Option<Vec<String>>,
    replica_id: Option<String>,
    ticket: Option<String>,
    content_hash: Option<String>,
    error: Option<String>,
) -> Response {
    Response {
        schema: "iaogpt-iroh-mainline-ipc-v2",
        status,
        endpoint_id: endpoint_id.to_owned(),
        endpoint_addr: endpoint_addr.to_owned(),
        namespace,
        candidates,
        replica_id,
        ticket,
        content_hash,
        error,
        resolved_address: None,
        address_record_seq: None,
        address_record_expires_at_unix_ms: None,
        address_record_published: false,
        address_record_verified: false,
        membership_granted: false,
        capabilities_granted: Vec::new(),
    }
}

fn error_response(endpoint_id: &str, endpoint_addr: &str, code: &str) -> Response {
    response(
        "error",
        endpoint_id,
        endpoint_addr,
        None,
        None,
        None,
        None,
        None,
        Some(code.to_owned()),
    )
}

#[derive(Serialize, Deserialize)]
struct SignedEndpointAddressRecord {
    schema: String,
    endpoint_id: String,
    endpoint_addr: String,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
}

fn parse_external_addresses(value: &str) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error>> {
    Ok(value
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::parse)
        .collect::<Result<Vec<_>, _>>()?)
}

fn configured_external_addresses() -> Result<Vec<SocketAddr>, Box<dyn std::error::Error>> {
    let value = env::var("IAO_IROH_EXTERNAL_ADDRS").unwrap_or_default();
    parse_external_addresses(&value)
}

fn unix_time_ms() -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

async fn publish_endpoint_address(
    dht: &Dht,
    signer: &SigningKey,
    endpoint_addr: &EndpointAddr,
) -> Result<(i64, u64), Box<dyn std::error::Error + Send + Sync>> {
    let public_key = signer.verifying_key().to_bytes();
    if endpoint_addr.id.as_bytes() != &public_key {
        return Err("ADDRESS_RECORD_SIGNER_DOES_NOT_MATCH_ENDPOINT_ID".into());
    }

    let issued_at_unix_ms = unix_time_ms()?;
    let expires_at_unix_ms = issued_at_unix_ms.saturating_add(ADDRESS_RECORD_TTL_MS);
    let record = SignedEndpointAddressRecord {
        schema: ADDRESS_RECORD_SCHEMA.to_owned(),
        endpoint_id: endpoint_addr.id.to_string(),
        endpoint_addr: serde_json::to_string(endpoint_addr)?,
        issued_at_unix_ms,
        expires_at_unix_ms,
    };
    let value = serde_json::to_vec(&record)?;
    if value.len() > MAX_ADDRESS_RECORD_BYTES {
        return Err("ADDRESS_RECORD_TOO_LARGE_FOR_MAINLINE".into());
    }

    let latest = dht
        .get_mutable_most_recent(&public_key, Some(ADDRESS_RECORD_SALT))
        .await?;
    let seq = match latest.as_ref() {
        Some(item) => item
            .seq()
            .checked_add(1)
            .ok_or("ADDRESS_RECORD_SEQUENCE_EXHAUSTED")?,
        None => 1,
    };
    let cas = latest.as_ref().map(|item| item.seq());
    let item = MutableItem::new(signer, &value, seq, Some(ADDRESS_RECORD_SALT));
    dht.put_mutable(item, cas).await?;
    Ok((seq, expires_at_unix_ms))
}

fn validate_endpoint_address_record(
    expected_id: &EndpointId,
    item: &MutableItem,
) -> Result<(EndpointAddr, u64), &'static str> {
    if item.key() != expected_id.as_bytes() {
        return Err("ADDRESS_RECORD_SIGNER_MISMATCH");
    }
    let record: SignedEndpointAddressRecord =
        serde_json::from_slice(item.value()).map_err(|_| "ADDRESS_RECORD_INVALID")?;
    if record.schema != ADDRESS_RECORD_SCHEMA {
        return Err("ADDRESS_RECORD_SCHEMA_INVALID");
    }
    if record.endpoint_id != expected_id.to_string() {
        return Err("ADDRESS_RECORD_ID_MISMATCH");
    }
    let endpoint_addr: EndpointAddr =
        serde_json::from_str(&record.endpoint_addr).map_err(|_| "ADDRESS_RECORD_INVALID")?;
    if endpoint_addr.id != *expected_id {
        return Err("ADDRESS_RECORD_ADDRESS_ID_MISMATCH");
    }
    if endpoint_addr.addrs.is_empty() {
        return Err("ADDRESS_RECORD_HAS_NO_ADDRESSES");
    }
    let now = unix_time_ms().map_err(|_| "ADDRESS_RECORD_CLOCK_UNAVAILABLE")?;
    if record.expires_at_unix_ms <= now {
        return Err("ADDRESS_RECORD_EXPIRED");
    }
    if item.seq() < 1 || record.issued_at_unix_ms > now.saturating_add(5 * 60 * 1000) {
        return Err("ADDRESS_RECORD_TIME_OR_SEQUENCE_INVALID");
    }
    Ok((endpoint_addr, record.expires_at_unix_ms))
}

async fn resolve_endpoint_address(
    dht: &Dht,
    endpoint_id: &EndpointId,
) -> Result<(EndpointAddr, i64, u64), &'static str> {
    let item = dht
        .get_mutable_most_recent(endpoint_id.as_bytes(), Some(ADDRESS_RECORD_SALT))
        .await
        .map_err(|_| "ADDRESS_DHT_UNAVAILABLE")?
        .ok_or("ADDRESS_RECORD_NOT_FOUND")?;
    let seq = item.seq();
    let (endpoint_addr, expires_at_unix_ms) = validate_endpoint_address_record(endpoint_id, &item)?;
    Ok((endpoint_addr, seq, expires_at_unix_ms))
}

async fn handle_request(
    request: Request,
    endpoint_id: &str,
    endpoint_addr: &str,
    resolver: &Resolver,
    dht: &Dht,
    docs: &Docs,
) -> Response {
    match request.op.as_str() {
        "resolve" => {
            let topic = request.namespace.unwrap_or_default();
            if topic.is_empty() || topic.len() > 512 {
                return error_response(endpoint_id, endpoint_addr, "NAMESPACE_INVALID");
            }
            let limit = request.limit.unwrap_or(32).clamp(1, MAX_CANDIDATES);
            let candidates = resolve_candidates(resolver, &topic, limit).await;
            response(
                "candidates_only",
                endpoint_id,
                endpoint_addr,
                Some(topic),
                Some(candidates),
                None,
                None,
                None,
                None,
            )
        }
        "resolve_address" => {
            let encoded_id = request.endpoint_id.unwrap_or_default();
            let target = match encoded_id.parse::<EndpointId>() {
                Ok(value) => value,
                Err(_) => {
                    return error_response(endpoint_id, endpoint_addr, "ENDPOINT_ID_INVALID");
                }
            };
            match resolve_endpoint_address(dht, &target).await {
                Ok((resolved, seq, expires_at)) => {
                    let mut reply = response(
                        "address_resolved",
                        endpoint_id,
                        endpoint_addr,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    );
                    reply.resolved_address = Some(resolved);
                    reply.address_record_seq = Some(seq);
                    reply.address_record_expires_at_unix_ms = Some(expires_at);
                    // n0-mainline validates the BEP44 Ed25519 signature; the
                    // resolver also checks that the signer and address ID match.
                    reply.address_record_verified = true;
                    reply
                }
                Err(code) => error_response(endpoint_id, endpoint_addr, code),
            }
        }
        "replica_create" => match docs.create().await {
            Ok(doc) => response(
                "replica_created",
                endpoint_id,
                endpoint_addr,
                None,
                None,
                Some(doc.id().to_string()),
                None,
                None,
                None,
            ),
            Err(_) => error_response(endpoint_id, endpoint_addr, "DOC_CREATE_FAILED"),
        },
        "replica_append" => {
            let replica_id = request.replica_id.unwrap_or_default();
            let key = request.key.unwrap_or_default();
            let value = request.value.unwrap_or_default();
            if replica_id.is_empty()
                || key.is_empty()
                || key.len() > 512
                || value.len() > MAX_REPLICA_VALUE
            {
                return error_response(endpoint_id, endpoint_addr, "REPLICA_ENTRY_INVALID");
            }
            let namespace = match replica_id.parse::<iroh_docs::NamespaceId>() {
                Ok(value) => value,
                Err(_) => {
                    return error_response(endpoint_id, endpoint_addr, "REPLICA_ID_INVALID");
                }
            };
            let doc = match docs.open(namespace).await {
                Ok(Some(doc)) => doc,
                Ok(None) => {
                    return error_response(endpoint_id, endpoint_addr, "REPLICA_NOT_FOUND");
                }
                Err(_) => {
                    return error_response(endpoint_id, endpoint_addr, "REPLICA_OPEN_FAILED");
                }
            };
            let author = match docs.author_default().await {
                Ok(value) => value,
                Err(_) => {
                    return error_response(
                        endpoint_id,
                        endpoint_addr,
                        "REPLICA_AUTHOR_UNAVAILABLE",
                    );
                }
            };
            match doc.set_bytes(author, key, value.into_bytes()).await {
                Ok(hash) => response(
                    "replica_entry_committed",
                    endpoint_id,
                    endpoint_addr,
                    None,
                    None,
                    Some(replica_id),
                    None,
                    Some(hash.to_string()),
                    None,
                ),
                Err(_) => error_response(endpoint_id, endpoint_addr, "REPLICA_ENTRY_WRITE_FAILED"),
            }
        }
        "replica_share_read" => {
            let replica_id = request.replica_id.unwrap_or_default();
            let namespace = match replica_id.parse::<iroh_docs::NamespaceId>() {
                Ok(value) => value,
                Err(_) => {
                    return error_response(endpoint_id, endpoint_addr, "REPLICA_ID_INVALID");
                }
            };
            let doc = match docs.open(namespace).await {
                Ok(Some(doc)) => doc,
                Ok(None) => {
                    return error_response(endpoint_id, endpoint_addr, "REPLICA_NOT_FOUND");
                }
                Err(_) => {
                    return error_response(endpoint_id, endpoint_addr, "REPLICA_OPEN_FAILED");
                }
            };
            match doc.share(ShareMode::Read, AddrInfoOptions::Addresses).await {
                Ok(ticket) => response(
                    "replica_read_ticket_created",
                    endpoint_id,
                    endpoint_addr,
                    None,
                    None,
                    Some(replica_id),
                    Some(ticket.to_string()),
                    None,
                    None,
                ),
                Err(_) => error_response(endpoint_id, endpoint_addr, "REPLICA_SHARE_FAILED"),
            }
        }
        "replica_import_read" => {
            let encoded = request.ticket.unwrap_or_default();
            let ticket = match encoded.parse::<DocTicket>() {
                Ok(ticket) if matches!(&ticket.capability, Capability::Read(_)) => ticket,
                Ok(_) => {
                    return error_response(
                        endpoint_id,
                        endpoint_addr,
                        "REPLICA_WRITE_TICKET_REJECTED",
                    );
                }
                Err(_) => {
                    return error_response(endpoint_id, endpoint_addr, "REPLICA_TICKET_INVALID");
                }
            };
            match docs.import(ticket).await {
                Ok(doc) => response(
                    "replica_read_imported",
                    endpoint_id,
                    endpoint_addr,
                    None,
                    None,
                    Some(doc.id().to_string()),
                    None,
                    None,
                    None,
                ),
                Err(_) => error_response(endpoint_id, endpoint_addr, "REPLICA_IMPORT_FAILED"),
            }
        }
        _ => error_response(endpoint_id, endpoint_addr, "IPC_OPERATION_UNSUPPORTED"),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let state_root = PathBuf::from(
        env::var("IAO_IROH_MAINLINE_STATE_DIR").unwrap_or_else(|_| "./iao-iroh-state".into()),
    );
    fs::create_dir_all(&state_root)?;
    let secret = load_or_create_secret(&state_root.join("endpoint.key"))?;
    let signer = SigningKey::from_bytes(&secret.to_bytes());

    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(secret.clone())
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![
            ALPN.to_vec(),
            BLOBS_ALPN.to_vec(),
            GOSSIP_ALPN.to_vec(),
            DOCS_ALPN.to_vec(),
        ])
        .bind()
        .await?;
    for external_addr in configured_external_addresses()? {
        endpoint.add_external_addr(external_addr).await;
    }

    let dht = Dht::client()?;
    let index = AddrIndex::builder(dht.clone())
        .rendezvous_hash(INDEX_RENDEZVOUS_HASH)
        .build()
        .await?;
    let publisher = Publisher::new(secret.clone(), dht.clone(), index.clone());
    let namespace = env::var("IAO_IROH_MAINLINE_NAMESPACE")
        .unwrap_or_else(|_| "iaogpt/federation/bootstrap/v1".to_owned());
    publisher.add_infohash(infohash_for_namespace(&namespace));
    tokio::time::timeout(Duration::from_secs(45), publisher.wait_published()).await?;

    let local_endpoint_addr = endpoint.addr();
    if local_endpoint_addr.id.as_bytes() != signer.verifying_key().as_bytes() {
        return Err("IROH_ENDPOINT_ID_KEY_BINDING_FAILED".into());
    }
    let (address_record_seq, address_record_expires_at_unix_ms) =
        publish_endpoint_address(&dht, &signer, &local_endpoint_addr)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;
    let refresh_endpoint = endpoint.clone();
    let refresh_dht = dht.clone();
    let refresh_signer = signer.clone();
    let address_refresh = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(ADDRESS_RECORD_REFRESH_SECS)).await;
            let current_addr = refresh_endpoint.addr();
            if let Err(error) =
                publish_endpoint_address(&refresh_dht, &refresh_signer, &current_addr).await
            {
                eprintln!("IROH_ADDRESS_RECORD_REFRESH_FAILED: {error}");
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        }
    });

    let blobs = FsStore::load(state_root.join("blobs")).await?;
    let gossip = Gossip::builder().spawn(endpoint.clone());
    let docs = Docs::persistent(state_root.join("docs"))
        .spawn(endpoint.clone(), (*blobs).clone(), gossip.clone())
        .await?;
    let router = Router::builder(endpoint.clone())
        .accept(BLOBS_ALPN, BlobsProtocol::new(&blobs, None))
        .accept(GOSSIP_ALPN, gossip)
        .accept(DOCS_ALPN, docs.clone())
        .spawn();

    let endpoint_id = endpoint.id().to_string();
    let endpoint_addr = serde_json::to_string(&local_endpoint_addr)?;
    let stdout = tokio::io::stdout();
    let mut output = tokio::io::BufWriter::new(stdout);
    let stdin = tokio::io::stdin();
    let mut input = BufReader::new(stdin);
    let mut line = String::new();
    let mut startup = response(
        "ready",
        &endpoint_id,
        &endpoint_addr,
        Some(namespace),
        None,
        None,
        None,
        None,
        None,
    );
    startup.address_record_seq = Some(address_record_seq);
    startup.address_record_expires_at_unix_ms = Some(address_record_expires_at_unix_ms);
    startup.address_record_published = true;
    output
        .write_all(serde_json::to_string(&startup)?.as_bytes())
        .await?;
    output.write_all(b"\n").await?;
    output.flush().await?;

    let resolver = Resolver::new(dht.clone(), index);
    loop {
        line.clear();
        let read = input.read_line(&mut line).await?;
        if read == 0 {
            break;
        }
        let reply = if line.len() > MAX_IPC_LINE {
            error_response(&endpoint_id, &endpoint_addr, "IPC_FRAME_TOO_LARGE")
        } else {
            match serde_json::from_str::<Request>(&line) {
                Ok(request) => {
                    handle_request(
                        request,
                        &endpoint_id,
                        &endpoint_addr,
                        &resolver,
                        &dht,
                        &docs,
                    )
                    .await
                }
                Err(_) => error_response(&endpoint_id, &endpoint_addr, "IPC_JSON_INVALID"),
            }
        };
        output
            .write_all(serde_json::to_string(&reply)?.as_bytes())
            .await?;
        output.write_all(b"\n").await?;
        output.flush().await?;
    }

    address_refresh.abort();
    drop(publisher);
    router.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::time::{sleep, timeout};

    struct TestNode {
        endpoint: Endpoint,
        router: Router,
        docs: Docs,
        blobs: FsStore,
        gossip: Gossip,
    }

    async fn spawn_test_node(
        state_root: &Path,
        secret: SecretKey,
    ) -> Result<TestNode, Box<dyn std::error::Error>> {
        fs::create_dir_all(state_root)?;
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(secret)
            .relay_mode(RelayMode::Disabled)
            .bind_addr("127.0.0.1:0")?
            .alpns(vec![
                BLOBS_ALPN.to_vec(),
                GOSSIP_ALPN.to_vec(),
                DOCS_ALPN.to_vec(),
            ])
            .bind()
            .await?;
        let blobs = FsStore::load(state_root.join("blobs")).await?;
        fs::create_dir_all(state_root.join("docs"))?;
        let gossip = Gossip::builder().spawn(endpoint.clone());
        let docs = Docs::persistent(state_root.join("docs"))
            .spawn(endpoint.clone(), (*blobs).clone(), gossip.clone())
            .await?;
        let router = Router::builder(endpoint.clone())
            .accept(BLOBS_ALPN, BlobsProtocol::new(&blobs, None))
            .accept(GOSSIP_ALPN, gossip.clone())
            .accept(DOCS_ALPN, docs.clone())
            .spawn();

        Ok(TestNode {
            endpoint,
            router,
            docs,
            blobs,
            gossip,
        })
    }

    #[tokio::test]
    async fn read_only_docs_replica_syncs_and_survives_local_restart()
    -> Result<(), Box<dyn std::error::Error>> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let state_root = std::env::temp_dir().join(format!(
            "iaogpt-iroh-docs-loopback-{}-{nonce}",
            std::process::id()
        ));
        let node_a = spawn_test_node(&state_root.join("a"), SecretKey::generate()).await?;
        let secret_b = SecretKey::generate();
        let node_b = spawn_test_node(&state_root.join("b"), secret_b.clone()).await?;
        println!("loopback-test: both endpoints started");

        let source_doc = node_a.docs.create().await?;
        let author = node_a.docs.author_default().await?;
        let key = "federation/evidence/loopback-test";
        let payload = b"IAOGPT durable read-only replication test payload";
        let expected_hash = source_doc.set_bytes(author, key, payload.to_vec()).await?;
        let ticket = source_doc
            .share(ShareMode::Read, AddrInfoOptions::Addresses)
            .await?;
        let replica = timeout(Duration::from_secs(5), node_b.docs.import(ticket)).await??;
        println!("loopback-test: read-only ticket imported");

        let (replicated_entry, replicated_bytes) = timeout(Duration::from_secs(20), async {
            loop {
                if let Some(entry) = replica.get_exact(author, key, false).await?
                    && node_b.blobs.has(entry.content_hash()).await?
                {
                    let bytes = node_b.blobs.get_bytes(entry.content_hash()).await?;
                    return Ok::<_, Box<dyn std::error::Error>>((entry, bytes));
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await??;
        assert_eq!(replicated_entry.content_hash(), expected_hash);
        assert_eq!(replicated_bytes.as_ref(), payload);
        println!("loopback-test: entry and blob synchronized");
        timeout(Duration::from_secs(5), replica.leave()).await??;

        let namespace = replica.id();
        let TestNode {
            endpoint: old_endpoint,
            router: old_router,
            docs: old_docs,
            blobs: old_blobs,
            gossip: old_gossip,
        } = node_b;
        timeout(Duration::from_secs(5), old_router.shutdown()).await??;
        drop(replica);
        drop(old_docs);
        drop(old_blobs);
        drop(old_gossip);
        drop(old_endpoint);

        let restarted = spawn_test_node(&state_root.join("b"), secret_b).await?;
        let reopened = restarted.docs.open(namespace).await?.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "replica missing after restart",
            )
        })?;
        let persisted_entry = reopened
            .get_exact(author, key, false)
            .await?
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "entry missing after restart")
            })?;
        assert_eq!(persisted_entry.content_hash(), expected_hash);
        let persisted_bytes = restarted.blobs.get_bytes(expected_hash).await?;
        assert_eq!(persisted_bytes.as_ref(), payload);
        timeout(Duration::from_secs(5), reopened.leave()).await??;

        let TestNode {
            endpoint: restarted_endpoint,
            router: restarted_router,
            docs: restarted_docs,
            blobs: restarted_blobs,
            gossip: restarted_gossip,
        } = restarted;
        timeout(Duration::from_secs(5), restarted_router.shutdown()).await??;
        drop(reopened);
        drop(restarted_docs);
        drop(restarted_blobs);
        drop(restarted_gossip);
        drop(restarted_endpoint);

        drop(source_doc);
        let TestNode {
            endpoint: source_endpoint,
            router: source_router,
            docs: source_docs,
            blobs: source_blobs,
            gossip: source_gossip,
        } = node_a;
        timeout(Duration::from_secs(5), source_router.shutdown()).await??;
        drop(source_docs);
        drop(source_blobs);
        drop(source_gossip);
        drop(source_endpoint);
        fs::remove_dir_all(&state_root)?;
        Ok(())
    }

    use n0_mainline::Testnet;

    #[tokio::test]
    async fn signed_endpoint_address_round_trips_through_local_mainline_testnet()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let testnet = Testnet::new(3).await?;

        let mut writer_builder = Dht::builder();
        writer_builder.bootstrap(&testnet.bootstrap);
        let writer = writer_builder.build()?;
        assert!(writer.bootstrapped().await?);

        let mut reader_builder = Dht::builder();
        reader_builder.bootstrap(&testnet.bootstrap);
        let reader = reader_builder.build()?;
        assert!(reader.bootstrapped().await?);

        let secret = SecretKey::generate();
        let signer = SigningKey::from_bytes(&secret.to_bytes());
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(secret)
            .relay_mode(RelayMode::Disabled)
            .bind_addr("127.0.0.1:0")?
            .bind()
            .await?;
        let endpoint_addr = endpoint.addr();
        assert!(!endpoint_addr.addrs.is_empty());

        let (published_seq, published_expiry) =
            publish_endpoint_address(&writer, &signer, &endpoint_addr).await?;
        let (resolved_addr, resolved_seq, resolved_expiry) =
            timeout(Duration::from_secs(10), async {
                loop {
                    match resolve_endpoint_address(&reader, &endpoint.id()).await {
                        Ok(record) => {
                            return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(record);
                        }
                        Err("ADDRESS_RECORD_NOT_FOUND") => {
                            sleep(Duration::from_millis(50)).await;
                        }
                        Err(code) => return Err(std::io::Error::other(code).into()),
                    }
                }
            })
            .await??;

        assert_eq!(resolved_addr, endpoint_addr);
        assert_eq!(resolved_seq, published_seq);
        assert_eq!(resolved_expiry, published_expiry);

        let wrong_signer = SigningKey::from_bytes(&SecretKey::generate().to_bytes());
        let spoofed_record = SignedEndpointAddressRecord {
            schema: ADDRESS_RECORD_SCHEMA.to_owned(),
            endpoint_id: endpoint.id().to_string(),
            endpoint_addr: serde_json::to_string(&endpoint_addr)?,
            issued_at_unix_ms: unix_time_ms()?,
            expires_at_unix_ms: published_expiry,
        };
        let spoofed_value = serde_json::to_vec(&spoofed_record)?;
        let spoofed_item = MutableItem::new(
            &wrong_signer,
            &spoofed_value,
            published_seq.saturating_add(1),
            Some(ADDRESS_RECORD_SALT),
        );
        assert!(matches!(
            validate_endpoint_address_record(&endpoint.id(), &spoofed_item),
            Err("ADDRESS_RECORD_SIGNER_MISMATCH")
        ));

        Ok(())
    }

    #[test]
    fn external_address_config_parses_ipv4_and_ipv6() -> Result<(), Box<dyn std::error::Error>> {
        let addresses =
            parse_external_addresses("203.0.113.10:9000, [2001:db8::1]:9001")?;
        assert_eq!(addresses.len(), 2);
        assert!(addresses[0].is_ipv4());
        assert!(addresses[1].is_ipv6());
        assert!(parse_external_addresses("")?.is_empty());
        Ok(())
    }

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
            "endpoint-id",
            "endpoint-addr",
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert!(!reply.membership_granted);
        assert!(reply.capabilities_granted.is_empty());
    }
}
