use std::{
    collections::{HashMap, HashSet},
    fs,
    str::FromStr,
    sync::{
        atomic::{AtomicU32, Ordering},
        mpsc, Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use crate::{
    protocol::{EdgeCodec, EDGE_FEDERATION_PROTOCOL},
    shard_store::ShardStore,
};
#[cfg(feature = "server-node")]
use crate::dht_record_store::DurableRecordStore;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use futures::StreamExt;
use libp2p::{
    autonat, dcutr, identify, identity, kad, mdns, noise, ping, relay, request_response,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm,
};
use std::path::PathBuf;
use sha3::Digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc as tokio_mpsc;
use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "server-node")]
type EdgeDhtStore = DurableRecordStore;
#[cfg(not(feature = "server-node"))]
type EdgeDhtStore = kad::store::MemoryStore;

#[derive(NetworkBehaviour)]
struct EdgeBehaviour {
    identify: identify::Behaviour,
    mdns: mdns::tokio::Behaviour,
    ping: ping::Behaviour,
    edge: request_response::Behaviour<EdgeCodec>,
    dht: kad::Behaviour<EdgeDhtStore>,
    relay_client: relay::client::Behaviour,
    // Only the standalone server-node binary offers Circuit Relay v2 service.
    // Android remains a relay client and never exposes the phone as a relay.
    #[cfg(feature = "server-node")]
    relay_server: relay::Behaviour,
    autonat: autonat::Behaviour,
    dcutr: dcutr::Behaviour,
}

pub(super) enum HostCommand {
    Dial(String),
    Bootstrap(String),
    EnableRelay(String),
    Request {
        peer_id: String,
        request: serde_json::Value,
        reply: mpsc::SyncSender<Result<(String, serde_json::Value), ()>>,
    },
    FindProviders {
        key: String,
        reply: mpsc::SyncSender<Result<Vec<String>, ()>>,
    },
    Reannounce,
    Stop,
}

struct RuntimeState {
    command_tx: Option<tokio_mpsc::UnboundedSender<HostCommand>>,
    join: Option<JoinHandle<()>>,
    peer_id: String,
    listen_address: String,
    active_connections: Arc<AtomicU32>,
    connected_peer_ids: Arc<Mutex<Vec<String>>>,
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self {
            command_tx: None,
            join: None,
            peer_id: String::new(),
            listen_address: String::new(),
            active_connections: Arc::new(AtomicU32::new(0)),
            connected_peer_ids: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum EdgeNodeError {
    #[error("EDGE_NODE_ALREADY_RUNNING")]
    AlreadyRunning,
    #[error("EDGE_NODE_NOT_RUNNING")]
    NotRunning,
    #[error("EDGE_NODE_START_FAILED")]
    StartFailed,
    #[error("EDGE_NODE_START_TIMEOUT")]
    StartTimeout,
    #[error("EDGE_NODE_INVALID_MULTIADDR")]
    InvalidMultiaddr,
    #[error("EDGE_NODE_DIAL_FAILED")]
    DialFailed,
    #[error("EDGE_NODE_IDENTITY_SEED_INVALID")]
    InvalidIdentitySeed,
    #[error("EDGE_STORAGE_POLICY_REJECTED")]
    StoragePolicyRejected,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct EdgeNodeStatus {
    pub running: bool,
    pub peer_id: String,
    pub listen_address: String,
    pub active_connections: u32,
    pub connected_peer_ids: Vec<String>,
}

#[derive(uniffi::Object)]
pub struct EdgeNode {
    state: Mutex<RuntimeState>,
    identity_seed: Zeroizing<Vec<u8>>,
    storage: Arc<Mutex<Option<StorageConfig>>>,
    peer_cache_path: Mutex<Option<PathBuf>>,
    signed_connection_evidence: Arc<Mutex<Vec<String>>>,
}

#[derive(Clone)]
struct StorageConfig {
    root: PathBuf,
    offered_bytes: u64,
    trusted_manifest_key: [u8; 32],
}

#[uniffi::export]
impl EdgeNode {
    #[uniffi::constructor]
    pub fn new(identity_seed: Vec<u8>) -> Result<Self, EdgeNodeError> {
        if identity_seed.len() != 32 {
            return Err(EdgeNodeError::InvalidIdentitySeed);
        }
        let mut seed_check = identity_seed.clone();
        let validated = identity::Keypair::ed25519_from_bytes(&mut seed_check);
        seed_check.zeroize();
        validated.map_err(|_| EdgeNodeError::InvalidIdentitySeed)?;
        Ok(Self {
            state: Mutex::new(RuntimeState::default()),
            identity_seed: Zeroizing::new(identity_seed),
            storage: Arc::new(Mutex::new(None)),
            peer_cache_path: Mutex::new(None),
            signed_connection_evidence: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Configure an app-private cache of explicitly pinned bootstrap hints.
    /// Cached peers remain untrusted; Noise authenticates every connection.
    pub fn configure_peer_cache(&self, path: String) -> Result<(), EdgeNodeError> {
        let state = self.state.lock().map_err(|_| EdgeNodeError::StartFailed)?;
        if state.join.is_some() {
            return Err(EdgeNodeError::AlreadyRunning);
        }
        let cache_path = PathBuf::from(path);
        if !cache_path.is_absolute() {
            return Err(EdgeNodeError::StoragePolicyRejected);
        }
        if let Some(parent) = cache_path.parent() {
            fs::create_dir_all(parent).map_err(|_| EdgeNodeError::StoragePolicyRejected)?;
        }
        *self
            .peer_cache_path
            .lock()
            .map_err(|_| EdgeNodeError::StoragePolicyRejected)? = Some(cache_path);
        Ok(())
    }

    /// Starts a TCP/QUIC libp2p Swarm with Noise authentication,
    /// Yamux multiplexing, Identify and Ping on a dedicated Tokio thread.
    pub fn start_node(&self) -> Result<EdgeNodeStatus, EdgeNodeError> {
        let mut state = self.state.lock().map_err(|_| EdgeNodeError::StartFailed)?;
        if state.join.is_some() {
            return Err(EdgeNodeError::AlreadyRunning);
        }

        let cached_bootstrap = self
            .peer_cache_path
            .lock()
            .map_err(|_| EdgeNodeError::StartFailed)?
            .as_ref()
            .map(load_bootstrap_cache)
            .unwrap_or_default();
        let peer_cache_path = self
            .peer_cache_path
            .lock()
            .map_err(|_| EdgeNodeError::StartFailed)?
            .clone();
        // Mobile Genesis Solo keeps DHT records in memory: network-only consent
        // does not authorize a persistent DHT database or peer-address cache.
        // Independently operated server nodes may opt into durable DHT storage.
        #[cfg(feature = "server-node")]
        let dht_store_path = {
            let mut dht_identity_seed = self.identity_seed.to_vec();
            let dht_peer_id = identity::Keypair::ed25519_from_bytes(&mut dht_identity_seed)
                .map_err(|_| EdgeNodeError::InvalidIdentitySeed)?
                .public()
                .to_peer_id();
            dht_identity_seed.zeroize();
            let path = peer_cache_path
                .as_ref()
                .map(|path| path.with_extension("kad-record-store.json"))
                .or_else(|| std::env::var_os("IAO_DHT_STORE_PATH").map(PathBuf::from))
                .unwrap_or_else(|| {
                    std::env::current_dir()
                        .unwrap_or_else(|_| PathBuf::from("/"))
                        .join(format!(".state/iaogpt-kad-{dht_peer_id}.json"))
                });
            if !path.is_absolute() {
                return Err(EdgeNodeError::StoragePolicyRejected);
            }
            path
        };
        #[cfg(not(feature = "server-node"))]
        let dht_store_path = PathBuf::new();

        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (command_tx, command_rx) = tokio_mpsc::unbounded_channel();

        let thread_command_tx = command_tx.clone();
        let stop_command_tx = thread_command_tx.clone();
        let active_connections = Arc::clone(&state.active_connections);
        let thread_active_connections = Arc::clone(&active_connections);
        let connected_peer_ids = Arc::clone(&state.connected_peer_ids);
        let thread_connected_peer_ids = Arc::clone(&connected_peer_ids);
        let identity_seed = Zeroizing::new(self.identity_seed.to_vec());
        let storage = Arc::clone(&self.storage);
        let signed_connection_evidence = Arc::clone(&self.signed_connection_evidence);
        let join = thread::Builder::new()
            .name("iaogpt-libp2p-swarm".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(_) => {
                        let _ = ready_tx.send(Err(()));
                        return;
                    }
                };

                runtime.block_on(run_swarm(
                    command_rx,
                    thread_command_tx.clone(),
                    ready_tx,
                    identity_seed,
                    thread_active_connections,
                    thread_connected_peer_ids,
                    storage,
                    signed_connection_evidence,
                    cached_bootstrap,
                    peer_cache_path,
                    dht_store_path,
                ));
            })
            .map_err(|_| EdgeNodeError::StartFailed)?;

        let (peer_id, listen_address) = match ready_rx.recv_timeout(Duration::from_secs(15)) {
            Ok(Ok(value)) => value,
            Ok(Err(())) => {
                let _ = stop_command_tx.send(HostCommand::Stop);
                let _ = join.join();
                return Err(EdgeNodeError::StartFailed);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = stop_command_tx.send(HostCommand::Stop);
                let _ = join.join();
                return Err(EdgeNodeError::StartTimeout);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = join.join();
                return Err(EdgeNodeError::StartFailed);
            }
        };

        state.peer_id = peer_id;
        state.listen_address = listen_address;
        state.active_connections.store(0, Ordering::SeqCst);
        if let Ok(mut peers) = state.connected_peer_ids.lock() {
            peers.clear();
        }
        state.command_tx = Some(command_tx);
        state.join = Some(join);

        Ok(EdgeNodeStatus {
            running: true,
            peer_id: state.peer_id.clone(),
            listen_address: state.listen_address.clone(),
            active_connections: state.active_connections.load(Ordering::SeqCst),
            connected_peer_ids: state
                .connected_peer_ids
                .lock()
                .map(|peers| peers.clone())
                .unwrap_or_default(),
        })
    }

    /// Enables inbound ciphertext storage after explicit owner consent.
    pub fn enable_storage(
        &self,
        root: String,
        offered_bytes: u64,
        trusted_manifest_key_hex: String,
    ) -> Result<(), EdgeNodeError> {
        if offered_bytes == 0 || offered_bytes > crate::MAX_DEVICE_STORAGE_BYTES {
            return Err(EdgeNodeError::StoragePolicyRejected);
        }
        let bytes = decode_hex_key(&trusted_manifest_key_hex)
            .ok_or(EdgeNodeError::StoragePolicyRejected)?;
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| EdgeNodeError::StoragePolicyRejected)?;
        std::fs::create_dir_all(&root).map_err(|_| EdgeNodeError::StoragePolicyRejected)?;
        *self
            .storage
            .lock()
            .map_err(|_| EdgeNodeError::StoragePolicyRejected)? = Some(StorageConfig {
            root: PathBuf::from(root),
            offered_bytes,
            trusted_manifest_key: key,
        });
        // If peers connected before consent was enabled, schedule a provider
        // announcement now. A later connection event retries when no DHT peer
        // is currently available.
        if let Ok(state) = self.state.lock() {
            if let Some(tx) = state.command_tx.as_ref() {
                let _ = tx.send(HostCommand::Reannounce);
            }
        }
        Ok(())
    }

    pub fn disable_storage(&self) -> Result<(), EdgeNodeError> {
        *self
            .storage
            .lock()
            .map_err(|_| EdgeNodeError::StoragePolicyRejected)? = None;
        Ok(())
    }

    /// Dials a peer using a complete libp2p multiaddress.
    pub fn bootstrap_peer(&self, multiaddr: String) -> Result<(), EdgeNodeError> {
        let canonical =
            canonical_bootstrap_address(&multiaddr).ok_or(EdgeNodeError::InvalidMultiaddr)?;
        let state = self.state.lock().map_err(|_| EdgeNodeError::DialFailed)?;
        let command_tx = state.command_tx.as_ref().ok_or(EdgeNodeError::NotRunning)?;
        if let Some(path) = self
            .peer_cache_path
            .lock()
            .map_err(|_| EdgeNodeError::DialFailed)?
            .as_ref()
        {
            // Loopback/private hints are valid one-shot test or local transports,
            // but must never be written to the restart cache. Public hints remain
            // fail-closed if durable cache persistence fails.
            if is_persistable_bootstrap_address(&canonical)
                && !persist_bootstrap_address(path, &canonical)
            {
                return Err(EdgeNodeError::DialFailed);
            }
        }
        command_tx
            .send(HostCommand::Bootstrap(canonical))
            .map_err(|_| EdgeNodeError::DialFailed)
    }

    /// Find authenticated libp2p providers advertising a manifest shard in the DHT.
    pub fn find_shard_providers(
        &self,
        manifest_id: String,
        shard_index: u32,
    ) -> Result<Vec<String>, EdgeNodeError> {
        if manifest_id.len() != 64 || !manifest_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(EdgeNodeError::DialFailed);
        }
        let tx = {
            let state = self.state.lock().map_err(|_| EdgeNodeError::DialFailed)?;
            state.command_tx.clone().ok_or(EdgeNodeError::NotRunning)?
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(HostCommand::FindProviders {
            key: shard_provider_key(&manifest_id, shard_index),
            reply: reply_tx,
        })
        .map_err(|_| EdgeNodeError::DialFailed)?;
        reply_rx
            .recv_timeout(Duration::from_secs(30))
            .map_err(|_| EdgeNodeError::DialFailed)?
            .map_err(|_| EdgeNodeError::DialFailed)
    }

    /// Enable a relay circuit using an explicitly supplied independent relay peer.
    pub fn enable_relay(&self, relay_multiaddr: String) -> Result<(), EdgeNodeError> {
        Multiaddr::from_str(&relay_multiaddr).map_err(|_| EdgeNodeError::InvalidMultiaddr)?;
        if !relay_multiaddr.contains("/p2p/") {
            return Err(EdgeNodeError::InvalidMultiaddr);
        }
        let state = self.state.lock().map_err(|_| EdgeNodeError::DialFailed)?;
        state
            .command_tx
            .as_ref()
            .ok_or(EdgeNodeError::NotRunning)?
            .send(HostCommand::EnableRelay(relay_multiaddr))
            .map_err(|_| EdgeNodeError::DialFailed)
    }

    pub fn dial(&self, multiaddr: String) -> Result<(), EdgeNodeError> {
        Multiaddr::from_str(&multiaddr).map_err(|_| EdgeNodeError::InvalidMultiaddr)?;
        let state = self.state.lock().map_err(|_| EdgeNodeError::DialFailed)?;
        let tx = state.command_tx.as_ref().ok_or(EdgeNodeError::NotRunning)?;
        tx.send(HostCommand::Dial(multiaddr))
            .map_err(|_| EdgeNodeError::DialFailed)
    }

    /// Drain locally signed connection evidence generated during this process lifetime.
    /// Records remain memory-only and are never written to disk by this API.
    pub fn take_signed_connection_evidence(&self) -> Vec<String> {
        self.signed_connection_evidence
            .lock()
            .map(|mut records| std::mem::take(&mut *records))
            .unwrap_or_default()
    }

    /// Perform an authenticated, challenge-bound peer identity exchange.
    /// A valid self-signature yields provisional identity only, never capabilities.
    pub fn authenticate_peer_identity(
        &self,
        peer_id: String,
        network_id: String,
        nonce: String,
        _now: i64,
    ) -> Result<String, EdgeNodeError> {
        if !is_lower_hex_string(&network_id, 64) || !is_lower_hex_string(&nonce, 64) {
            return Err(EdgeNodeError::DialFailed);
        }
        let request = serde_json::json!({
            "type":"edge.peer.hello", "network_id":network_id,
            "nonce":nonce, "protocol_version":"1.0"
        })
        .to_string();
        let response = self.request_peer(peer_id.clone(), request)?;
        let envelope: serde_json::Value =
            serde_json::from_str(&response).map_err(|_| EdgeNodeError::DialFailed)?;
        if envelope.get("peer_id").and_then(|v| v.as_str()) != Some(peer_id.as_str()) {
            return Err(EdgeNodeError::DialFailed);
        }
        let value = envelope.get("response").ok_or(EdgeNodeError::DialFailed)?;
        let descriptor = value
            .get("descriptor")
            .and_then(|v| v.as_str())
            .ok_or(EdgeNodeError::DialFailed)?;
        // Bind the descriptor's self-certified key to the *same* authenticated
        // libp2p peer that delivered this response. A valid descriptor for a
        // different PeerID must never be accepted as the connected peer.
        // Validate freshness at receipt time, not with the caller's timestamp
        // captured before a network round-trip. A one-second boundary crossing
        // must not make a freshly issued remote descriptor appear to be from
        // the future. The caller-supplied timestamp is intentionally not trusted.
        let verification_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if value.get("type").and_then(|v| v.as_str()) != Some("edge.peer.identity")
            || !descriptor_matches_authenticated_peer(descriptor, &peer_id)
            || !crate::self_certifying::verify_self_signed_peer_descriptor(
                descriptor.to_owned(),
                network_id,
                nonce,
                verification_time,
            )
        {
            return Err(EdgeNodeError::DialFailed);
        }
        Ok(descriptor.to_owned())
    }

    fn request_peer(&self, peer_id: String, request_json: String) -> Result<String, EdgeNodeError> {
        let request: serde_json::Value =
            serde_json::from_str(&request_json).map_err(|_| EdgeNodeError::DialFailed)?;
        let tx = {
            let state = self.state.lock().map_err(|_| EdgeNodeError::DialFailed)?;
            state.command_tx.clone().ok_or(EdgeNodeError::NotRunning)?
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(HostCommand::Request {
            peer_id,
            request,
            reply: reply_tx,
        })
        .map_err(|_| EdgeNodeError::DialFailed)?;
        let response = reply_rx
            .recv_timeout(Duration::from_secs(45))
            .map_err(|_| EdgeNodeError::DialFailed)?
            .map_err(|_| EdgeNodeError::DialFailed)?;
        let (authenticated_peer_id, response) = response;
        serde_json::to_string(
            &serde_json::json!({"peer_id":authenticated_peer_id,"response":response}),
        )
        .map_err(|_| EdgeNodeError::DialFailed)
    }

    pub fn store_shard_on_peer(
        &self,
        peer_id: String,
        manifest_json: String,
        shard_index: u32,
        ciphertext: Vec<u8>,
    ) -> Result<String, EdgeNodeError> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        if ciphertext.is_empty() || ciphertext.len() > crate::MAX_FRAME_BYTES / 2 {
            return Err(EdgeNodeError::DialFailed);
        }
        let manifest: serde_json::Value =
            serde_json::from_str(&manifest_json).map_err(|_| EdgeNodeError::DialFailed)?;
        let request = serde_json::json!({
            "type":"edge.shard.store","manifest":manifest.clone(),"shard_index":shard_index,
            "ciphertext":STANDARD.encode(&ciphertext)
        });
        let envelope: serde_json::Value =
            serde_json::from_str(&self.request_peer(peer_id, request.to_string())?)
                .map_err(|_| EdgeNodeError::DialFailed)?;
        let authenticated_peer_id = envelope
            .get("peer_id")
            .and_then(|v| v.as_str())
            .ok_or(EdgeNodeError::DialFailed)?
            .to_owned();
        let response = envelope
            .get("response")
            .cloned()
            .ok_or(EdgeNodeError::DialFailed)?;
        if response.get("type").and_then(|v| v.as_str()) != Some("edge.shard.receipt")
            || response.get("status").and_then(|v| v.as_str()) != Some("AVAILABLE")
        {
            return Err(EdgeNodeError::DialFailed);
        }
        let receipt = response.get("receipt").ok_or(EdgeNodeError::DialFailed)?;
        let receipt_json = serde_json::to_string(receipt).map_err(|_| EdgeNodeError::DialFailed)?;
        let public_key = receipt
            .get("public_key")
            .and_then(|v| v.as_str())
            .ok_or(EdgeNodeError::DialFailed)?;
        let mut unsigned = manifest.clone();
        let unsigned_object = unsigned.as_object_mut().ok_or(EdgeNodeError::DialFailed)?;
        unsigned_object.remove("signature");
        let canonical = serde_json::to_vec(&unsigned).map_err(|_| EdgeNodeError::DialFailed)?;
        use sha2::{Digest, Sha256};
        let manifest_id = format!("{:x}", Sha256::digest(&canonical));
        let shard_hash = format!("{:x}", Sha256::digest(&ciphertext));
        if !crate::verify_replica_receipt(
            receipt_json.clone(),
            public_key.to_owned(),
            manifest_id,
            shard_index,
            shard_hash,
            authenticated_peer_id,
        ) {
            return Err(EdgeNodeError::DialFailed);
        }
        Ok(receipt_json)
    }

    /// Fetch and content-address-verify a publisher-signed manifest from an authenticated peer.
    pub fn fetch_manifest_from_peer(
        &self,
        peer_id: String,
        manifest_id: String,
    ) -> Result<String, EdgeNodeError> {
        if !is_lower_hex_string(&manifest_id, 64) {
            return Err(EdgeNodeError::DialFailed);
        }
        let request = serde_json::json!({
            "type":"edge.manifest.fetch","manifest_id":manifest_id
        });
        let envelope: serde_json::Value =
            serde_json::from_str(&self.request_peer(peer_id.clone(), request.to_string())?)
                .map_err(|_| EdgeNodeError::DialFailed)?;
        if envelope.get("peer_id").and_then(|v| v.as_str()) != Some(peer_id.as_str()) {
            return Err(EdgeNodeError::DialFailed);
        }
        let response = envelope.get("response").ok_or(EdgeNodeError::DialFailed)?;
        if response.get("type").and_then(|v| v.as_str()) != Some("edge.manifest.data")
            || response.get("manifest_id").and_then(|v| v.as_str()) != Some(manifest_id.as_str())
        {
            return Err(EdgeNodeError::DialFailed);
        }
        let manifest = response.get("manifest").ok_or(EdgeNodeError::DialFailed)?;
        let mut unsigned = manifest.clone();
        unsigned
            .as_object_mut()
            .ok_or(EdgeNodeError::DialFailed)?
            .remove("signature")
            .ok_or(EdgeNodeError::DialFailed)?;
        let canonical = serde_json::to_vec(&unsigned).map_err(|_| EdgeNodeError::DialFailed)?;
        use sha2::{Digest, Sha256};
        let actual_id = format!("{:x}", Sha256::digest(&canonical));
        if actual_id != manifest_id {
            return Err(EdgeNodeError::DialFailed);
        }
        serde_json::to_string(manifest).map_err(|_| EdgeNodeError::DialFailed)
    }

    pub fn fetch_shard_from_peer(
        &self,
        peer_id: String,
        manifest_id: String,
        shard_index: u32,
        expected_sha256: String,
        expected_bytes: u64,
    ) -> Result<Vec<u8>, EdgeNodeError> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let request = serde_json::json!({
            "type":"edge.shard.fetch","manifest_id":manifest_id,"shard_index":shard_index
        });
        let envelope: serde_json::Value =
            serde_json::from_str(&self.request_peer(peer_id.clone(), request.to_string())?)
                .map_err(|_| EdgeNodeError::DialFailed)?;
        let authenticated_peer_id = envelope
            .get("peer_id")
            .and_then(|v| v.as_str())
            .ok_or(EdgeNodeError::DialFailed)?;
        if authenticated_peer_id != peer_id {
            return Err(EdgeNodeError::DialFailed);
        }
        let response = envelope
            .get("response")
            .cloned()
            .ok_or(EdgeNodeError::DialFailed)?;
        if response.get("type").and_then(|v| v.as_str()) != Some("edge.shard.data") {
            return Err(EdgeNodeError::DialFailed);
        }
        let encoded = response
            .get("ciphertext")
            .and_then(|v| v.as_str())
            .ok_or(EdgeNodeError::DialFailed)?;
        let ciphertext = STANDARD
            .decode(encoded)
            .map_err(|_| EdgeNodeError::DialFailed)?;
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(&ciphertext)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        if ciphertext.len() as u64 != expected_bytes || digest != expected_sha256 {
            return Err(EdgeNodeError::DialFailed);
        }
        Ok(ciphertext)
    }

    /// Stops the Swarm and joins its runtime thread.
    pub fn stop_node(&self) -> Result<(), EdgeNodeError> {
        let (command_tx, join) = {
            let mut state = self.state.lock().map_err(|_| EdgeNodeError::StartFailed)?;
            let command_tx = state.command_tx.take().ok_or(EdgeNodeError::NotRunning)?;
            let join = state.join.take().ok_or(EdgeNodeError::NotRunning)?;
            (command_tx, join)
        };
        let _ = command_tx.send(HostCommand::Stop);
        join.join().map_err(|_| EdgeNodeError::StartFailed)?;
        let mut state = self.state.lock().map_err(|_| EdgeNodeError::StartFailed)?;
        state.peer_id.clear();
        state.listen_address.clear();
        state.active_connections.store(0, Ordering::SeqCst);
        if let Ok(mut peers) = state.connected_peer_ids.lock() {
            peers.clear();
        }
        Ok(())
    }

    pub fn status(&self) -> EdgeNodeStatus {
        let state = self.state.lock().expect("edge node state poisoned");
        EdgeNodeStatus {
            running: state.join.is_some(),
            peer_id: state.peer_id.clone(),
            listen_address: state.listen_address.clone(),
            active_connections: state.active_connections.load(Ordering::SeqCst),
            connected_peer_ids: state
                .connected_peer_ids
                .lock()
                .map(|peers| peers.clone())
                .unwrap_or_default(),
        }
    }
}

fn handle_edge_request(
    request: serde_json::Value,
    local_peer: &PeerId,
    identity_seed: &[u8],
    storage: &Arc<Mutex<Option<StorageConfig>>>,
) -> serde_json::Value {
    handle_edge_request_from_peer(request, local_peer, local_peer, identity_seed, storage)
}

fn handle_edge_request_from_peer(
    request: serde_json::Value,
    remote_peer: &PeerId,
    local_peer: &PeerId,
    identity_seed: &[u8],
    storage: &Arc<Mutex<Option<StorageConfig>>>,
) -> serde_json::Value {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
    use sha2::{Digest, Sha256};

    if request.get("type").and_then(|v| v.as_str()) == Some("edge.peer.hello") {
        // Keep the v1 admission envelope closed: accepting unknown fields here
        // would let implementations silently disagree about security semantics.
        if request.as_object().map(|fields| fields.len()) != Some(4) {
            return serde_json::json!({"type":"error","code":"PEER_HELLO_SCHEMA_INVALID"});
        }
        let Some(network_id) = request.get("network_id").and_then(|v| v.as_str()) else {
            return serde_json::json!({"type":"error","code":"PEER_HELLO_NETWORK_ID_REQUIRED"});
        };
        if !is_supported_mesh_network(network_id) {
            return serde_json::json!({"type":"error","code":"PEER_HELLO_NETWORK_ID_UNSUPPORTED"});
        }
        let Some(nonce) = request.get("nonce").and_then(|v| v.as_str()) else {
            return serde_json::json!({"type":"error","code":"PEER_HELLO_NONCE_REQUIRED"});
        };
        if !is_lower_hex_string(nonce, 64) {
            return serde_json::json!({"type":"error","code":"PEER_HELLO_NONCE_INVALID"});
        }
        let Some(protocol) = request.get("protocol_version").and_then(|v| v.as_str()) else {
            return serde_json::json!({"type":"error","code":"PEER_HELLO_PROTOCOL_REQUIRED"});
        };
        if protocol != "1.0" {
            return serde_json::json!({"type":"error","code":"PEER_HELLO_PROTOCOL_UNSUPPORTED"});
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let descriptor = crate::self_certifying::create_self_signed_peer_descriptor(
            identity_seed.to_vec(),
            network_id.to_owned(),
            protocol.to_owned(),
            now,
            now + 300,
            nonce.to_owned(),
            true,
            false,
            0,
        );
        return match descriptor {
            Ok(descriptor) => {
                serde_json::json!({"type":"edge.peer.identity","descriptor":descriptor,"network_id":network_id})
            }
            Err(_) => serde_json::json!({"type":"error","code":"PEER_IDENTITY_DESCRIPTOR_FAILED"}),
        };
    }
    if request.get("type").and_then(|value| value.as_str()) == Some("edge.peer.evidence") {
        if request.as_object().map(|fields| fields.len()) != Some(2) {
            return serde_json::json!({"type":"error","code":"PEER_EVIDENCE_SCHEMA_INVALID"});
        }
        let Some(serialized) = request.get("evidence").and_then(|value| value.as_str()) else {
            return serde_json::json!({"type":"error","code":"PEER_EVIDENCE_REQUIRED"});
        };
        return match verify_signed_connection_evidence(serialized, remote_peer, local_peer) {
            Some(digest) => serde_json::json!({
                "type":"edge.peer.evidence.accepted",
                "digest":digest,
                "peer_id":local_peer.to_string()
            }),
            None => serde_json::json!({"type":"error","code":"PEER_EVIDENCE_REJECTED"}),
        };
    }
    let Some(config) = storage.lock().ok().and_then(|v| v.clone()) else {
        return serde_json::json!({"type":"error","code":"EDGE_REPLICATION_UNAVAILABLE"});
    };
    let Ok(seed) = <[u8; 32]>::try_from(identity_seed) else {
        return serde_json::json!({"type":"error","code":"EDGE_IDENTITY_INVALID"});
    };
    let own_key = SigningKey::from_bytes(&seed);
    let own_public = own_key.verifying_key().to_bytes();
    let mut libp2p_seed = seed;
    let Ok(libp2p_keypair) = identity::Keypair::ed25519_from_bytes(&mut libp2p_seed) else {
        return serde_json::json!({"type":"error","code":"EDGE_IDENTITY_INVALID"});
    };
    libp2p_seed.zeroize();
    let own_node_id = libp2p_keypair.public().to_peer_id().to_string();
    // The receipt signer must match this storage host's local authenticated Swarm identity.
    if own_node_id != local_peer.to_string() {
        return serde_json::json!({"type":"error","code":"EDGE_IDENTITY_PEER_BINDING_FAILED"});
    }
    let Ok(store) = ShardStore::open(&config.root, config.offered_bytes) else {
        return serde_json::json!({"type":"error","code":"EDGE_STORAGE_UNAVAILABLE"});
    };
    match request.get("type").and_then(|v| v.as_str()) {
        Some("edge.shard.store") => {
            let Some(manifest) = request.get("manifest").cloned() else {
                return serde_json::json!({"type":"error","code":"EDGE_MANIFEST_INVALID"});
            };
            let Some(index) = request.get("shard_index").and_then(|v| v.as_u64()) else {
                return serde_json::json!({"type":"error","code":"EDGE_SHARD_INDEX_INVALID"});
            };
            let Some(encoded) = request.get("ciphertext").and_then(|v| v.as_str()) else {
                return serde_json::json!({"type":"error","code":"EDGE_SHARD_CIPHERTEXT_INVALID"});
            };
            let Some(public_hex) = manifest.get("signing_public_key").and_then(|v| v.as_str())
            else {
                return serde_json::json!({"type":"error","code":"EDGE_MANIFEST_INVALID"});
            };
            let Some(publisher_bytes) = decode_hex_key(public_hex) else {
                return serde_json::json!({"type":"error","code":"EDGE_MANIFEST_INVALID"});
            };
            if publisher_bytes.as_slice() != config.trusted_manifest_key {
                return serde_json::json!({"type":"error","code":"EDGE_MANIFEST_SIGNER_NOT_TRUSTED"});
            }
            let Some(signature_b64) = manifest.get("signature").and_then(|v| v.as_str()) else {
                return serde_json::json!({"type":"error","code":"EDGE_MANIFEST_SIGNATURE_INVALID"});
            };
            let (Ok(signature_raw), Ok(publisher_array)) = (
                STANDARD.decode(signature_b64),
                <[u8; 32]>::try_from(publisher_bytes.as_slice()),
            ) else {
                return serde_json::json!({"type":"error","code":"EDGE_MANIFEST_SIGNATURE_INVALID"});
            };
            let (Ok(signature), Ok(publisher)) = (
                Signature::from_slice(&signature_raw),
                VerifyingKey::from_bytes(&publisher_array),
            ) else {
                return serde_json::json!({"type":"error","code":"EDGE_MANIFEST_SIGNATURE_INVALID"});
            };
            let mut unsigned = manifest.clone();
            let Some(object) = unsigned.as_object_mut() else {
                return serde_json::json!({"type":"error","code":"EDGE_MANIFEST_INVALID"});
            };
            object.remove("signature");
            let Ok(canonical) = serde_json::to_vec(&unsigned) else {
                return serde_json::json!({"type":"error","code":"EDGE_MANIFEST_INVALID"});
            };
            let mut signed = b"IAOGPT_EDGE_SHARD_MANIFEST_V1\0".to_vec();
            signed.extend_from_slice(&canonical);
            if publisher.verify(&signed, &signature).is_err()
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
                return serde_json::json!({"type":"error","code":"EDGE_MANIFEST_SIGNATURE_INVALID"});
            }
            let Some(shards) = manifest.get("shards").and_then(|v| v.as_array()) else {
                return serde_json::json!({"type":"error","code":"EDGE_MANIFEST_INVALID"});
            };
            let Some(entry) = shards.get(index as usize) else {
                return serde_json::json!({"type":"error","code":"EDGE_SHARD_INDEX_INVALID"});
            };
            let (Some(hash), Some(size)) = (
                entry.get("sha256").and_then(|v| v.as_str()),
                entry.get("bytes").and_then(|v| v.as_u64()),
            ) else {
                return serde_json::json!({"type":"error","code":"EDGE_MANIFEST_INVALID"});
            };
            let Ok(ciphertext) = STANDARD.decode(encoded) else {
                return serde_json::json!({"type":"error","code":"EDGE_SHARD_CIPHERTEXT_INVALID"});
            };
            let manifest_id = format!("{:x}", Sha256::digest(&canonical));
            if store
                .put_manifest(
                    &manifest_id,
                    &serde_json::to_string(&manifest).unwrap_or_default(),
                )
                .is_err()
                || store
                    .put(&manifest_id, index as u32, hash, size, &ciphertext)
                    .is_err()
            {
                return serde_json::json!({"type":"error","code":"EDGE_SHARD_STORE_REJECTED"});
            }
            let mut receipt = serde_json::json!({
                "schema":"iaogpt-edge-replica-receipt", "version":1,
                "manifest_id":manifest_id, "shard_index":index,
                "shard_sha256":hash, "peer_id":own_node_id,
                "public_key":own_public.iter().map(|b|format!("{b:02x}")).collect::<String>(),
                "stored_at":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
            });
            let canonical_receipt = serde_json::to_vec(&receipt).unwrap_or_default();
            let mut message = b"IAOGPT_EDGE_REPLICA_RECEIPT_V1\0".to_vec();
            message.extend_from_slice(&canonical_receipt);
            let signature = own_key.sign(&message);
            receipt["signature"] = serde_json::Value::String(
                signature
                    .to_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
            );
            serde_json::json!({"type":"edge.shard.receipt","status":"AVAILABLE","receipt":receipt})
        }
        Some("edge.manifest.fetch") => {
            let Some(manifest_id) = request.get("manifest_id").and_then(|v| v.as_str()) else {
                return serde_json::json!({"type":"error","code":"EDGE_MANIFEST_ID_REQUIRED"});
            };
            match store.get_manifest(manifest_id) {
                Ok(manifest_json) => {
                    match serde_json::from_str::<serde_json::Value>(&manifest_json) {
                        Ok(manifest) => serde_json::json!({
                            "type":"edge.manifest.data","manifest_id":manifest_id,"manifest":manifest
                        }),
                        Err(_) => {
                            serde_json::json!({"type":"error","code":"EDGE_MANIFEST_INVALID"})
                        }
                    }
                }
                Err(_) => {
                    serde_json::json!({"type":"error","code":"EDGE_MANIFEST_NOT_FOUND_OR_INVALID"})
                }
            }
        }
        Some("edge.shard.fetch") => {
            let (Some(manifest_id), Some(index)) = (
                request.get("manifest_id").and_then(|v| v.as_str()),
                request.get("shard_index").and_then(|v| v.as_u64()),
            ) else {
                return serde_json::json!({"type":"error","code":"EDGE_SHARD_METADATA_REQUIRED"});
            };
            let (hash, size) = match store.get_metadata(manifest_id, index as u32) {
                Ok(metadata) => metadata,
                Err(_) => {
                    return serde_json::json!({"type":"error","code":"EDGE_SHARD_NOT_FOUND_OR_INVALID"})
                }
            };
            match store.get(manifest_id, index as u32, &hash, size) {
                Ok(ciphertext) => serde_json::json!({
                    "type":"edge.shard.data","manifest_id":manifest_id,"shard_index":index,
                    "ciphertext":STANDARD.encode(ciphertext)
                }),
                Err(_) => {
                    serde_json::json!({"type":"error","code":"EDGE_SHARD_NOT_FOUND_OR_INVALID"})
                }
            }
        }
        _ => serde_json::json!({"type":"error","code":"UNSUPPORTED_MESSAGE"}),
    }
}

/// Build a fresh challenge-bound IAOGPT hello for every newly connected peer.
/// The nonce comes from the operating system CSPRNG; failure is fail-closed.
fn automatic_peer_hello() -> Option<(String, String, serde_json::Value)> {
    let network_id =
        crate::self_certifying::derive_mesh_network_id(MESH_GENESIS_MANIFEST.to_owned()).ok()?;
    let mut nonce_bytes = [0u8; 32];
    use rand::RngCore;
    rand::rngs::OsRng.try_fill_bytes(&mut nonce_bytes).ok()?;
    let nonce = nonce_bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let request = serde_json::json!({
        "type":"edge.peer.hello",
        "network_id":network_id,
        "nonce":nonce,
        "protocol_version":"1.0"
    });
    Some((network_id, nonce, request))
}

/// A successful handshake establishes only a provisional peer identity.
/// Capability exchange and task permissions remain separate consent-gated steps.
fn verify_auto_peer_identity(
    response: &serde_json::Value,
    authenticated_peer: &PeerId,
    expected_network_id: &str,
    nonce: &str,
) -> bool {
    let Some(descriptor) = response.get("descriptor").and_then(|value| value.as_str()) else {
        return false;
    };
    let Some(network_id) = response.get("network_id").and_then(|value| value.as_str()) else {
        return false;
    };
    if response.get("type").and_then(|value| value.as_str()) != Some("edge.peer.identity")
        || network_id != expected_network_id
        || !is_supported_mesh_network(network_id)
        || !descriptor_matches_authenticated_peer(descriptor, &authenticated_peer.to_string())
    {
        return false;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    crate::self_certifying::verify_self_signed_peer_descriptor(
        descriptor.to_owned(),
        network_id.to_owned(),
        nonce.to_owned(),
        now,
    )
}

fn is_lower_hex_string(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

const MESH_GENESIS_MANIFEST: &str =
    r#"{"crypto":"ed25519","network":"opaque-peer-mesh","protocol":1}"#;

fn is_supported_mesh_network(network_id: &str) -> bool {
    crate::self_certifying::derive_mesh_network_id(MESH_GENESIS_MANIFEST.to_owned())
        .map(|expected| expected == network_id)
        .unwrap_or(false)
}

fn descriptor_matches_authenticated_peer(
    descriptor_json: &str,
    authenticated_peer_id: &str,
) -> bool {
    let Ok(descriptor) = serde_json::from_str::<serde_json::Value>(descriptor_json) else {
        return false;
    };
    descriptor
        .get("peer_id")
        .and_then(serde_json::Value::as_str)
        == Some(authenticated_peer_id)
}

fn is_valid_onion_v3_hostname(hostname: &str) -> bool {
    if hostname.len() != 56 {
        return false;
    }
    let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut decoded = Vec::with_capacity(35);
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for byte in hostname.bytes() {
        let Some(value) = alphabet.iter().position(|candidate| *candidate == byte) else {
            return false;
        };
        accumulator = (accumulator << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            decoded.push((accumulator >> bits) as u8);
            accumulator &= (1u32 << bits).saturating_sub(1);
        }
    }
    if decoded.len() != 35 || decoded[34] != 3 {
        return false;
    }
    let mut input = b".onion checksum".to_vec();
    input.extend_from_slice(&decoded[..32]);
    input.push(3);
    let checksum = sha3::Sha3_256::digest(&input);
    decoded[32..34] == checksum[..2]
}

fn parse_onion_bootstrap_address(raw: &str) -> Option<(String, u16, PeerId)> {
    let rest = raw.strip_prefix("/onion3/")?;
    let (authority, peer_text) = rest.split_once("/p2p/")?;
    if peer_text.contains('/') {
        return None;
    }
    let (hostname, port_text) = authority.rsplit_once(':')?;
    if !is_valid_onion_v3_hostname(hostname) {
        return None;
    }
    let port = port_text.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some((
        hostname.to_owned(),
        port,
        PeerId::from_str(peer_text).ok()?,
    ))
}

fn configured_onion_peer_address(peer_id: &PeerId) -> Option<String> {
    let path = std::env::var("IAO_TOR_ONION_HOSTNAME_FILE")
        .unwrap_or_else(|_| "/etc/iaogpt/onion-hostname".to_owned());
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    let hostname = trimmed
        .strip_suffix(".onion")
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if !is_valid_onion_v3_hostname(&hostname) {
        return None;
    }
    Some(format!("/onion3/{hostname}:4001/p2p/{peer_id}"))
}

async fn start_tor_onion_bridge(
    onion_hostname: String,
    onion_port: u16,
) -> Result<(u16, tokio::task::JoinHandle<()>), ()> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|_| ())?;
    let local_port = listener.local_addr().map_err(|_| ())?.port();
    let socks_port = std::env::var("IAO_TOR_SOCKS_PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|port| *port != 0)
        .unwrap_or(9050);
    let task = tokio::spawn(async move {
        while let Ok((mut local, _)) = listener.accept().await {
            let hostname = onion_hostname.clone();
            tokio::spawn(async move {
                let handshake = tokio::time::timeout(Duration::from_secs(20), async {
                    let mut socks = TcpStream::connect(("127.0.0.1", socks_port))
                        .await
                        .map_err(|_| ())?;
                    socks.write_all(&[5, 1, 0]).await.map_err(|_| ())?;
                    let mut greeting = [0u8; 2];
                    socks.read_exact(&mut greeting).await.map_err(|_| ())?;
                    if greeting != [5, 0] {
                        return Err(());
                    }
                    let mut request = vec![5, 1, 0, 3, hostname.len() as u8];
                    request.extend_from_slice(hostname.as_bytes());
                    request.extend_from_slice(&onion_port.to_be_bytes());
                    socks.write_all(&request).await.map_err(|_| ())?;
                    let mut response = [0u8; 4];
                    socks.read_exact(&mut response).await.map_err(|_| ())?;
                    if response[0] != 5 || response[1] != 0 || response[2] != 0 {
                        return Err(());
                    }
                    match response[3] {
                        1 => {
                            let mut bound = [0u8; 6];
                            socks.read_exact(&mut bound).await.map_err(|_| ())?;
                        }
                        3 => {
                            let mut length = [0u8; 1];
                            socks.read_exact(&mut length).await.map_err(|_| ())?;
                            let mut bound = vec![0u8; length[0] as usize + 2];
                            socks.read_exact(&mut bound).await.map_err(|_| ())?;
                        }
                        4 => {
                            let mut bound = [0u8; 18];
                            socks.read_exact(&mut bound).await.map_err(|_| ())?;
                        }
                        _ => return Err(()),
                    }
                    Ok::<TcpStream, ()>(socks)
                })
                .await;
                let Ok(Ok(mut socks)) = handshake else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut local, &mut socks).await;
            });
        }
    });
    Ok((local_port, task))
}

fn canonical_bootstrap_address(raw: &str) -> Option<String> {
    if raw.len() > 512 || raw.trim() != raw {
        return None;
    }
    if let Some((hostname, port, peer)) = parse_onion_bootstrap_address(raw) {
        return Some(format!("/onion3/{hostname}:{port}/p2p/{peer}"));
    }
    let address = Multiaddr::from_str(raw).ok()?;
    let components = address.iter().collect::<Vec<_>>();
    let Some(libp2p::multiaddr::Protocol::P2p(peer_id)) = components.last() else {
        return None;
    };
    if components
        .iter()
        .filter(|component| matches!(component, libp2p::multiaddr::Protocol::P2p(_)))
        .count()
        != 1
    {
        return None;
    }
    let canonical = address.to_string();
    PeerId::from_str(&peer_id.to_string()).ok()?;
    Some(canonical)
}

const MAX_CACHED_BOOTSTRAP_PEERS: usize = 32;

// Loopback addresses are valid for one-shot transports (including the local
// Tor SOCKS bridge) but are never useful after process restart.
fn is_persistable_bootstrap_address(address: &str) -> bool {
    let lower = address.to_ascii_lowercase();
    !(lower.starts_with("/onion3/")
        || lower.starts_with("/ip4/0.")
        || lower.starts_with("/ip4/10.")
        || lower.starts_with("/ip4/127.")
        || lower.starts_with("/ip4/169.254.")
        || lower.starts_with("/ip4/192.168.")
        || lower.starts_with("/ip4/224.")
        || lower.starts_with("/ip4/239.")
        || lower.starts_with("/ip4/255.")
        || (lower.starts_with("/ip4/172.")
            && lower
                .split('/')
                .nth(2)
                .and_then(|ip| ip.split('.').nth(1))
                .and_then(|part| part.parse::<u8>().ok())
                .is_some_and(|octet| (16..=31).contains(&octet)))
        || lower.starts_with("/ip6/::/")
        || lower.starts_with("/ip6/::1/")
        || lower.starts_with("/ip6/fc")
        || lower.starts_with("/ip6/fd")
        || lower.starts_with("/ip6/fe8")
        || lower.starts_with("/ip6/fe9")
        || lower.starts_with("/ip6/fea")
        || lower.starts_with("/ip6/feb")
        || lower.starts_with("/ip6/ff")
        || lower.starts_with("/dns/localhost/")
        || lower.starts_with("/dns4/localhost/")
        || lower.starts_with("/dns6/localhost/")
        || lower.contains(".local/"))
}

/// Read optional multi-source bootstrap hints from
/// IAOGPT_BOOTSTRAP_PEERS (comma-separated complete /p2p multiaddresses).
/// Invalid entries, loopback/private addresses and duplicates are rejected
/// by the same canonical validator used by explicit owner-supplied peers.
fn configured_bootstrap_addresses() -> Vec<String> {
    std::env::var("IAOGPT_BOOTSTRAP_PEERS")
        .map(|raw| parse_bootstrap_addresses(&raw))
        .unwrap_or_default()
}

fn parse_bootstrap_addresses(raw: &str) -> Vec<String> {
    let mut result = Vec::new();
    for candidate in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some(canonical) = canonical_bootstrap_address(candidate) else {
            continue;
        };
        if is_persistable_bootstrap_address(&canonical)
            && !result.contains(&canonical)
            && result.len() < MAX_CACHED_BOOTSTRAP_PEERS
        {
            result.push(canonical);
        }
    }
    result
}

// Bind every discovered transport address to the PeerID authenticated by
// Identify. Private/loopback addresses are valid for the live routing table
// (tests, LAN and local relays), but are never written to the durable cache.
fn authenticated_peer_address(address: &Multiaddr, peer_id: &PeerId) -> Option<String> {
    let mut address = address.clone();
    if let Some(libp2p::multiaddr::Protocol::P2p(existing)) = address.iter().last() {
        if existing != *peer_id {
            return None;
        }
    } else {
        address.push(libp2p::multiaddr::Protocol::P2p(peer_id.clone()));
    }
    canonical_bootstrap_address(&address.to_string())
}

fn discovered_peer_address(address: &Multiaddr, peer_id: &PeerId) -> Option<String> {
    let canonical = authenticated_peer_address(address, peer_id)?;
    is_persistable_bootstrap_address(&canonical).then_some(canonical)
}

fn load_bootstrap_cache(path: &PathBuf) -> Vec<String> {
    if fs::metadata(path)
        .map(|metadata| metadata.len() > 16_384)
        .unwrap_or(false)
    {
        return Vec::new();
    }
    let Ok(contents) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut peers = Vec::new();
    for line in contents.lines() {
        let Some(address) = canonical_bootstrap_address(line.trim()) else {
            continue;
        };
        if !is_persistable_bootstrap_address(&address) {
            continue;
        }
        if !peers.contains(&address) {
            peers.push(address);
            if peers.len() == MAX_CACHED_BOOTSTRAP_PEERS {
                break;
            }
        }
    }
    peers
}

fn persist_bootstrap_address(path: &PathBuf, address: &str) -> bool {
    let Some(canonical) = canonical_bootstrap_address(address) else {
        return false;
    };
    if !is_persistable_bootstrap_address(&canonical) {
        return false;
    }
    let mut peers = load_bootstrap_cache(path);
    if !peers.contains(&canonical) {
        if peers.len() >= MAX_CACHED_BOOTSTRAP_PEERS {
            return false;
        }
        peers.push(canonical);
    }
    let mut contents = peers.join("\n");
    if !contents.is_empty() {
        contents.push('\n');
    }
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let temp_path = path.with_extension(format!("tmp-{}-{nonce}", std::process::id()));
    if fs::write(&temp_path, contents).is_err() {
        return false;
    }
    let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&temp_path)
    else {
        let _ = fs::remove_file(&temp_path);
        return false;
    };
    if file.sync_all().is_err() {
        let _ = fs::remove_file(&temp_path);
        return false;
    }
    fs::rename(&temp_path, path).is_ok()
}

fn shard_provider_key(manifest_id: &str, shard_index: u32) -> String {
    format!("/iao/shard/{manifest_id}/{shard_index}")
}

fn decode_hex_key(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 {
        return None;
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).ok())
        .collect()
}

fn build_swarm(
    identity_seed: Vec<u8>,
    dht_store_path: PathBuf,
) -> Result<Swarm<EdgeBehaviour>, ()> {
    let mut seed = Zeroizing::new(identity_seed);
    let keypair = identity::Keypair::ed25519_from_bytes(&mut seed).map_err(|_| ())?;
    seed.zeroize();
    let local_peer_id = keypair.public().to_peer_id();
    #[cfg(not(feature = "server-node"))]
    let _ = &dht_store_path;
    // Server nodes persist their own DHT records. Mobile Genesis Solo uses
    // libp2p's bounded in-memory store so network-only consent never creates
    // a durable DHT database on the phone.
    #[cfg(feature = "server-node")]
    let record_store = DurableRecordStore::open(&dht_store_path, local_peer_id).map_err(|_| ())?;
    #[cfg(not(feature = "server-node"))]
    let record_store = kad::store::MemoryStore::new(local_peer_id);
    let swarm = libp2p::SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(|_| ())?
        .with_quic()
        .with_relay_client(noise::Config::new, yamux::Config::default)
        .map_err(|_| ())?
        .with_behaviour(move |key, relay_client| {
            let local_peer_id = key.public().to_peer_id();
            // Use an IAOGPT-specific Kademlia protocol. The libp2p default
            // is the public IPFS DHT protocol; joining it would mix unrelated
            // routing/provider records with this application's federation.
            // Server-node Kademlia records use a bounded crash-safe store. Mobile
            // nodes use memory-only Kademlia; content remains in the separately
            // consent-gated ShardStore and is never enabled by network consent.
            // No central database or rendezvous service is required.
            const DHT_RECORD_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
            const DHT_REPLICATION_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
            const DHT_PUBLICATION_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
            const DHT_PROVIDER_PUBLICATION_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

            let mdns = mdns::tokio::Behaviour::new(mdns::Config::default(), local_peer_id)
                .expect("mDNS local discovery initialization must succeed");
            let mut dht_config = kad::Config::new(StreamProtocol::new("/iaogpt/kad/1.0.0"));
            dht_config
                .set_record_ttl(Some(DHT_RECORD_TTL))
                .set_replication_interval(Some(DHT_REPLICATION_INTERVAL))
                .set_publication_interval(Some(DHT_PUBLICATION_INTERVAL))
                .set_provider_record_ttl(Some(DHT_RECORD_TTL))
                .set_provider_publication_interval(Some(DHT_PROVIDER_PUBLICATION_INTERVAL));
            let mut dht = kad::Behaviour::with_config(local_peer_id, record_store, dht_config);

            // Only the separately operated server-node binary participates as
            // a DHT server. Mobile devices remain in libp2p's automatic/client
            // mode so NAT-limited phones are not advertised as public routers.
            // Operators must still provide at least one independently reachable
            // seed; this flag does not manufacture public reachability.
            #[cfg(feature = "server-node")]
            dht.set_mode(Some(kad::Mode::Server));

            EdgeBehaviour {
                identify: identify::Behaviour::new(identify::Config::new(
                    "/iao/federation/1.0.0".into(),
                    key.public(),
                )),
                mdns,
                ping: ping::Behaviour::default(),
                dht,
                relay_client,
                #[cfg(feature = "server-node")]
                relay_server: relay::Behaviour::new(local_peer_id, relay::Config::default()),
                autonat: autonat::Behaviour::new(local_peer_id, Default::default()),
                dcutr: dcutr::Behaviour::new(local_peer_id),
                edge: request_response::Behaviour::with_codec(
                    EdgeCodec,
                    [(
                        StreamProtocol::new(EDGE_FEDERATION_PROTOCOL),
                        request_response::ProtocolSupport::Full,
                    )],
                    request_response::Config::default(),
                ),
            }
        })
        .map_err(|_| ())?
        .build();
    Ok(swarm)
}

fn append_signed_connection_evidence(
    identity_seed: &[u8],
    evidence: &Arc<Mutex<Vec<String>>>,
    local_peer_id: &str,
    remote_peer_id: &str,
    network_id: &str,
    nonce: &str,
    transport: &str,
    event_type: &str,
    remote_descriptor: Option<&str>,
) -> Option<String> {
    let seed = <[u8; 32]>::try_from(identity_seed).ok()?;
    let signing_key = SigningKey::from_bytes(&seed);
    let public_key = signing_key.verifying_key().to_bytes();
    let issued_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let local_descriptor = crate::self_certifying::create_self_signed_peer_descriptor(
        identity_seed.to_vec(),
        network_id.to_owned(),
        "1.0".to_owned(),
        issued_at,
        issued_at + 300,
        nonce.to_owned(),
        true,
        false,
        0,
    ).ok()?;
    let body = serde_json::json!({
        "schema": "IAOGPT_GENESIS_CONNECTION_EVIDENCE_V1",
        "event": event_type,
        "local_peer_id": local_peer_id,
        "remote_peer_id": remote_peer_id,
        "network_id": network_id,
        "challenge_nonce": nonce,
        "transport": transport,
        "local_signed_descriptor": local_descriptor,
        "remote_signed_descriptor": remote_descriptor,
        "local_attestation_only": true,
        "issued_at": issued_at,
        "public_key": public_key.iter().map(|byte| format!("{byte:02x}")).collect::<String>()
    });
    let canonical = serde_json::to_vec(&body).ok()?;
    let mut message = b"IAOGPT_GENESIS_CONNECTION_EVIDENCE_V1\0".to_vec();
    message.extend_from_slice(&canonical);
    let signature = signing_key.sign(&message);
    let mut record = body;
    record["signature"] = serde_json::Value::String(
        signature.to_bytes().iter().map(|byte| format!("{byte:02x}")).collect(),
    );
    let serialized = serde_json::to_string(&record).ok()?;
    if let Ok(mut records) = evidence.lock() {
        if records.len() < 256 {
            records.push(serialized.clone());
        }
    }
    Some(serialized)
}

fn decode_evidence_hex(value: &str, expected_bytes: usize) -> Option<Vec<u8>> {
    if value.len() != expected_bytes * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    value.as_bytes().chunks_exact(2).map(|pair| {
        let text = std::str::from_utf8(pair).ok()?;
        u8::from_str_radix(text, 16).ok()
    }).collect()
}

/// Verify the sender's attestation and both nonce-bound peer descriptors.
/// Evidence is accepted only on the already Noise-authenticated connection.
fn verify_signed_connection_evidence(
    serialized: &str,
    sender_peer: &PeerId,
    receiver_peer: &PeerId,
) -> Option<String> {
    use sha2::{Digest, Sha256};

    if serialized.len() > 32 * 1024 {
        return None;
    }
    let record: serde_json::Value = serde_json::from_str(serialized).ok()?;
    let object = record.as_object()?;
    let sender_peer_id = sender_peer.to_string();
    let receiver_peer_id = receiver_peer.to_string();
    if object.len() != 13
        || record.get("schema").and_then(|value| value.as_str())
            != Some("IAOGPT_GENESIS_CONNECTION_EVIDENCE_V1")
        || record.get("local_attestation_only").and_then(|value| value.as_bool()) != Some(true)
        || record.get("local_peer_id").and_then(|value| value.as_str()) != Some(sender_peer_id.as_str())
        || record.get("remote_peer_id").and_then(|value| value.as_str()) != Some(receiver_peer_id.as_str())
    {
        return None;
    }
    let network_id = record.get("network_id")?.as_str()?;
    let nonce = record.get("challenge_nonce")?.as_str()?;
    if !is_supported_mesh_network(network_id) || !is_lower_hex_string(nonce, 64) {
        return None;
    }
    let issued_at = record.get("issued_at")?.as_i64()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if issued_at > now + 60 || now - issued_at > 300 {
        return None;
    }
    let local_descriptor = record.get("local_signed_descriptor")?.as_str()?;
    let remote_descriptor = record.get("remote_signed_descriptor")?.as_str()?;
    if !descriptor_matches_authenticated_peer(local_descriptor, &sender_peer.to_string())
        || !descriptor_matches_authenticated_peer(remote_descriptor, &receiver_peer.to_string())
        || !crate::self_certifying::verify_self_signed_peer_descriptor(
            local_descriptor.to_owned(), network_id.to_owned(), nonce.to_owned(), now,
        )
        || !crate::self_certifying::verify_self_signed_peer_descriptor(
            remote_descriptor.to_owned(), network_id.to_owned(), nonce.to_owned(), now,
        )
    {
        return None;
    }
    let local_descriptor_json: serde_json::Value =
        serde_json::from_str(local_descriptor).ok()?;
    let public_key_hex = record.get("public_key")?.as_str()?;
    if local_descriptor_json.get("public_key").and_then(|value| value.as_str())
        != Some(public_key_hex)
    {
        return None;
    }
    let public_key_bytes = decode_evidence_hex(public_key_hex, 32)?;
    let public_key_array: [u8; 32] = public_key_bytes.try_into().ok()?;
    let verifying_key = VerifyingKey::from_bytes(&public_key_array).ok()?;
    let signature_hex = record.get("signature")?.as_str()?;
    let signature_bytes = decode_evidence_hex(signature_hex, 64)?;
    let signature = Signature::from_slice(&signature_bytes).ok()?;
    let mut unsigned = record.clone();
    unsigned.as_object_mut()?.remove("signature")?;
    let canonical = serde_json::to_vec(&unsigned).ok()?;
    let mut message = b"IAOGPT_GENESIS_CONNECTION_EVIDENCE_V1\0".to_vec();
    message.extend_from_slice(&canonical);
    verifying_key.verify(&message, &signature).ok()?;
    Some(format!("{:x}", Sha256::digest(&canonical)))
}

async fn run_swarm(
    mut command_rx: tokio_mpsc::UnboundedReceiver<HostCommand>,
    command_tx: tokio_mpsc::UnboundedSender<HostCommand>,
    ready_tx: mpsc::SyncSender<Result<(String, String), ()>>,
    identity_seed: Zeroizing<Vec<u8>>,
    active_connections: Arc<AtomicU32>,
    connected_peer_ids: Arc<Mutex<Vec<String>>>,
    storage: Arc<Mutex<Option<StorageConfig>>>,
    signed_connection_evidence: Arc<Mutex<Vec<String>>>,
    cached_bootstrap: Vec<String>,
    peer_cache_path: Option<PathBuf>,
    dht_store_path: PathBuf,
) {
    let mut swarm = match build_swarm(identity_seed.to_vec(), dht_store_path) {
        Ok(swarm) => swarm,
        Err(_) => {
            let _ = ready_tx.send(Err(()));
            return;
        }
    };

    let peer_id = swarm.local_peer_id().to_string();
    let tcp_listen =
        std::env::var("IAO_P2P_TCP_LISTEN").unwrap_or_else(|_| "/ip4/0.0.0.0/tcp/0".to_owned());
    let listen_addr: Multiaddr = match Multiaddr::from_str(&tcp_listen) {
        Ok(addr) => addr,
        Err(_) => {
            let _ = ready_tx.send(Err(()));
            return;
        }
    };
    if swarm.listen_on(listen_addr).is_err() {
        let _ = ready_tx.send(Err(()));
        return;
    }

    // TCP and QUIC listeners provide alternative transports; actual
    // reachability still depends on NAT/firewall conditions.
    let quic_listen = std::env::var("IAO_P2P_QUIC_LISTEN")
        .unwrap_or_else(|_| "/ip4/0.0.0.0/udp/0/quic-v1".to_owned());
    let quic_addr: Multiaddr = match Multiaddr::from_str(&quic_listen) {
        Ok(addr) => addr,
        Err(_) => {
            let _ = ready_tx.send(Err(()));
            return;
        }
    };
    if swarm.listen_on(quic_addr).is_err() {
        let _ = ready_tx.send(Err(()));
        return;
    }

    let mut pending: HashMap<
        request_response::OutboundRequestId,
        (
            PeerId,
            mpsc::SyncSender<Result<(String, serde_json::Value), ()>>,
        ),
    > = HashMap::new();
    // Peers are authenticated automatically after Noise establishes a connection.
    // Successful self-certification is provisional identity only; it grants no capabilities.
    let mut pending_auto_auth: HashMap<
        request_response::OutboundRequestId,
        (PeerId, String, String),
    > = HashMap::new();
    let mut auto_authenticated: HashSet<PeerId> = HashSet::new();
    let mut authenticated_sessions: HashMap<PeerId, (String, String, String)> = HashMap::new();
    let mut transport_paths: HashMap<PeerId, String> = HashMap::new();
    let mut relay_reservation_candidates: HashSet<PeerId> = HashSet::new();
    let mut provider_queries: HashMap<
        kad::QueryId,
        (mpsc::SyncSender<Result<Vec<String>, ()>>, Vec<PeerId>),
    > = HashMap::new();
    let mut addresses = Vec::new();
    let listen_address = loop {
        tokio::select! {
            command = command_rx.recv() => {
                match command {
                    Some(HostCommand::Stop) | None => {
                        let _ = ready_tx.send(Err(()));
                        return;
                    }
                    Some(HostCommand::EnableRelay(address)) => {
                        if let Ok(relay_addr) = Multiaddr::from_str(&address) {
                            let circuit_addr = relay_addr.clone().with(libp2p::multiaddr::Protocol::P2pCircuit);
                            let _ = swarm.dial(relay_addr);
                            let _ = swarm.listen_on(circuit_addr);
                        }
                    }
                    Some(HostCommand::Dial(address)) => {
                        if let Ok(address) = Multiaddr::from_str(&address) { let _ = swarm.dial(address); }
                    }
                    Some(HostCommand::Bootstrap(address)) => {
                        if let Ok(address) = Multiaddr::from_str(&address) {
                            if let Some((peer, _)) = address.to_string().rsplit_once("/p2p/") {
                                if let Ok(peer_id) = PeerId::from_str(address.to_string().rsplit('/').next().unwrap_or_default()) {
                                    if let Ok(peer_addr) = Multiaddr::from_str(peer) {
                                        swarm.behaviour_mut()
                                            .dht
                                            .add_address(&peer_id, peer_addr);
                                        let _ = swarm.behaviour_mut().dht.bootstrap();
                                    }
                                }
                            }
                            let _ = swarm.dial(address);
                        }
                    }
                    Some(HostCommand::Request { peer_id, request, reply }) => {
                        if let Ok(peer) = PeerId::from_str(&peer_id) {
                            pending.insert(swarm.behaviour_mut().edge.send_request(&peer, request), (peer, reply));
                        } else { let _ = reply.send(Err(())); }
                    }
                    Some(HostCommand::Reannounce) => {
                        // Storage may be enabled after peers are already connected.
                        // Re-announce the verified local inventory immediately instead
                        // of waiting for a future ConnectionEstablished event.
                        let config = storage.lock().ok().and_then(|guard| guard.clone());
                        if let Some(config) = config {
                            if let Ok(store) = ShardStore::open(&config.root, config.offered_bytes) {
                                if let Ok(shards) = store.verified_shards(&config.trusted_manifest_key) {
                                    for (manifest_id, shard_index) in shards {
                                        let key = kad::RecordKey::new(
                                            &shard_provider_key(&manifest_id, shard_index)
                                        );
                                        let _ = swarm.behaviour_mut().dht.start_providing(key);
                                    }
                                }
                            }
                        }
                    }
                    Some(HostCommand::FindProviders { key, reply }) => {
                        let query = swarm.behaviour_mut().dht.get_providers(kad::RecordKey::new(&key));
                        provider_queries.insert(query, (reply, Vec::new()));
                    }
                }
            }
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        addresses.push(address.to_string());
                        if addresses.len() == 2 {
                            break addresses.join(" ; ");
                        }
                    }
                    SwarmEvent::ListenerError { .. } => {
                        let _ = ready_tx.send(Err(()));
                        return;
                    }
                    _ => {}
                }
            }
        }
    };

    let local_peer_id = PeerId::from_str(&peer_id).expect("local swarm peer id must be valid");
    let mut bootstrap_addresses = cached_bootstrap;
    // Optional, operator-independent rendezvous hints are supplied as a
    // comma-separated environment variable. Every entry is still an
    // untrusted transport hint: libp2p authenticates the PeerID and the
    // IAOGPT challenge protocol verifies network membership afterwards.
    for configured in configured_bootstrap_addresses() {
        if !bootstrap_addresses.contains(&configured)
            && bootstrap_addresses.len() < MAX_CACHED_BOOTSTRAP_PEERS
        {
            bootstrap_addresses.push(configured.clone());
            if let Some(path) = peer_cache_path.as_ref() {
                let _ = persist_bootstrap_address(path, &configured);
            }
        }
    }
    for cached in &bootstrap_addresses {
        if let Some((peer, _)) = cached.rsplit_once("/p2p/") {
            if let Some(peer_component) = cached.rsplit('/').next() {
                if let (Ok(peer_id), Ok(peer_addr)) =
                    (PeerId::from_str(peer_component), Multiaddr::from_str(peer))
                {
                    swarm.behaviour_mut().dht.add_address(&peer_id, peer_addr);
                    let _ = swarm.behaviour_mut().dht.bootstrap();
                }
            }
        }
        if let Ok(address) = Multiaddr::from_str(cached) {
            let _ = swarm.dial(address);
        }
    }
    // Start several independent Nostr relay subscriptions as replaceable
    // bootstrap transports. Only signed, fresh, public addresses are forwarded
    // to the existing libp2p bootstrap path; relays never authenticate peers.
    let (published_address_tx, published_address_rx) = tokio::sync::watch::channel(None::<String>);
    let (_onion_address_tx, onion_address_rx) =
        tokio::sync::watch::channel(configured_onion_peer_address(&local_peer_id));
    if let Ok(network_id) =
        crate::self_certifying::derive_mesh_network_id(MESH_GENESIS_MANIFEST.to_owned())
    {
        tokio::spawn(crate::nostr_publisher::run(
            Zeroizing::new(identity_seed.to_vec()),
            network_id.clone(),
            published_address_rx,
        ));
        tokio::spawn(crate::nostr_publisher::run(
            Zeroizing::new(identity_seed.to_vec()),
            network_id.clone(),
            onion_address_rx,
        ));
        for relay_url in crate::nostr_discovery::configured_relays() {
            let relay_network_id = network_id.clone();
            let relay_command_tx = command_tx.clone();
            tokio::spawn(async move {
                crate::nostr_discovery::run_relay(relay_url, relay_network_id, relay_command_tx)
                    .await;
            });
        }
    }
    let _ = ready_tx.send(Ok((peer_id, listen_address)));
    let mut bootstrap_retry_tick = tokio::time::interval(Duration::from_secs(5 * 60));
    let mut reannounce_tick = tokio::time::interval(Duration::from_secs(12 * 60 * 60));
    let mut direct_public_address: Option<String> = None;
    let mut relay_public_address: Option<String> = None;
    let mut onion_dial_routes: HashMap<PeerId, Multiaddr> = HashMap::new();
    let mut onion_bridge_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    loop {
        tokio::select! {
            _ = bootstrap_retry_tick.tick() => {
                for cached in &bootstrap_addresses {
                    if let Ok(address) = Multiaddr::from_str(cached) { let _ = swarm.dial(address); }
                }
                for (peer, address) in &onion_dial_routes {
                    if !swarm.is_connected(peer) {
                        let _ = swarm.dial(address.clone());
                    }
                }
                let _ = swarm.behaviour_mut().dht.bootstrap();
            }
            _ = reannounce_tick.tick() => {
                let config = storage.lock().ok().and_then(|guard| guard.clone());
                if let Some(config) = config {
                    if let Ok(store) = ShardStore::open(&config.root, config.offered_bytes) {
                        if let Ok(shards) = store.verified_shards(&config.trusted_manifest_key) {
                            for (manifest_id, shard_index) in shards {
                                let key = kad::RecordKey::new(&shard_provider_key(&manifest_id, shard_index));
                                let _ = swarm.behaviour_mut().dht.start_providing(key);
                            }
                        }
                    }
                }
            }
            command = command_rx.recv() => {
                match command {
                    Some(HostCommand::Stop) | None => break,
                    Some(HostCommand::Dial(address)) => {
                        if let Ok(address) = Multiaddr::from_str(&address) { let _ = swarm.dial(address); }
                    }
                    Some(HostCommand::Bootstrap(address)) => {
                        if let Some((hostname, onion_port, peer_id)) =
                            parse_onion_bootstrap_address(&address)
                        {
                            if peer_id == *swarm.local_peer_id() {
                                continue;
                            }
                            if !onion_dial_routes.contains_key(&peer_id)
                                && onion_dial_routes.len() < MAX_CACHED_BOOTSTRAP_PEERS
                            {
                                if let Ok((local_port, task)) =
                                    start_tor_onion_bridge(hostname, onion_port).await
                                {
                                    if let Ok(peer_addr) = Multiaddr::from_str(&format!(
                                        "/ip4/127.0.0.1/tcp/{local_port}"
                                    )) {
                                        let dial_addr = peer_addr.clone().with(
                                            libp2p::multiaddr::Protocol::P2p(peer_id.clone()),
                                        );
                                        swarm.behaviour_mut().dht.add_address(&peer_id, peer_addr);
                                        onion_dial_routes.insert(peer_id.clone(), dial_addr.clone());
                                        onion_bridge_tasks.push(task);
                                        if !swarm.is_connected(&peer_id) {
                                            let _ = swarm.dial(dial_addr);
                                        }
                                    } else {
                                        task.abort();
                                    }
                                }
                            } else if let Some(route) = onion_dial_routes.get(&peer_id) {
                                if !swarm.is_connected(&peer_id) {
                                    let _ = swarm.dial(route.clone());
                                }
                            }
                            continue;
                        }
                        if let Ok(address) = Multiaddr::from_str(&address) {
                            let canonical = address.to_string();
                            if !bootstrap_addresses.contains(&canonical)
                                && bootstrap_addresses.len() < MAX_CACHED_BOOTSTRAP_PEERS
                            {
                                bootstrap_addresses.push(canonical.clone());
                                if let Some(path) = peer_cache_path.as_ref() {
                                    let _ = persist_bootstrap_address(path, &canonical);
                                }
                            }
                            if let Some((peer, _)) = canonical.rsplit_once("/p2p/") {
                                if let Some(peer_component) = canonical.rsplit('/').next() {
                                    if let Ok(peer_id) = PeerId::from_str(peer_component) {
                                        if let Ok(peer_addr) = Multiaddr::from_str(peer) {
                                            swarm.behaviour_mut().dht.add_address(&peer_id, peer_addr);
                                            let _ = swarm.behaviour_mut().dht.bootstrap();
                                        }
                                    }
                                }
                            }
                            let _ = swarm.dial(address);
                        }
                    }
                    Some(HostCommand::EnableRelay(address)) => {
                        if let Ok(relay_addr) = Multiaddr::from_str(&address) {
                            let circuit_addr = relay_addr
                                .clone()
                                .with(libp2p::multiaddr::Protocol::P2pCircuit);
                            // Dial the explicitly selected relay and request a
                            // reservation by listening on its circuit address.
                            let _ = swarm.dial(relay_addr);
                            let _ = swarm.listen_on(circuit_addr);
                        }
                    }
                    Some(HostCommand::Request { peer_id, request, reply }) => {
                        if let Ok(peer) = PeerId::from_str(&peer_id) {
                            pending.insert(swarm.behaviour_mut().edge.send_request(&peer, request), (peer, reply));
                        } else { let _ = reply.send(Err(())); }
                    }
                    Some(HostCommand::Reannounce) => {
                        let config = storage.lock().ok().and_then(|guard| guard.clone());
                        if let Some(config) = config {
                            if let Ok(store) = ShardStore::open(&config.root, config.offered_bytes) {
                                if let Ok(shards) = store.verified_shards(&config.trusted_manifest_key) {
                                    for (manifest_id, shard_index) in shards {
                                        let key = kad::RecordKey::new(&shard_provider_key(&manifest_id, shard_index));
                                        let _ = swarm.behaviour_mut().dht.start_providing(key);
                                    }
                                }
                            }
                        }
                    }
                    Some(HostCommand::FindProviders { key, reply }) => {
                        let query = swarm.behaviour_mut().dht.get_providers(kad::RecordKey::new(&key));
                        provider_queries.insert(query, (reply, Vec::new()));
                    }
                }
            }
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Autonat(
                        autonat::Event::StatusChanged { new, .. }
                    )) => {
                        match new {
                            autonat::NatStatus::Public(address) => {
                                let local = *swarm.local_peer_id();
                                let public_address = match address.iter().last() {
                                    Some(libp2p::multiaddr::Protocol::P2p(peer)) if peer == local => address,
                                    _ => address.with(libp2p::multiaddr::Protocol::P2p(local)),
                                };
                                direct_public_address = Some(public_address.to_string());
                                let _ = published_address_tx.send(direct_public_address.clone());
                            }
                            autonat::NatStatus::Private | autonat::NatStatus::Unknown => {
                                direct_public_address = None;
                                let _ = published_address_tx.send(relay_public_address.clone());
                            }
                        }
                    }
                    SwarmEvent::NewListenAddr { address, .. }
                        if address.iter().any(|part| matches!(
                            part,
                            libp2p::multiaddr::Protocol::P2pCircuit
                        )) =>
                    {
                        let local = *swarm.local_peer_id();
                        let route = match address.iter().last() {
                            Some(libp2p::multiaddr::Protocol::P2p(peer)) if peer == local => address,
                            _ => address.with(libp2p::multiaddr::Protocol::P2p(local)),
                        };
                        relay_public_address = Some(route.to_string());
                        // Prefer a verified direct public address; retain the relay
                        // route as the automatic fallback while NAT is restrictive.
                        let _ = published_address_tx.send(
                            direct_public_address.clone().or(relay_public_address.clone())
                        );
                    }
                    SwarmEvent::ListenerClosed { addresses, .. }
                        if addresses.iter().any(|address| address.iter().any(|part| matches!(
                            part,
                            libp2p::multiaddr::Protocol::P2pCircuit
                        ))) =>
                    {
                        relay_public_address = None;
                        let _ = published_address_tx.send(direct_public_address.clone());
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Dcutr(event)) => {
                        if let Some((network_id, nonce, remote_descriptor)) = authenticated_sessions.get(&event.remote_peer_id) {
                            if let Some(record) = append_signed_connection_evidence(
                                &identity_seed,
                                &signed_connection_evidence,
                                &swarm.local_peer_id().to_string(),
                                &event.remote_peer_id.to_string(),
                                network_id,
                                nonce,
                                if event.result.is_ok() { "direct" } else { "relay_fallback" },
                                if event.result.is_ok() {
                                    "dcutr_direct_upgrade_succeeded"
                                } else {
                                    "dcutr_direct_upgrade_failed"
                                },
                                Some(remote_descriptor),
                            ) {
                                let request = serde_json::json!({
                                    "type":"edge.peer.evidence",
                                    "evidence":record
                                });
                                let _ = swarm.behaviour_mut().edge.send_request(
                                    &event.remote_peer_id, request,
                                );
                            }
                        }
                        if event.result.is_ok() {
                            eprintln!(
                                "IAOGPT_DCUTR_DIRECT_UPGRADE peer={}",
                                event.remote_peer_id
                            );
                        } else {
                            eprintln!(
                                "IAOGPT_DCUTR_DIRECT_UPGRADE_FAILED peer={}",
                                event.remote_peer_id
                            );
                        }
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Mdns(mdns::Event::Discovered(peers))) => {
                        // LAN discovery is active only while the owner has explicitly started
                        // the network-only node. mDNS hints are never persisted or trusted:
                        // Noise authenticates the advertised PeerID on every dial.
                        for (peer, address) in peers {
                            if peer == local_peer_id { continue; }
                            let address = address.with(libp2p::multiaddr::Protocol::P2p(peer));
                            let _ = swarm.dial(address);
                        }
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Edge(request_response::Event::Message {
                        peer, message: request_response::Message::Request { request, channel, .. }, ..
                    })) => {
                        let response = handle_edge_request_from_peer(
                            request, &peer, &local_peer_id, &identity_seed, &storage,
                        );
                        if response.get("type").and_then(|v| v.as_str()) == Some("edge.shard.receipt") {
                            if let (Some(manifest_id), Some(index)) = (
                                response.get("receipt").and_then(|v| v.get("manifest_id")).and_then(|v| v.as_str()),
                                response.get("receipt").and_then(|v| v.get("shard_index")).and_then(|v| v.as_u64()),
                            ) {
                                let key = kad::RecordKey::new(&shard_provider_key(manifest_id, index as u32));
                                let _ = swarm.behaviour_mut().dht.start_providing(key);
                            }
                        }
                        let _ = swarm.behaviour_mut().edge.send_response(channel, response);
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Edge(request_response::Event::Message {
                        peer, message: request_response::Message::Response { request_id, response }, ..
                    })) => {
                        if let Some((expected_peer, reply)) = pending.remove(&request_id) {
                            if peer == expected_peer {
                                let _ = reply.send(Ok((peer.to_string(), response.clone())));
                            } else {
                                let _ = reply.send(Err(()));
                            }
                        }
                        if let Some((expected_peer, expected_network_id, nonce)) =
                            pending_auto_auth.remove(&request_id)
                        {
                            if peer == expected_peer
                                && verify_auto_peer_identity(
                                    &response,
                                    &peer,
                                    &expected_network_id,
                                    &nonce,
                                )
                            {
                                if auto_authenticated.insert(peer) {
                                    if let Ok(mut peers) = connected_peer_ids.lock() {
                                        let peer_text = peer.to_string();
                                        if !peers.contains(&peer_text) {
                                            peers.push(peer_text);
                                        }
                                    }
                                    active_connections.fetch_add(1, Ordering::SeqCst);
                                }
                                authenticated_sessions.insert(
                                    peer,
                                    (
                                        expected_network_id.clone(),
                                        nonce.clone(),
                                        response.get("descriptor").and_then(|value| value.as_str()).unwrap_or_default().to_owned(),
                                    ),
                                );
                                let path = transport_paths
                                    .get(&peer)
                                    .cloned()
                                    .unwrap_or_else(|| "transport-unclassified".to_owned());
                                if let Some(record) = append_signed_connection_evidence(
                                    &identity_seed,
                                    &signed_connection_evidence,
                                    &swarm.local_peer_id().to_string(),
                                    &peer.to_string(),
                                    &expected_network_id,
                                    &nonce,
                                    &path,
                                    "noise_identity_authenticated",
                                    response.get("descriptor").and_then(|value| value.as_str()),
                                ) {
                                    let request = serde_json::json!({
                                        "type":"edge.peer.evidence",
                                        "evidence":record
                                    });
                                    let _ = swarm.behaviour_mut().edge.send_request(&peer, request);
                                }
                            }
                        }
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Edge(request_response::Event::OutboundFailure { request_id, .. })) => {
                        if let Some((_peer, reply)) = pending.remove(&request_id) { let _ = reply.send(Err(())); }
                        pending_auto_auth.remove(&request_id);
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Dht(kad::Event::OutboundQueryProgressed {
                        id, result: kad::QueryResult::GetProviders(Ok(kad::GetProvidersOk::FoundProviders { providers, .. })), step, ..
                    })) => {
                        if let Some((_, accumulated)) = provider_queries.get_mut(&id) {
                            accumulated.extend(providers);
                            accumulated.sort();
                            accumulated.dedup();
                            if step.last {
                                if let Some((reply, peers)) = provider_queries.remove(&id) {
                                    let _ = reply.send(Ok(peers.into_iter().map(|peer| peer.to_string()).collect()));
                                }
                            }
                        }
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Dht(kad::Event::OutboundQueryProgressed {
                        id, result: kad::QueryResult::GetProviders(Ok(kad::GetProvidersOk::FinishedWithNoAdditionalRecord { .. })), ..
                    })) => {
                        if let Some((reply, peers)) = provider_queries.remove(&id) {
                            let _ = reply.send(Ok(peers.into_iter().map(|peer| peer.to_string()).collect()));
                        }
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Dht(kad::Event::OutboundQueryProgressed {
                        id, result: kad::QueryResult::GetProviders(Err(_)), ..
                    })) => {
                        if let Some((reply, _)) = provider_queries.remove(&id) { let _ = reply.send(Err(())); }
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
                        // Discover relay servers from authenticated Identify protocol
                        // capabilities. Reserve from a bounded set of independent,
                        // publicly reachable peers; never rely on a fixed relay host.
                        let offers_relay = info.protocols.iter().any(|protocol| {
                            protocol.as_ref() == "/libp2p/circuit/relay/0.2.0/hop"
                        });
                        if offers_relay
                            && !relay_reservation_candidates.contains(&peer_id)
                            && relay_reservation_candidates.len() < 3
                        {
                            if let Some(relay_address) = info.listen_addrs.iter().find_map(|advertised| {
                                authenticated_peer_address(advertised, &peer_id)
                                    .and_then(|canonical| Multiaddr::from_str(&canonical).ok())
                                    .filter(crate::nostr_bootstrap::is_public_multiaddr)
                            }) {
                                if command_tx.send(HostCommand::EnableRelay(relay_address.to_string())).is_ok() {
                                    relay_reservation_candidates.insert(peer_id);
                                }
                            }
                        }
                        // Only addresses advertised on an authenticated Identify
                        // stream are eligible for durable discovery persistence.
                        for advertised in info.listen_addrs {
                            let Some(authenticated) =
                                authenticated_peer_address(&advertised, &peer_id)
                            else {
                                continue;
                            };
                            // Kademlia must know the authenticated address even
                            // when it is loopback/private. Filtering those hints
                            // before add_address left isolated test/LAN meshes
                            // connected at transport level but absent from DHT.
                            if let Some((transport, _)) = authenticated.rsplit_once("/p2p/") {
                                if let Ok(transport_address) = Multiaddr::from_str(transport) {
                                    swarm.behaviour_mut().dht.add_address(&peer_id, transport_address);
                                }
                            }
                            // Only publicly routable addresses are restart seeds.
                            if let Some(canonical) = discovered_peer_address(&advertised, &peer_id) {
                                if !bootstrap_addresses.contains(&canonical)
                                    && bootstrap_addresses.len() < MAX_CACHED_BOOTSTRAP_PEERS
                                {
                                    bootstrap_addresses.push(canonical.clone());
                                    if let Some(path) = peer_cache_path.as_ref() {
                                        let _ = persist_bootstrap_address(path, &canonical);
                                    }
                                }
                            }
                        }
                        // Identify supplies the authenticated peer's reachable
                        // addresses; bootstrap now that Kademlia can route to it.
                        let _ = swarm.behaviour_mut().dht.bootstrap();
                    }
                    SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                        let remote_address = endpoint.get_remote_address().to_string();
                        let is_onion_tunnel = onion_dial_routes
                            .get(&peer_id)
                            .is_some_and(|route| {
                                let suffix = format!("/p2p/{peer_id}");
                                route
                                    .to_string()
                                    .strip_suffix(&suffix)
                                    == Some(remote_address.as_str())
                            });
                        let path = if remote_address.contains("/p2p-circuit") {
                            "relay"
                        } else if is_onion_tunnel {
                            "tor_socks5"
                        } else {
                            "direct_or_lan"
                        };
                        transport_paths.insert(peer_id, path.to_owned());
                        if !auto_authenticated.contains(&peer_id)
                            && !pending_auto_auth.values().any(|(peer, _, _)| peer == &peer_id)
                        {
                            if let Some((network_id, nonce, request)) = automatic_peer_hello() {
                                let request_id = swarm.behaviour_mut().edge.send_request(&peer_id, request);
                                pending_auto_auth.insert(request_id, (peer_id, network_id, nonce));
                            }
                        }
                        // A newly authenticated peer may be the first reachable
                        // DHT seed. Bootstrap opportunistically; no fixed server
                        // or rendezvous endpoint is required.
                        let _ = swarm.behaviour_mut().dht.bootstrap();
                        // Re-announce only shards whose persisted ciphertext still
                        // matches their signed manifest metadata after a restart.
                        let config = storage.lock().ok().and_then(|guard| guard.clone());
                        if let Some(config) = config {
                            if let Ok(store) = ShardStore::open(&config.root, config.offered_bytes) {
                                if let Ok(shards) = store.verified_shards(&config.trusted_manifest_key) {
                                    for (manifest_id, shard_index) in shards {
                                        let key = kad::RecordKey::new(
                                            &shard_provider_key(&manifest_id, shard_index)
                                        );
                                        let _ = swarm.behaviour_mut().dht.start_providing(key);
                                    }
                                }
                            }
                        }
                    }
                    SwarmEvent::ConnectionClosed { peer_id, num_established, .. } => {
                        if num_established == 0 {
                            // Provisional authentication is scoped to a live
                            // transport session. A reconnect must perform a
                            // fresh nonce-bound handshake before being counted
                            // as an authenticated IAOGPT peer again.
                            if auto_authenticated.remove(&peer_id) {
                                let _ = active_connections.try_update(
                                    Ordering::SeqCst,
                                    Ordering::SeqCst,
                                    |count| Some(count.saturating_sub(1)),
                                );
                            }
                            authenticated_sessions.remove(&peer_id);
                            transport_paths.remove(&peer_id);
                            pending_auto_auth.retain(|_, (pending_peer, _, _)| pending_peer != &peer_id);
                            if let Ok(mut peers) = connected_peer_ids.lock() {
                                peers.retain(|peer| peer != &peer_id.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn test_dht_store_path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "iaogpt-host-dht-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn swarm_uses_an_iaogpt_specific_kademlia_protocol() {
        // SwarmBuilder::with_tokio requires an active Tokio reactor even
        // when the test only inspects the constructed behaviour.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Tokio test runtime");
        let _runtime_guard = runtime.enter();
        let swarm =
            build_swarm(vec![17u8; 32], test_dht_store_path()).expect("valid test identity");
        assert_eq!(
            swarm.behaviour().dht.protocol_names(),
            &[StreamProtocol::new("/iaogpt/kad/1.0.0")]
        );
    }

    #[cfg(feature = "server-node")]
    #[test]
    fn standalone_server_node_participates_as_a_kademlia_server() {
        // SwarmBuilder::with_tokio requires an active Tokio reactor even
        // when the test only inspects the constructed behaviour.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Tokio test runtime");
        let _runtime_guard = runtime.enter();
        let swarm =
            build_swarm(vec![18u8; 32], test_dht_store_path()).expect("valid test identity");
        assert_eq!(swarm.behaviour().dht.mode(), kad::Mode::Server);
    }

    #[cfg(not(feature = "server-node"))]
    #[test]
    fn mobile_build_does_not_force_kademlia_server_mode() {
        // SwarmBuilder::with_tokio requires an active Tokio reactor even
        // when the test only inspects the constructed behaviour.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Tokio test runtime");
        let _runtime_guard = runtime.enter();
        let swarm =
            build_swarm(vec![18u8; 32], test_dht_store_path()).expect("valid test identity");
        assert_eq!(swarm.behaviour().dht.mode(), kad::Mode::Client);
    }

    #[test]
    fn configured_bootstrap_parser_rejects_invalid_and_deduplicates_hints() {
        let mut seed = [31u8; 32];
        let peer_id = identity::Keypair::ed25519_from_bytes(&mut seed)
            .unwrap()
            .public()
            .to_peer_id();
        let valid = format!("/ip4/8.8.8.8/tcp/4001/p2p/{peer_id}");
        let raw = format!("{valid},invalid,{valid},/ip4/127.0.0.1/tcp/4001/p2p/{peer_id}");
        let parsed = parse_bootstrap_addresses(&raw);
        assert_eq!(parsed, vec![valid]);
    }

    #[test]
    fn canonicalizes_v3_onion_peer_routes_for_local_socks_tunnel() {
        let mut seed = [57u8; 32];
        let peer_id = identity::Keypair::ed25519_from_bytes(&mut seed)
            .unwrap().public().to_peer_id();
        let onion = format!(
            "/onion3/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd:4001/p2p/{peer_id}"
        );
        assert_eq!(canonical_bootstrap_address(&onion), Some(onion.clone()));
        let (hostname, port, parsed_peer) =
            parse_onion_bootstrap_address(&onion).expect("valid v3 onion route");
        assert_eq!(hostname, "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd");
        assert_eq!(port, 4001);
        assert_eq!(parsed_peer, peer_id);
        assert!(parse_onion_bootstrap_address(&onion.replace(":4001", ":0")).is_none());
        assert!(parse_onion_bootstrap_address(&onion.replace("vww6", "xxxx")).is_none());
    }

    #[test]
    fn bootstrap_cache_persists_deduplicated_peer_hints() {
        let root =
            std::env::temp_dir().join(format!("iaogpt-bootstrap-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let path = root.join("peers.txt");
        let mut seed = [7u8; 32];
        let peer_id = identity::Keypair::ed25519_from_bytes(&mut seed)
            .unwrap()
            .public()
            .to_peer_id();
        let address = format!("/ip4/8.8.8.8/tcp/4001/p2p/{peer_id}");
        assert!(persist_bootstrap_address(&path, &address));
        assert!(persist_bootstrap_address(&path, &address));
        assert_eq!(load_bootstrap_cache(&path), vec![address]);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn discovered_peer_addresses_are_bound_to_identify_peer_and_filter_private_ranges() {
        let mut seed = [89u8; 32];
        let peer_id = identity::Keypair::ed25519_from_bytes(&mut seed)
            .unwrap()
            .public()
            .to_peer_id();
        let public = Multiaddr::from_str("/ip4/8.8.8.8/tcp/4001").unwrap();
        assert_eq!(
            discovered_peer_address(&public, &peer_id),
            Some(format!("/ip4/8.8.8.8/tcp/4001/p2p/{peer_id}"))
        );
        let root =
            std::env::temp_dir().join(format!("iaogpt-identify-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let cache = root.join("peers.txt");
        let learned = discovered_peer_address(&public, &peer_id).unwrap();
        assert!(persist_bootstrap_address(&cache, &learned));
        assert_eq!(load_bootstrap_cache(&cache), vec![learned]);

        for private_address in [
            "/ip4/10.1.2.3/tcp/4001",
            "/ip4/172.16.0.1/tcp/4001",
            "/ip4/192.168.1.10/tcp/4001",
            "/ip6/fd00::1/tcp/4001",
            "/ip4/127.0.0.1/tcp/4001",
        ] {
            let private = Multiaddr::from_str(private_address).unwrap();
            let authenticated = authenticated_peer_address(&private, &peer_id)
                .expect("private transport remains usable for live DHT routing");
            assert!(authenticated.ends_with(&format!("/p2p/{peer_id}")));
            assert!(discovered_peer_address(&private, &peer_id).is_none());
        }
        let mut other_seed = [90u8; 32];
        let other_peer_id = identity::Keypair::ed25519_from_bytes(&mut other_seed)
            .unwrap()
            .public()
            .to_peer_id();
        let mismatched =
            Multiaddr::from_str(&format!("/ip4/8.8.8.8/tcp/4001/p2p/{other_peer_id}")).unwrap();
        assert!(discovered_peer_address(&mismatched, &peer_id).is_none());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn bootstrap_cache_never_persists_loopback_transport_addresses() {
        let mut seed = [88u8; 32];
        let peer_id = identity::Keypair::ed25519_from_bytes(&mut seed)
            .unwrap()
            .public()
            .to_peer_id();
        let loopback = format!("/ip4/127.0.0.1/tcp/43210/p2p/{peer_id}");
        assert!(canonical_bootstrap_address(&loopback).is_some());
        assert!(!is_persistable_bootstrap_address(&loopback));
        assert!(!persist_bootstrap_address(
            &std::env::temp_dir().join("iaogpt-loopback-cache.txt"),
            &loopback,
        ));
    }

    #[test]
    fn bootstrap_cache_rejects_missing_or_invalid_peer_identity() {
        assert!(canonical_bootstrap_address("/ip4/127.0.0.1/tcp/4001").is_none());
        assert!(
            canonical_bootstrap_address("/dns4/example.org/tcp/4001/p2p/not-a-peer-id").is_none()
        );
    }

    #[test]
    fn bootstrap_cache_caps_entries_and_ignores_corrupt_lines() {
        let root =
            std::env::temp_dir().join(format!("iaogpt-bootstrap-cache-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let path = root.join("peers.txt");
        let mut contents = String::from("invalid-line\n");
        for index in 0..MAX_CACHED_BOOTSTRAP_PEERS {
            let mut seed = [0u8; 32];
            seed[0] = (index + 1) as u8;
            let peer_id = identity::Keypair::ed25519_from_bytes(&mut seed)
                .unwrap()
                .public()
                .to_peer_id();
            contents.push_str(&format!(
                "/ip4/8.8.8.8/tcp/{}/p2p/{peer_id}\n",
                4001 + index
            ));
        }
        fs::write(&path, contents).unwrap();
        assert_eq!(
            load_bootstrap_cache(&path).len(),
            MAX_CACHED_BOOTSTRAP_PEERS
        );
        let mut seed = [99u8; 32];
        let peer_id = identity::Keypair::ed25519_from_bytes(&mut seed)
            .unwrap()
            .public()
            .to_peer_id();
        let extra = format!("/ip4/1.1.1.1/tcp/4999/p2p/{peer_id}");
        assert!(!persist_bootstrap_address(&path, &extra));
        assert_eq!(
            load_bootstrap_cache(&path).len(),
            MAX_CACHED_BOOTSTRAP_PEERS
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn bootstrap_cache_configuration_is_app_private_and_prestart_only() {
        let root =
            std::env::temp_dir().join(format!("iaogpt-bootstrap-config-{}", std::process::id()));
        let cache = root.join("peers.txt");
        let node = EdgeNode::new(vec![41u8; 32]).unwrap();
        assert!(matches!(
            node.configure_peer_cache("relative/peers.txt".to_owned()),
            Err(EdgeNodeError::StoragePolicyRejected)
        ));
        assert!(node
            .configure_peer_cache(cache.to_string_lossy().into_owned())
            .is_ok());
        let _ = node
            .start_node()
            .expect("node starts with app-private cache");
        assert!(matches!(
            node.configure_peer_cache(cache.to_string_lossy().into_owned()),
            Err(EdgeNodeError::AlreadyRunning)
        ));
        node.stop_node().unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn two_nodes_complete_authenticated_peer_admission_without_storage_consent() {
        let root = test_dht_store_path().with_extension("admission-test");
        let node_a = EdgeNode::new(vec![61u8; 32]).unwrap();
        let node_b = EdgeNode::new(vec![62u8; 32]).unwrap();
        node_a
            .configure_peer_cache(root.join("a-peer-cache.json").to_string_lossy().to_string())
            .unwrap();
        node_b
            .configure_peer_cache(root.join("b-peer-cache.json").to_string_lossy().to_string())
            .unwrap();
        let status_b = node_b.start_node().expect("second P2P node starts");
        let _status_a = node_a.start_node().expect("first P2P node starts");

        let tcp_address = status_b
            .listen_address
            .split(" ; ")
            .find(|address| address.contains("/tcp/"))
            .expect("TCP listener address is published")
            .replace("/ip4/0.0.0.0/", "/ip4/127.0.0.1/");
        let target = format!("{tcp_address}/p2p/{}", status_b.peer_id);
        node_a
            .bootstrap_peer(target)
            .expect("first node dials second PeerID");

        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while node_a.status().active_connections == 0 && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            node_a.status().active_connections > 0,
            "libp2p connection must be established"
        );

        let network_id =
            crate::self_certifying::derive_mesh_network_id(MESH_GENESIS_MANIFEST.to_owned())
                .unwrap();
        let nonce = "c".repeat(64);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let descriptor = node_a
            .authenticate_peer_identity(status_b.peer_id.clone(), network_id, nonce, now)
            .expect("peer self-certification succeeds without shard-storage consent");
        let parsed: serde_json::Value = serde_json::from_str(&descriptor).unwrap();
        assert_eq!(parsed["peer_id"].as_str(), Some(status_b.peer_id.as_str()));

        node_a.stop_node().unwrap();
        node_b.stop_node().unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn signed_connection_evidence_is_bound_to_both_authenticated_peers() {
        let sender_seed = [41u8; 32];
        let receiver_seed = [42u8; 32];
        let mut sender_libp2p_seed = sender_seed;
        let mut receiver_libp2p_seed = receiver_seed;
        let sender_peer = identity::Keypair::ed25519_from_bytes(&mut sender_libp2p_seed)
            .unwrap().public().to_peer_id();
        let receiver_peer = identity::Keypair::ed25519_from_bytes(&mut receiver_libp2p_seed)
            .unwrap().public().to_peer_id();
        let network_id =
            crate::self_certifying::derive_mesh_network_id(MESH_GENESIS_MANIFEST.to_owned())
                .unwrap();
        let nonce = "d".repeat(64);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let local_descriptor = crate::self_certifying::create_self_signed_peer_descriptor(
            sender_seed.to_vec(), network_id.clone(), "1.0".to_owned(),
            now, now + 300, nonce.clone(), true, false, 0,
        ).unwrap();
        let remote_descriptor = crate::self_certifying::create_self_signed_peer_descriptor(
            receiver_seed.to_vec(), network_id.clone(), "1.0".to_owned(),
            now, now + 300, nonce.clone(), true, false, 0,
        ).unwrap();
        let signing_key = SigningKey::from_bytes(&sender_seed);
        let public_key = signing_key.verifying_key().to_bytes()
            .iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let body = serde_json::json!({
            "schema":"IAOGPT_GENESIS_CONNECTION_EVIDENCE_V1",
            "event":"noise_identity_authenticated",
            "local_peer_id":sender_peer.to_string(),
            "remote_peer_id":receiver_peer.to_string(),
            "network_id":network_id,
            "challenge_nonce":nonce,
            "transport":"tcp",
            "local_signed_descriptor":local_descriptor,
            "remote_signed_descriptor":remote_descriptor,
            "local_attestation_only":true,
            "issued_at":now,
            "public_key":public_key
        });
        let canonical = serde_json::to_vec(&body).unwrap();
        let mut message = b"IAOGPT_GENESIS_CONNECTION_EVIDENCE_V1\\0".to_vec();
        message.extend_from_slice(&canonical);
        let signature = signing_key.sign(&message);
        let mut record = body;
        record["signature"] = serde_json::Value::String(
            signature.to_bytes().iter().map(|byte| format!("{byte:02x}")).collect()
        );
        let serialized = serde_json::to_string(&record).unwrap();
        let digest = verify_signed_connection_evidence(
            &serialized, &sender_peer, &receiver_peer
        ).expect("both signed descriptors and sender attestation verify");
        let ack = handle_edge_request_from_peer(
            serde_json::json!({"type":"edge.peer.evidence","evidence":serialized}),
            &sender_peer,
            &receiver_peer,
            &receiver_seed,
            &Arc::new(Mutex::new(None)),
        );
        assert_eq!(ack["type"], "edge.peer.evidence.accepted");
        assert_eq!(ack["digest"], digest);

        let mut tampered = record;
        tampered["transport"] = serde_json::Value::String("quic".to_owned());
        assert!(verify_signed_connection_evidence(
            &serde_json::to_string(&tampered).unwrap(), &sender_peer, &receiver_peer
        ).is_none());
    }

    #[test]
    fn peer_hello_accepts_only_the_compiled_mesh_genesis_id() {
        let expected =
            crate::self_certifying::derive_mesh_network_id(MESH_GENESIS_MANIFEST.to_owned())
                .unwrap();
        assert!(is_supported_mesh_network(&expected));
        assert!(!is_supported_mesh_network(&"a".repeat(64)));
        assert!(!is_supported_mesh_network("not-a-network-id"));
    }

    #[test]
    fn peer_hello_rejects_noncanonical_nonce_and_unknown_fields() {
        let seed = vec![23u8; 32];
        let mut key_seed = [23u8; 32];
        let local_peer = identity::Keypair::ed25519_from_bytes(&mut key_seed)
            .unwrap()
            .public()
            .to_peer_id();
        let storage = Arc::new(Mutex::new(None));
        let network_id =
            crate::self_certifying::derive_mesh_network_id(MESH_GENESIS_MANIFEST.to_owned())
                .unwrap();
        let invalid_nonce = handle_edge_request(
            serde_json::json!({
                "type":"edge.peer.hello","network_id":network_id,
                "nonce":"A".repeat(64),"protocol_version":"1.0"
            }),
            &local_peer,
            &seed,
            &storage,
        );
        assert_eq!(invalid_nonce["code"], "PEER_HELLO_NONCE_INVALID");
        let extra_field = handle_edge_request(
            serde_json::json!({
                "type":"edge.peer.hello","network_id":network_id,
                "nonce":"b".repeat(64),"protocol_version":"1.0","unexpected":true
            }),
            &local_peer,
            &seed,
            &storage,
        );
        assert_eq!(extra_field["code"], "PEER_HELLO_SCHEMA_INVALID");
    }

    #[test]
    fn peer_descriptor_must_match_authenticated_transport_peer() {
        let descriptor = serde_json::json!({
            "peer_id": "12D3KooWExpectedPeer",
            "public_key": "test"
        })
        .to_string();
        assert!(descriptor_matches_authenticated_peer(
            &descriptor,
            "12D3KooWExpectedPeer"
        ));
        assert!(!descriptor_matches_authenticated_peer(
            &descriptor,
            "12D3KooWAttackerPeer"
        ));
        assert!(!descriptor_matches_authenticated_peer(
            "not-json",
            "12D3KooWExpectedPeer"
        ));
    }

    #[test]
    fn dht_provider_keys_are_stable_and_shard_scoped() {
        let manifest = "ab".repeat(32);
        assert_eq!(
            shard_provider_key(&manifest, 0),
            format!("/iao/shard/{manifest}/0")
        );
        assert_ne!(
            shard_provider_key(&manifest, 0),
            shard_provider_key(&manifest, 1)
        );
    }

    #[test]
    fn rejects_receipt_identity_not_matching_local_swarm_peer() {
        let storage = Arc::new(Mutex::new(Some(StorageConfig {
            root: std::env::temp_dir().join("iao-reject-wrong-local-peer"),
            offered_bytes: 500_000,
            trusted_manifest_key: [9u8; 32],
        })));
        let identity_seed = vec![17u8; 32];
        let mut wrong_seed = [18u8; 32];
        let wrong_local_peer = identity::Keypair::ed25519_from_bytes(&mut wrong_seed)
            .unwrap()
            .public()
            .to_peer_id();
        let response = handle_edge_request(
            serde_json::json!({"type":"edge.shard.fetch","manifest_id":"a".repeat(64),"shard_index":0}),
            &wrong_local_peer,
            &identity_seed,
            &storage,
        );
        assert_eq!(response["code"], "EDGE_IDENTITY_PEER_BINDING_FAILED");
    }

    #[test]
    fn signed_store_receipt_and_fetch_round_trip_enforce_owner_quota() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use ed25519_dalek::{Signer, SigningKey};
        use sha2::{Digest, Sha256};

        let publisher = SigningKey::from_bytes(&[31u8; 32]);
        let publisher_public = publisher.verifying_key().to_bytes();
        let public_hex = publisher_public
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let ciphertext = b"opaque AES-GCM ciphertext fixture";
        let shard_hash = format!("{:x}", Sha256::digest(ciphertext));
        let unsigned = serde_json::json!({
            "schema":"iaogpt-encrypted-shards","version":1,"model_version":"test-v1",
            "algorithm":"AES-256-GCM","signing_public_key":public_hex,
            "payload_sha256":"a".repeat(64),"payload_bytes":ciphertext.len(),
            "shard_count":1,
            "shards":[{"index":0,"sha256":shard_hash.clone(),"bytes":ciphertext.len(),
                "plaintext_bytes":1,"aad":"fixture"}],
            "remote_code_execution":false,"private_data_access":false
        });
        let canonical = serde_json::to_vec(&unsigned).unwrap();
        let mut signed = b"IAOGPT_EDGE_SHARD_MANIFEST_V1\0".to_vec();
        signed.extend_from_slice(&canonical);
        let mut manifest = unsigned;
        manifest["signature"] =
            serde_json::Value::String(STANDARD.encode(publisher.sign(&signed).to_bytes()));

        let root = std::env::temp_dir().join(format!("iao-mobile-p2p-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let storage = Arc::new(Mutex::new(Some(StorageConfig {
            root: root.clone(),
            offered_bytes: 500_000,
            trusted_manifest_key: publisher_public,
        })));
        let identity_seed = vec![17u8; 32];
        let store_request = serde_json::json!({
            "type":"edge.shard.store","manifest":manifest,"shard_index":0,
            "ciphertext":STANDARD.encode(ciphertext)
        });
        let mut authenticated_seed = [17u8; 32];
        let authenticated_key =
            identity::Keypair::ed25519_from_bytes(&mut authenticated_seed).unwrap();
        let authenticated_peer = authenticated_key.public().to_peer_id();
        let receipt_response =
            handle_edge_request(store_request, &authenticated_peer, &identity_seed, &storage);
        assert_eq!(receipt_response["type"], "edge.shard.receipt");
        let receipt = receipt_response["receipt"].to_string();
        let own = SigningKey::from_bytes(&[17u8; 32]);
        let own_public = own.verifying_key().to_bytes();
        let own_public_hex = own_public
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let mut own_seed = [17u8; 32];
        let own_libp2p = identity::Keypair::ed25519_from_bytes(&mut own_seed).unwrap();
        let own_node_id = own_libp2p.public().to_peer_id().to_string();
        let manifest_id = format!("{:x}", Sha256::digest(&canonical));
        assert!(crate::verify_replica_receipt(
            receipt,
            own_public_hex,
            manifest_id,
            0,
            shard_hash.clone(),
            own_node_id
        ));

        let fetched = handle_edge_request(
            serde_json::json!({
                "type":"edge.shard.fetch","manifest_id":format!("{:x}",Sha256::digest(&canonical)),
                "shard_index":0
            }),
            &authenticated_peer,
            &identity_seed,
            &storage,
        );
        assert_eq!(fetched["type"], "edge.shard.data");
        assert_eq!(
            STANDARD
                .decode(fetched["ciphertext"].as_str().unwrap())
                .unwrap(),
            ciphertext
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn host_starts_reports_identity_and_stops_cleanly() {
        let node = EdgeNode::new(vec![7; 32]).expect("valid Ed25519 seed");
        let peer_cache = test_dht_store_path().with_extension("peer-cache.json");
        node.configure_peer_cache(peer_cache.to_string_lossy().to_string())
            .unwrap();
        let status = node.start_node().expect("Swarm should start");
        assert!(status.running);
        assert!(!status.peer_id.is_empty());
        assert!(status.listen_address.contains("/tcp/"));
        node.stop_node().expect("Swarm should stop");
        assert!(!node.status().running);
    }

    #[test]
    fn libp2p_identity_is_stable_for_the_same_owner_seed() {
        // SwarmBuilder::with_tokio requires an active Tokio reactor even
        // when the test only inspects the constructed behaviour.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Tokio test runtime");
        let _runtime_guard = runtime.enter();
        let first = build_swarm(vec![9; 32], test_dht_store_path()).expect("first Swarm");
        let second = build_swarm(vec![9; 32], test_dht_store_path()).expect("second Swarm");
        assert_eq!(first.local_peer_id(), second.local_peer_id());
    }

    #[test]
    fn three_swarms_recover_from_a_surviving_replica_after_peer_loss_over_loopback() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use ed25519_dalek::{Signer, SigningKey};
        use sha2::{Digest, Sha256};

        let publisher = SigningKey::from_bytes(&[31u8; 32]);
        let publisher_public = publisher.verifying_key().to_bytes();
        let publisher_hex = publisher_public
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let ciphertext = b"three-node encrypted opaque shard";
        let shard_hash = format!("{:x}", Sha256::digest(ciphertext));
        let unsigned = serde_json::json!({
            "schema":"iaogpt-encrypted-shards","version":1,"model_version":"loopback-mesh-test-v1",
            "algorithm":"AES-256-GCM","signing_public_key":publisher_hex.clone(),
            "payload_sha256":"a".repeat(64),"payload_bytes":ciphertext.len(),
            "shard_count":1,
            "shards":[{"index":0,"sha256":shard_hash,"bytes":ciphertext.len(),
                "plaintext_bytes":1,"aad":"loopback-mesh-fixture"}],
            "remote_code_execution":false,"private_data_access":false
        });
        let canonical = serde_json::to_vec(&unsigned).unwrap();
        let mut signed = b"IAOGPT_EDGE_SHARD_MANIFEST_V1\0".to_vec();
        signed.extend_from_slice(&canonical);
        let mut manifest = unsigned;
        manifest["signature"] =
            serde_json::Value::String(STANDARD.encode(publisher.sign(&signed).to_bytes()));
        let manifest_json = serde_json::to_string(&manifest).unwrap();
        let manifest_id = format!("{:x}", Sha256::digest(&canonical));

        let root = std::env::temp_dir().join(format!(
            "iaogpt-three-swarm-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let backup_root = root.with_extension("backup");
        let receiver = EdgeNode::new(vec![23; 32]).unwrap();
        receiver
            .configure_peer_cache(
                root.join("receiver-peer-cache.json")
                    .to_string_lossy()
                    .to_string(),
            )
            .unwrap();
        let receiver_status = receiver.start_node().expect("receiver Swarm starts");
        receiver
            .enable_storage(
                root.to_string_lossy().into_owned(),
                500_000,
                publisher_hex.clone(),
            )
            .expect("receiver owner explicitly enables storage");

        let backup = EdgeNode::new(vec![29; 32]).unwrap();
        backup
            .configure_peer_cache(
                root.join("backup-peer-cache.json")
                    .to_string_lossy()
                    .to_string(),
            )
            .unwrap();
        let backup_status = backup.start_node().expect("backup Swarm starts");
        backup
            .enable_storage(
                backup_root.to_string_lossy().into_owned(),
                500_000,
                publisher_hex.clone(),
            )
            .expect("backup owner explicitly enables storage");

        let sender = EdgeNode::new(vec![17; 32]).unwrap();
        sender
            .configure_peer_cache(
                root.join("sender-peer-cache.json")
                    .to_string_lossy()
                    .to_string(),
            )
            .unwrap();
        sender.start_node().expect("sender Swarm starts");
        let receiver_tcp = receiver_status
            .listen_address
            .split(" ; ")
            .find(|address| address.contains("/tcp/"))
            .expect("TCP listener address exists");
        let receiver_address = format!(
            "{}/p2p/{}",
            receiver_tcp.replace("/ip4/0.0.0.0", "/ip4/127.0.0.1"),
            receiver_status.peer_id
        );
        let backup_tcp = backup_status
            .listen_address
            .split(" ; ")
            .find(|address| address.contains("/tcp/"))
            .expect("backup TCP listener address exists");
        let backup_address = format!(
            "{}/p2p/{}",
            backup_tcp.replace("/ip4/0.0.0.0", "/ip4/127.0.0.1"),
            backup_status.peer_id
        );
        sender
            .dial(receiver_address)
            .expect("sender dials receiver");
        sender
            .dial(backup_address)
            .expect("sender dials independent backup peer");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        // Wait for both authenticated peer identities, not merely the connection
        // counter: the counter can advance before the status snapshot is observed.
        while {
            let connected = sender.status().connected_peer_ids;
            !(connected.contains(&receiver_status.peer_id)
                && connected.contains(&backup_status.peer_id))
                && std::time::Instant::now() < deadline
        } {
            thread::sleep(Duration::from_millis(25));
        }
        let sender_status = sender.status();
        assert!(
            sender_status.active_connections >= 2,
            "three Swarms establish two authenticated peer connections"
        );
        let connected = sender_status.connected_peer_ids;
        assert!(
            connected.contains(&receiver_status.peer_id),
            "status exposes authenticated receiver PeerID"
        );
        assert!(
            connected.contains(&backup_status.peer_id),
            "status exposes authenticated independent backup PeerID"
        );

        let receipt = sender
            .store_shard_on_peer(
                receiver_status.peer_id.clone(),
                manifest_json.clone(),
                0,
                ciphertext.to_vec(),
            )
            .expect("first remote replica must return a cryptographically verified receipt");
        let receiver_key = SigningKey::from_bytes(&[23u8; 32]);
        let receiver_public = receiver_key.verifying_key().to_bytes();
        let receiver_public_hex = receiver_public
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert!(crate::verify_replica_receipt(
            receipt,
            receiver_public_hex,
            manifest_id.clone(),
            0,
            shard_hash.clone(),
            receiver_status.peer_id.clone()
        ));

        let backup_receipt = sender
            .store_shard_on_peer(
                backup_status.peer_id.clone(),
                manifest_json,
                0,
                ciphertext.to_vec(),
            )
            .expect("second independent replica must return a cryptographically verified receipt");
        let backup_key = SigningKey::from_bytes(&[29u8; 32]);
        let backup_public = backup_key.verifying_key().to_bytes();
        let backup_public_hex = backup_public
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert!(crate::verify_replica_receipt(
            backup_receipt,
            backup_public_hex,
            manifest_id.clone(),
            0,
            shard_hash.clone(),
            backup_status.peer_id.clone()
        ));

        let fetched = sender
            .fetch_shard_from_peer(
                receiver_status.peer_id.clone(),
                manifest_id.clone(),
                0,
                shard_hash.clone(),
                ciphertext.len() as u64,
            )
            .expect("sender fetches and verifies ciphertext from first replica");
        assert_eq!(fetched, ciphertext);
        let backup_fetched = sender
            .fetch_shard_from_peer(
                backup_status.peer_id.clone(),
                manifest_id.clone(),
                0,
                shard_hash.clone(),
                ciphertext.len() as u64,
            )
            .expect("sender fetches and verifies ciphertext from second replica");
        assert_eq!(backup_fetched, ciphertext);

        // Simulate loss of the first storage peer. The separately operated
        // backup Swarm must still serve the same receipt-backed ciphertext.
        receiver.stop_node().unwrap();
        let recovered_from_backup = sender
            .fetch_shard_from_peer(
                backup_status.peer_id.clone(),
                manifest_id.clone(),
                0,
                shard_hash.clone(),
                ciphertext.len() as u64,
            )
            .expect("surviving replica remains fetchable after first peer loss");
        assert_eq!(recovered_from_backup, ciphertext);

        // Restore the first peer with its durable local store and stable identity.
        let restarted_status = receiver
            .start_node()
            .expect("receiver restarts with the same identity");
        assert_eq!(restarted_status.peer_id, receiver_status.peer_id);
        receiver
            .enable_storage(
                root.to_string_lossy().into_owned(),
                500_000,
                publisher_hex.clone(),
            )
            .expect("owner's persisted storage consent is restored explicitly");
        sender.stop_node().unwrap();
        sender.start_node().expect("sender Swarm restarts");
        let restarted_tcp = restarted_status
            .listen_address
            .split(" ; ")
            .find(|address| address.contains("/tcp/"))
            .expect("restarted TCP listener address exists");
        let restarted_address = format!(
            "{}/p2p/{}",
            restarted_tcp.replace("/ip4/0.0.0.0", "/ip4/127.0.0.1"),
            restarted_status.peer_id
        );
        sender
            .dial(restarted_address)
            .expect("sender reconnects to restarted receiver");
        let backup_tcp = backup_status
            .listen_address
            .split(" ; ")
            .find(|address| address.contains("/tcp/"))
            .expect("backup TCP listener address exists");
        sender
            .dial(format!(
                "{}/p2p/{}",
                backup_tcp.replace("/ip4/0.0.0.0", "/ip4/127.0.0.1"),
                backup_status.peer_id
            ))
            .expect("sender reconnects to surviving backup");
        let recovery_deadline = std::time::Instant::now() + Duration::from_secs(10);
        while sender.status().active_connections < 2
            && std::time::Instant::now() < recovery_deadline
        {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            sender.status().active_connections >= 2,
            "sender reconnects to both storage peers"
        );
        #[cfg(feature = "server-node")]
        {
            // Provider announcements are asynchronous: wait for Kademlia's
            // provider records to propagate after both peers reconnect instead
            // of asserting against the first possibly-empty lookup result.
            let provider_deadline = std::time::Instant::now() + Duration::from_secs(15);
            let providers = loop {
                let providers = sender
                    .find_shard_providers(manifest_id.clone(), 0)
                    .expect("DHT provider lookup succeeds after independent peers reconnect");
                if providers.contains(&restarted_status.peer_id)
                    && providers.contains(&backup_status.peer_id)
                {
                    break providers;
                }
                if std::time::Instant::now() >= provider_deadline {
                    break providers;
                }
                thread::sleep(Duration::from_millis(100));
            };
            assert!(
                providers.contains(&restarted_status.peer_id)
                    && providers.contains(&backup_status.peer_id),
                "the DHT must rediscover both independent replicas after restart: {providers:?}"
            );
        }
        let recovered = sender
            .fetch_shard_from_peer(
                restarted_status.peer_id.clone(),
                manifest_id.clone(),
                0,
                shard_hash.clone(),
                ciphertext.len() as u64,
            )
            .expect("persisted ciphertext is fetchable after receiver restart");
        assert_eq!(
            recovered, ciphertext,
            "recovered ciphertext must match exactly"
        );

        // Revocation disables only the revoked node; the second replica survives.
        receiver.disable_storage().unwrap();
        assert!(
            sender
                .fetch_shard_from_peer(
                    restarted_status.peer_id,
                    manifest_id.clone(),
                    0,
                    shard_hash.clone(),
                    ciphertext.len() as u64
                )
                .is_err(),
            "revoked node must stop serving ciphertext"
        );
        let surviving = sender
            .fetch_shard_from_peer(
                backup_status.peer_id,
                manifest_id,
                0,
                shard_hash,
                ciphertext.len() as u64,
            )
            .expect("independent backup remains available after first node revocation");
        assert_eq!(surviving, ciphertext);

        sender.stop_node().unwrap();
        receiver.stop_node().unwrap();
        backup.stop_node().unwrap();
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(backup_root);
    }

    #[test]
    fn bootstrap_address_requires_terminal_valid_peer_id() {
        let mut seed = [19u8; 32];
        let key = identity::Keypair::ed25519_from_bytes(&mut seed).unwrap();
        let peer_id = key.public().to_peer_id();
        let valid = format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer_id}");
        assert_eq!(canonical_bootstrap_address(&valid), Some(valid.clone()));
        assert!(canonical_bootstrap_address("/ip4/127.0.0.1/tcp/4001").is_none());
        assert!(canonical_bootstrap_address("/ip4/127.0.0.1/tcp/4001/p2p/not-a-peer-id").is_none());
        assert!(canonical_bootstrap_address(&format!("{valid}/p2p/{peer_id}")).is_none());
    }

    #[test]
    fn constructor_rejects_invalid_seed_length() {
        assert!(matches!(
            EdgeNode::new(vec![1; 31]),
            Err(EdgeNodeError::InvalidIdentitySeed)
        ));
    }

    #[test]
    fn host_rejects_dial_when_stopped() {
        let node = EdgeNode::new(vec![7; 32]).expect("valid Ed25519 seed");
        assert!(matches!(
            node.dial("/ip4/127.0.0.1/tcp/1234".into()),
            Err(EdgeNodeError::NotRunning)
        ));
    }
}

#[cfg(test)]
mod peer_admission_tests {
    use super::*;
    #[test]
    fn hello_is_signed_without_storage_and_bound_to_nonce_and_libp2p_identity() {
        let seed = [11u8; 32];
        let mut libp2p_seed = seed;
        let keypair = identity::Keypair::ed25519_from_bytes(&mut libp2p_seed).unwrap();
        let local_peer = keypair.public().to_peer_id();
        let network_id =
            crate::self_certifying::derive_mesh_network_id(MESH_GENESIS_MANIFEST.to_owned())
                .expect("compiled mesh genesis manifest is valid");
        let nonce = "b".repeat(64);
        let request = serde_json::json!({
            "type":"edge.peer.hello",
            "network_id":network_id,
            "nonce":nonce,
            "protocol_version":"1.0"
        });
        let response =
            handle_edge_request(request, &local_peer, &seed, &Arc::new(Mutex::new(None)));
        assert_eq!(
            response.get("type").and_then(|v| v.as_str()),
            Some("edge.peer.identity")
        );
        let descriptor = response.get("descriptor").and_then(|v| v.as_str()).unwrap();
        assert!(crate::self_certifying::verify_self_signed_peer_descriptor(
            descriptor.to_owned(),
            network_id.clone(),
            nonce.clone(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64
        ));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(descriptor)
                .unwrap()
                .get("peer_id")
                .and_then(|v| v.as_str()),
            Some(local_peer.to_string().as_str())
        );
        assert!(!crate::self_certifying::verify_self_signed_peer_descriptor(
            descriptor.to_owned(),
            network_id,
            "c".repeat(64),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64
        ));
    }

    #[test]
    fn automatic_handshake_uses_os_nonce_and_verifies_only_matching_peer() {
        let (network_id, nonce, request) = automatic_peer_hello().expect("OS CSPRNG available");
        assert_eq!(
            request.get("type").and_then(|v| v.as_str()),
            Some("edge.peer.hello")
        );
        assert_eq!(
            request.get("network_id").and_then(|v| v.as_str()),
            Some(network_id.as_str())
        );
        assert_eq!(
            request.get("nonce").and_then(|v| v.as_str()),
            Some(nonce.as_str())
        );
        assert!(is_lower_hex_string(&nonce, 64));

        let seed = [29u8; 32];
        let mut peer_seed = seed;
        let peer = identity::Keypair::ed25519_from_bytes(&mut peer_seed)
            .unwrap()
            .public()
            .to_peer_id();
        let response = handle_edge_request(request, &peer, &seed, &Arc::new(Mutex::new(None)));
        assert!(verify_auto_peer_identity(
            &response,
            &peer,
            &network_id,
            &nonce
        ));
        assert!(!verify_auto_peer_identity(
            &response,
            &peer,
            &network_id,
            &"0".repeat(64)
        ));
        assert!(!verify_auto_peer_identity(
            &response,
            &peer,
            "different-network",
            &nonce
        ));

        let other_peer = identity::Keypair::ed25519_from_bytes(&mut [31u8; 32])
            .unwrap()
            .public()
            .to_peer_id();
        assert!(!verify_auto_peer_identity(
            &response,
            &other_peer,
            &network_id,
            &nonce
        ));
    }
}
