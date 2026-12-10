use std::{
    collections::{HashMap, HashSet},
    fs,
    str::FromStr,
    sync::{
        atomic::{AtomicU32, Ordering},
        mpsc, Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::{
    dht_record_store::DurableRecordStore,
    protocol::{EdgeCodec, EDGE_FEDERATION_PROTOCOL},
    shard_store::ShardStore,
};
use futures::StreamExt;
use libp2p::{
    autonat, dcutr, identify, identity, kad, mdns, noise, ping, relay, request_response,
    swarm::{
        dial_opts::{DialOpts, PeerCondition},
        NetworkBehaviour, SwarmEvent,
    },
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm,
};
use std::path::PathBuf;
use tokio::sync::mpsc as tokio_mpsc;
use zeroize::{Zeroize, Zeroizing};

#[derive(NetworkBehaviour)]
struct EdgeBehaviour {
    identify: identify::Behaviour,
    mdns: mdns::tokio::Behaviour,
    ping: ping::Behaviour,
    edge: request_response::Behaviour<EdgeCodec>,
    dht: kad::Behaviour<DurableRecordStore>,
    relay_client: relay::client::Behaviour,
    // Only the standalone server-node binary offers Circuit Relay v2 service.
    // Android remains a relay client and never exposes the phone as a relay.
    #[cfg(feature = "server-node")]
    relay_server: relay::Behaviour,
    autonat: autonat::Behaviour,
    dcutr: dcutr::Behaviour,
}

enum HostCommand {
    Dial(String),
    Bootstrap(String),
    /// Persist discovered addresses only after the remote peer passed the signed IAOGPT challenge.
    AdmitPeer(String),
    EnableRelay(String),
    Request {
        peer_id: String,
        request: serde_json::Value,
        reply: mpsc::SyncSender<Result<(String, serde_json::Value), ()>>,
    },
    FindProviders {
        key: Vec<u8>,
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
        let mut dht_identity_seed = self.identity_seed.to_vec();
        let dht_peer_id = identity::Keypair::ed25519_from_bytes(&mut dht_identity_seed)
            .map_err(|_| EdgeNodeError::InvalidIdentitySeed)?
            .public()
            .to_peer_id();
        dht_identity_seed.zeroize();
        let dht_store_path = peer_cache_path
            .as_ref()
            .map(|path| path.with_extension("kad-record-store.json"))
            .or_else(|| std::env::var_os("IAO_DHT_STORE_PATH").map(PathBuf::from))
            .unwrap_or_else(|| {
                std::env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("/"))
                    .join(format!(".state/iaogpt-kad-{dht_peer_id}.json"))
            });
        if !dht_store_path.is_absolute() {
            return Err(EdgeNodeError::StoragePolicyRejected);
        }

        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (command_tx, command_rx) = tokio_mpsc::unbounded_channel();

        let thread_command_tx = command_tx.clone();
        let active_connections = Arc::clone(&state.active_connections);
        let thread_active_connections = Arc::clone(&active_connections);
        let connected_peer_ids = Arc::clone(&state.connected_peer_ids);
        let thread_connected_peer_ids = Arc::clone(&connected_peer_ids);
        let identity_seed = Zeroizing::new(self.identity_seed.to_vec());
        let storage = Arc::clone(&self.storage);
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
                    ready_tx,
                    identity_seed,
                    thread_active_connections,
                    thread_connected_peer_ids,
                    storage,
                    cached_bootstrap,
                    peer_cache_path,
                    dht_store_path,
                ));
            })
            .map_err(|_| EdgeNodeError::StartFailed)?;

        let (peer_id, listen_address) = match ready_rx.recv_timeout(Duration::from_secs(15)) {
            Ok(Ok(value)) => value,
            Ok(Err(())) => {
                let _ = thread_command_tx.send(HostCommand::Stop);
                let _ = join.join();
                return Err(EdgeNodeError::StartFailed);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = thread_command_tx.send(HostCommand::Stop);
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
            if !persist_bootstrap_address(path, &canonical) {
                return Err(EdgeNodeError::DialFailed);
            }
        }
        command_tx
            .send(HostCommand::Bootstrap(canonical))
            .map_err(|_| EdgeNodeError::DialFailed)
    }

    /// Add several independent public bootstrap peers in one validated operation.
    /// Addresses are untrusted hints; Noise and the signed IAOGPT admission
    /// exchange remain mandatory before a peer is treated as a mesh member.
    pub fn bootstrap_peers(&self, multiaddrs: Vec<String>) -> Result<u32, EdgeNodeError> {
        let canonical = canonical_public_bootstrap_addresses(&multiaddrs)?;
        let state = self.state.lock().map_err(|_| EdgeNodeError::DialFailed)?;
        let command_tx = state.command_tx.as_ref().ok_or(EdgeNodeError::NotRunning)?;
        if let Some(path) = self
            .peer_cache_path
            .lock()
            .map_err(|_| EdgeNodeError::DialFailed)?
            .as_ref()
        {
            if !persist_bootstrap_addresses(path, &canonical) {
                return Err(EdgeNodeError::DialFailed);
            }
        }
        for address in &canonical {
            command_tx
                .send(HostCommand::Bootstrap(address.clone()))
                .map_err(|_| EdgeNodeError::DialFailed)?;
        }
        Ok(canonical.len() as u32)
    }

    /// Find authenticated libp2p providers advertising a manifest shard in the DHT.
    /// Discover untrusted GPT provider candidates using the same rendezvous key as Python.
    /// Discovery never authenticates or admits a peer; request_gpt_reasoning verifies its signed response.
    pub fn find_gpt_providers(&self, network_id: String) -> Result<Vec<String>, EdgeNodeError> {
        let key = gpt_provider_content_key(&network_id)?;
        let tx = {
            let state = self.state.lock().map_err(|_| EdgeNodeError::DialFailed)?;
            state.command_tx.clone().ok_or(EdgeNodeError::NotRunning)?
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(HostCommand::FindProviders {
            key,
            reply: reply_tx,
        })
        .map_err(|_| EdgeNodeError::DialFailed)?;
        reply_rx
            .recv_timeout(Duration::from_secs(30))
            .map_err(|_| EdgeNodeError::DialFailed)?
            .map_err(|_| EdgeNodeError::DialFailed)
    }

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
            key: shard_provider_key(&manifest_id, shard_index).into_bytes(),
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

    /// Dial a discovered multiaddress and complete the network-bound challenge.
    /// The signed announcement is only a hint; this method is the admission gate.
    pub fn connect_and_admit_peer(
        &self,
        multiaddr: String,
        network_id: String,
    ) -> Result<String, EdgeNodeError> {
        let address =
            Multiaddr::from_str(&multiaddr).map_err(|_| EdgeNodeError::InvalidMultiaddr)?;
        let peer_id = match address.iter().last() {
            Some(libp2p::multiaddr::Protocol::P2p(peer)) => peer.to_string(),
            _ => return Err(EdgeNodeError::InvalidMultiaddr),
        };
        // Connection establishment can race request-response substream negotiation,
        // and a remote peer can close the first transport while parallel discovery
        // paths are converging. Retry the signed challenge on a fresh dial rather
        // than treating a transient transport close as a permanent admission failure.
        for attempt in 0..4u32 {
            if let Err(error) = self.dial(address.to_string()) {
                if attempt < 3 {
                    eprintln!(
                        "IAOGPT_ADMISSION_DIAL_RETRY peer={} attempt={} error={:?}",
                        peer_id,
                        attempt + 1,
                        error
                    );
                    thread::sleep(Duration::from_millis(150 * (attempt + 1) as u64));
                    continue;
                }
                return Err(error);
            }
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                if self.status().connected_peer_ids.contains(&peer_id) {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_err(|_| EdgeNodeError::DialFailed)?;
                    let issued_at = now.as_secs() as i64;
                    let mut digest = sha2::Sha256::new();
                    use sha2::Digest;
                    digest.update(b"IAOGPT-ADMISSION-NONCE-V1\0");
                    digest.update(self.identity_seed.as_slice());
                    digest.update(peer_id.as_bytes());
                    digest.update(now.as_nanos().to_be_bytes());
                    let nonce = digest
                        .finalize()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>();
                    match self.authenticate_peer_identity(
                        peer_id.clone(),
                        network_id.clone(),
                        nonce,
                        issued_at,
                    ) {
                        Ok(descriptor) => return Ok(descriptor),
                        Err(error) if attempt < 3 => {
                            eprintln!(
                                "IAOGPT_ADMISSION_RETRY peer={} attempt={} error={:?}",
                                peer_id,
                                attempt + 1,
                                error
                            );
                            thread::sleep(Duration::from_millis(150 * (attempt + 1) as u64));
                            break;
                        }
                        Err(error) => return Err(error),
                    }
                }
                thread::sleep(Duration::from_millis(25));
            }
            if attempt == 3 {
                return Err(EdgeNodeError::DialFailed);
            }
        }
        Err(EdgeNodeError::DialFailed)
    }

    /// Perform an authenticated, challenge-bound peer identity exchange.
    /// A valid self-signature yields provisional identity only, never capabilities.
    pub fn authenticate_peer_identity(
        &self,
        peer_id: String,
        network_id: String,
        nonce: String,
        now: i64,
    ) -> Result<String, EdgeNodeError> {
        if !is_lower_hex_string(&network_id, 64) || !is_lower_hex_string(&nonce, 64) {
            return Err(EdgeNodeError::DialFailed);
        }
        // Carry the initiator's timestamp inside the challenge. The remote
        // descriptor must use this exact instant, otherwise a request crossing
        // a wall-clock second boundary can appear to have been created in the
        // verifier's future and be rejected nondeterministically.
        let request = serde_json::json!({
            "type":"edge.peer.hello", "network_id":network_id,
            "nonce":nonce, "protocol_version":"1.0", "issued_at":now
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
        if value.get("type").and_then(|v| v.as_str()) != Some("edge.peer.identity")
            || !descriptor_matches_authenticated_peer(descriptor, &peer_id)
            || !crate::self_certifying::verify_self_signed_peer_descriptor(
                descriptor.to_owned(),
                network_id,
                nonce,
                now,
            )
        {
            return Err(EdgeNodeError::DialFailed);
        }
        // Persist discovered addresses only after the signed descriptor has
        // proven membership in this exact IAOGPT network and matched the
        // authenticated libp2p PeerID.
        let tx = {
            let state = self.state.lock().map_err(|_| EdgeNodeError::DialFailed)?;
            state.command_tx.clone().ok_or(EdgeNodeError::NotRunning)?
        };
        tx.send(HostCommand::AdmitPeer(peer_id))
            .map_err(|_| EdgeNodeError::DialFailed)?;
        Ok(descriptor.to_owned())
    }

    /// Request GPT reasoning from an authenticated Python/libp2p federation peer.
    /// The signed one-shot envelope is wire-compatible with the Python stream handler.
    pub fn request_gpt_reasoning(
        &self,
        peer_id: String,
        prompt: String,
        model: String,
    ) -> Result<String, EdgeNodeError> {
        use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
        use sha2::{Digest, Sha256};
        use std::collections::BTreeMap;
        use std::time::{SystemTime, UNIX_EPOCH};

        let prompt = prompt.trim();
        if peer_id.is_empty() || prompt.is_empty() || prompt.len() > 16000 || model.len() > 120 {
            return Err(EdgeNodeError::DialFailed);
        }
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
            self.identity_seed
                .as_slice()
                .try_into()
                .map_err(|_| EdgeNodeError::InvalidIdentitySeed)?,
        );
        let signing_key = SigningKey::from_bytes(&*seed);
        let public_key = signing_key.verifying_key().to_bytes();
        let mut transport_seed = *seed;
        let transport_key_result = identity::Keypair::ed25519_from_bytes(&mut transport_seed);
        transport_seed.zeroize();
        let transport_key = transport_key_result.map_err(|_| EdgeNodeError::InvalidIdentitySeed)?;
        let local_peer_id = transport_key.public().to_peer_id().to_string();
        let running_peer_id = self
            .state
            .lock()
            .map_err(|_| EdgeNodeError::NotRunning)?
            .peer_id
            .clone();
        if running_peer_id != local_peer_id {
            return Err(EdgeNodeError::DialFailed);
        }

        let mut nonce = [0u8; 32];
        let mut request_id_bytes = [0u8; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| EdgeNodeError::DialFailed)?;
        getrandom::getrandom(&mut request_id_bytes).map_err(|_| EdgeNodeError::DialFailed)?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| EdgeNodeError::DialFailed)?
            .as_secs() as i64;
        let digest = Sha256::digest(public_key);
        let mut request = BTreeMap::<String, serde_json::Value>::new();
        request.insert("type".into(), serde_json::json!("reasoning.request"));
        request.insert("protocol".into(), serde_json::json!("iaogpt-federation"));
        request.insert("version".into(), serde_json::json!(1));
        request.insert(
            "node_id".into(),
            serde_json::json!(hex_encode(&digest[..8])),
        );
        request.insert(
            "public_key".into(),
            serde_json::json!(hex_encode(&public_key)),
        );
        request.insert("libp2p_peer_id".into(), serde_json::json!(local_peer_id));
        request.insert("nonce".into(), serde_json::json!(hex_encode(&nonce)));
        request.insert("timestamp".into(), serde_json::json!(timestamp));
        request.insert("consent".into(), serde_json::json!(true));
        request.insert("capabilities".into(), serde_json::json!(["llm.reasoning"]));
        request.insert("lease_seconds".into(), serde_json::json!(3600));
        request.insert(
            "request_id".into(),
            serde_json::json!(hex_encode(&request_id_bytes)),
        );
        request.insert("capability".into(), serde_json::json!("llm.reasoning"));
        request.insert("prompt".into(), serde_json::json!(prompt));
        request.insert("model".into(), serde_json::json!(model));
        let canonical = serde_json::to_vec(&request).map_err(|_| EdgeNodeError::DialFailed)?;
        let mut signed_payload = b"IAOGPT_LIBP2P_FEDERATION_V1\0".to_vec();
        signed_payload.extend_from_slice(&canonical);
        let request_signature = signing_key.sign(&signed_payload);
        request.insert(
            "signature".into(),
            serde_json::json!(hex_encode(&request_signature.to_bytes())),
        );

        let request_json =
            serde_json::to_string(&request).map_err(|_| EdgeNodeError::DialFailed)?;
        let envelope_json = self.request_peer(peer_id.clone(), request_json)?;
        let envelope: serde_json::Value =
            serde_json::from_str(&envelope_json).map_err(|_| EdgeNodeError::DialFailed)?;
        let authenticated_peer_id = envelope
            .get("peer_id")
            .and_then(|value| value.as_str())
            .ok_or(EdgeNodeError::DialFailed)?;
        if authenticated_peer_id != peer_id {
            return Err(EdgeNodeError::DialFailed);
        }
        let response_signed = envelope
            .get("response")
            .cloned()
            .ok_or(EdgeNodeError::DialFailed)?;
        let mut response_unsigned = response_signed.clone();
        let signature_hex = response_unsigned
            .as_object_mut()
            .and_then(|object| object.remove("signature"))
            .and_then(|value| value.as_str().map(str::to_owned))
            .ok_or(EdgeNodeError::DialFailed)?;
        let response_canonical =
            serde_json::to_vec(&response_unsigned).map_err(|_| EdgeNodeError::DialFailed)?;
        let response_object = response_unsigned
            .as_object()
            .ok_or(EdgeNodeError::DialFailed)?;
        let public_hex = response_object
            .get("public_key")
            .and_then(|value| value.as_str())
            .ok_or(EdgeNodeError::DialFailed)?;
        let provider_public: [u8; 32] = hex_decode(public_hex)?;
        let signature_bytes: [u8; 64] = hex_decode(&signature_hex)?;
        let verifying_key =
            VerifyingKey::from_bytes(&provider_public).map_err(|_| EdgeNodeError::DialFailed)?;
        let mut response_payload = b"IAOGPT_LIBP2P_FEDERATION_V1\0".to_vec();
        response_payload.extend_from_slice(&response_canonical);
        verifying_key
            .verify(&response_payload, &Signature::from_bytes(&signature_bytes))
            .map_err(|_| EdgeNodeError::DialFailed)?;

        let provider_digest = Sha256::digest(provider_public);
        let expected_provider_node_id = hex_encode(&provider_digest[..8]);
        let response_peer_id = response_object
            .get("libp2p_peer_id")
            .and_then(|value| value.as_str());
        let response_node_id = response_object
            .get("node_id")
            .and_then(|value| value.as_str());
        let response_request_id = response_object
            .get("request_id")
            .and_then(|value| value.as_str());
        let response_request_nonce = response_object
            .get("request_nonce")
            .and_then(|value| value.as_str());
        let expected_request_nonce = request.get("nonce").and_then(|value| value.as_str());
        let response_nonce = response_object
            .get("nonce")
            .and_then(|value| value.as_str())
            .ok_or(EdgeNodeError::DialFailed)?;
        let _: [u8; 32] = hex_decode(response_nonce)?;
        let response_timestamp = response_object
            .get("timestamp")
            .and_then(|value| value.as_i64())
            .ok_or(EdgeNodeError::DialFailed)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| EdgeNodeError::DialFailed)?
            .as_secs() as i64;
        if response_object
            .get("protocol")
            .and_then(|value| value.as_str())
            != Some("iaogpt-federation")
            || response_object
                .get("version")
                .and_then(|value| value.as_u64())
                != Some(1)
            || response_peer_id != Some(authenticated_peer_id)
            || response_node_id != Some(expected_provider_node_id.as_str())
            || response_request_id != request.get("request_id").and_then(|value| value.as_str())
            || response_request_nonce != expected_request_nonce
            || response_timestamp.abs_diff(now) > 180
        {
            return Err(EdgeNodeError::DialFailed);
        }
        // Persist the peer address only after the signed response is bound to
        // the exact authenticated transport PeerID and this request nonce.
        let admit_tx = {
            let state = self.state.lock().map_err(|_| EdgeNodeError::DialFailed)?;
            state.command_tx.clone().ok_or(EdgeNodeError::NotRunning)?
        };
        admit_tx
            .send(HostCommand::AdmitPeer(authenticated_peer_id.to_owned()))
            .map_err(|_| EdgeNodeError::DialFailed)?;

        match response_object.get("type").and_then(|value| value.as_str()) {
            Some("reasoning.response") => {
                if response_object
                    .get("consent")
                    .and_then(|value| value.as_bool())
                    != Some(true)
                    || !response_object
                        .get("capabilities")
                        .and_then(|value| value.as_array())
                        .map(|values| {
                            values
                                .iter()
                                .any(|value| value.as_str() == Some("llm.reasoning"))
                        })
                        .unwrap_or(false)
                {
                    return Err(EdgeNodeError::DialFailed);
                }
                let result = response_object
                    .get("result")
                    .and_then(|value| value.as_str())
                    .ok_or(EdgeNodeError::DialFailed)?;
                if result.is_empty() || result.len() > 24000 {
                    return Err(EdgeNodeError::DialFailed);
                }
            }
            Some("reasoning.error") => return Err(EdgeNodeError::DialFailed),
            _ => return Err(EdgeNodeError::DialFailed),
        }
        serde_json::to_string(&response_signed).map_err(|_| EdgeNodeError::DialFailed)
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
            .recv_timeout(Duration::from_secs(80))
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
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
    use sha2::{Digest, Sha256};

    if request.get("type").and_then(|v| v.as_str()) == Some("edge.peer.hello") {
        // Keep the v1 admission envelope closed: accepting unknown fields here
        // would let implementations silently disagree about security semantics.
        if request.as_object().map(|fields| fields.len()) != Some(5) {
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
        let Some(issued_at) = request.get("issued_at").and_then(|v| v.as_i64()) else {
            return serde_json::json!({"type":"error","code":"PEER_HELLO_TIMESTAMP_REQUIRED"});
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        // Bound clock skew and prevent stale challenges from being replayed.
        if issued_at <= 0 || issued_at.abs_diff(now) > 90 {
            return serde_json::json!({"type":"error","code":"PEER_HELLO_TIMESTAMP_STALE"});
        }
        let Some(protocol) = request.get("protocol_version").and_then(|v| v.as_str()) else {
            return serde_json::json!({"type":"error","code":"PEER_HELLO_PROTOCOL_REQUIRED"});
        };
        if protocol != "1.0" {
            return serde_json::json!({"type":"error","code":"PEER_HELLO_PROTOCOL_UNSUPPORTED"});
        }
        let descriptor = crate::self_certifying::create_self_signed_peer_descriptor(
            identity_seed.to_vec(),
            network_id.to_owned(),
            protocol.to_owned(),
            issued_at,
            issued_at + 300,
            nonce.to_owned(),
            true,
            false,
            0,
        );
        return match descriptor {
            Ok(descriptor) => {
                serde_json::json!({"type":"edge.peer.identity","descriptor":descriptor})
            }
            Err(_) => serde_json::json!({"type":"error","code":"PEER_IDENTITY_DESCRIPTOR_FAILED"}),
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

fn canonical_bootstrap_address(raw: &str) -> Option<String> {
    if raw.len() > 512 || raw.trim() != raw {
        return None;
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

/// Validate a batch before changing the routing table or durable peer cache.
/// Private/LAN hints are deliberately excluded from the restartable public pool.
fn canonical_public_bootstrap_addresses(
    multiaddrs: &[String],
) -> Result<Vec<String>, EdgeNodeError> {
    if multiaddrs.is_empty() || multiaddrs.len() > MAX_CACHED_BOOTSTRAP_PEERS {
        return Err(EdgeNodeError::InvalidMultiaddr);
    }
    let mut result = Vec::new();
    for candidate in multiaddrs {
        let canonical =
            canonical_bootstrap_address(candidate).ok_or(EdgeNodeError::InvalidMultiaddr)?;
        if !is_persistable_bootstrap_address(&canonical) {
            return Err(EdgeNodeError::InvalidMultiaddr);
        }
        if !result.contains(&canonical) {
            result.push(canonical);
        }
    }
    if result.is_empty() {
        return Err(EdgeNodeError::InvalidMultiaddr);
    }
    Ok(result)
}

// Loopback addresses are valid for one-shot transports (including the local
// Tor SOCKS bridge) but are never useful after process restart.
fn is_persistable_bootstrap_address(address: &str) -> bool {
    let Ok(parsed) = Multiaddr::from_str(address) else {
        return false;
    };
    let mut has_public_ip = false;
    for component in parsed.iter() {
        match component {
            libp2p::multiaddr::Protocol::Ip4(ip) => {
                if !is_globally_routable_ipv4(ip) {
                    return false;
                }
                has_public_ip = true;
            }
            libp2p::multiaddr::Protocol::Ip6(ip) => {
                if !is_globally_routable_ipv6(ip) {
                    return false;
                }
                has_public_ip = true;
            }
            // Do not persist unresolved DNS names. A hostname can change
            // between validation and dialing (DNS rebinding), including from
            // a public answer to a private or loopback address. Public IP
            // multiaddrs and Tor onion addresses remain supported; DNS can be
            // re-enabled once the resolver pins and validates the dial target.
            libp2p::multiaddr::Protocol::Dns(_)
            | libp2p::multiaddr::Protocol::Dns4(_)
            | libp2p::multiaddr::Protocol::Dns6(_) => return false,
            _ => {}
        }
    }
    // DNS names remain unresolved hints until dialing; this check only rejects
    // locally scoped names and never claims that a DNS target is reachable.
    has_public_ip
        || parsed.iter().any(|component| {
            matches!(
                component,
                libp2p::multiaddr::Protocol::Dns(_)
                    | libp2p::multiaddr::Protocol::Dns4(_)
                    | libp2p::multiaddr::Protocol::Dns6(_)
                    | libp2p::multiaddr::Protocol::Onion(..)
                    | libp2p::multiaddr::Protocol::Onion3(_)
            )
        })
}

fn is_globally_routable_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}

fn is_globally_routable_ipv6(ip: std::net::Ipv6Addr) -> bool {
    let segments = ip.segments();
    // Global unicast currently occupies 2000::/3. Exclude documentation,
    // benchmarking/ORCHID and deprecated 6to4 ranges from durable seed hints.
    (segments[0] & 0xe000) == 0x2000
        && !(segments[0] == 0x2001 && (segments[1] == 0x0db8 || segments[1] & 0xfff0 == 0x0010))
        && segments[0] != 0x2002
}
/// Aggregate independently supplied bootstrap sources. These addresses are
/// untrusted rendezvous hints, never identity or capability authorities.
/// Sources are intentionally optional: a node can start with an empty pool,
/// learn peers through admitted connections, and persist verified addresses.
fn configured_bootstrap_addresses() -> Vec<String> {
    let mut sources = Vec::new();
    for name in ["IAOGPT_BOOTSTRAP_PEERS", "IAO_BOOTSTRAP_PEERS"] {
        if let Ok(raw) = std::env::var(name) {
            sources.push(raw);
        }
    }
    if let Ok(path) = std::env::var("IAOGPT_BOOTSTRAP_PEERS_FILE") {
        if let Ok(metadata) = fs::metadata(&path) {
            // Bound untrusted local configuration input before reading it.
            if metadata.is_file() && metadata.len() <= 64 * 1024 {
                if let Ok(raw) = fs::read_to_string(path) {
                    sources.push(raw);
                }
            }
        }
    }
    let borrowed = sources.iter().map(String::as_str).collect::<Vec<_>>();
    parse_bootstrap_sources(&borrowed)
}

/// Parse several independent text sources. Newlines and semicolons are
/// supported in addition to commas so operators can maintain readable seed
/// lists. A '#' starts a comment through the end of its line.
fn parse_bootstrap_sources(sources: &[&str]) -> Vec<String> {
    let mut result = Vec::new();
    for source in sources {
        for line in source.lines() {
            let uncommented = line.split('#').next().unwrap_or_default();
            for candidate in uncommented
                .split([',', ';'])
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                let Some(canonical) = canonical_bootstrap_address(candidate) else {
                    continue;
                };
                // Durable bootstrap hints must be globally routable. Local
                // tests and LAN discovery use ephemeral addresses instead.
                if is_persistable_bootstrap_address(&canonical)
                    && !result.contains(&canonical)
                    && result.len() < MAX_CACHED_BOOTSTRAP_PEERS
                {
                    result.push(canonical);
                }
            }
            if result.len() >= MAX_CACHED_BOOTSTRAP_PEERS {
                return result;
            }
        }
    }
    result
}

fn parse_bootstrap_addresses(raw: &str) -> Vec<String> {
    parse_bootstrap_sources(&[raw])
}

/// Per-peer retry state prevents one unavailable seed from blocking other
/// routes and bounds reconnect traffic with exponential backoff.
#[derive(Clone, Debug)]
struct BootstrapRetryState {
    attempts: u32,
    next_attempt: Instant,
}

impl BootstrapRetryState {
    fn after_attempt(now: Instant) -> Self {
        Self {
            attempts: 0,
            next_attempt: now + Duration::from_secs(5),
        }
    }

    fn defer_after_failure(&mut self, now: Instant) {
        self.attempts = self.attempts.saturating_add(1);
        let exponent = self.attempts.saturating_sub(1).min(6);
        let seconds = 5u64.saturating_mul(1u64 << exponent).min(300);
        self.next_attempt = now + Duration::from_secs(seconds);
    }

    fn is_due(&self, now: Instant) -> bool {
        now >= self.next_attempt
    }
}

fn discovered_peer_address(address: &Multiaddr, peer_id: &PeerId) -> Option<String> {
    let mut address = address.clone();
    if let Some(libp2p::multiaddr::Protocol::P2p(existing)) = address.iter().last() {
        if existing != *peer_id {
            return None;
        }
    } else {
        address.push(libp2p::multiaddr::Protocol::P2p(peer_id.clone()));
    }
    let canonical = canonical_bootstrap_address(&address.to_string())?;
    is_persistable_bootstrap_address(&canonical).then_some(canonical)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn hex_decode<const N: usize>(value: &str) -> Result<[u8; N], EdgeNodeError> {
    if value.len() != N * 2 {
        return Err(EdgeNodeError::DialFailed);
    }
    let mut output = [0u8; N];
    for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = (chunk[0] as char)
            .to_digit(16)
            .ok_or(EdgeNodeError::DialFailed)? as u8;
        let low = (chunk[1] as char)
            .to_digit(16)
            .ok_or(EdgeNodeError::DialFailed)? as u8;
        output[index] = (high << 4) | low;
    }
    Ok(output)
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
    persist_bootstrap_addresses(path, &[address.to_owned()])
}

fn persist_bootstrap_addresses(path: &PathBuf, addresses: &[String]) -> bool {
    let mut peers = load_bootstrap_cache(path);
    for address in addresses {
        let Some(canonical) = canonical_bootstrap_address(address) else {
            return false;
        };
        if !is_persistable_bootstrap_address(&canonical) {
            return false;
        }
        if !peers.contains(&canonical) {
            if peers.len() >= MAX_CACHED_BOOTSTRAP_PEERS {
                peers.remove(0);
            }
            peers.push(canonical);
        }
    }
    write_bootstrap_cache(path, &peers)
}

/// Add public discovery hints only after the caller has verified the peer's
/// signed IAOGPT identity descriptor. The cache remains bounded and atomic.
fn remember_admitted_peer_addresses(
    bootstrap_addresses: &mut Vec<String>,
    candidates: Vec<String>,
    cache_path: Option<&PathBuf>,
) -> bool {
    let mut changed = false;
    for candidate in candidates {
        let Some(canonical) = canonical_bootstrap_address(&candidate) else {
            continue;
        };
        if !is_persistable_bootstrap_address(&canonical) || bootstrap_addresses.contains(&canonical)
        {
            continue;
        }
        if bootstrap_addresses.len() >= MAX_CACHED_BOOTSTRAP_PEERS {
            bootstrap_addresses.remove(0);
        }
        bootstrap_addresses.push(canonical);
        changed = true;
    }
    if changed {
        if let Some(path) = cache_path {
            return write_bootstrap_cache(path, bootstrap_addresses);
        }
    }
    true
}

/// Replace the bounded cache after discovery eviction; invalid entries are never persisted.
fn write_bootstrap_cache(path: &PathBuf, addresses: &[String]) -> bool {
    if addresses.len() > MAX_CACHED_BOOTSTRAP_PEERS {
        return false;
    }
    let mut peers = Vec::new();
    for address in addresses {
        let Some(canonical) = canonical_bootstrap_address(address) else {
            return false;
        };
        if !is_persistable_bootstrap_address(&canonical) {
            return false;
        }
        if !peers.contains(&canonical) {
            peers.push(canonical);
        }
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

fn reannounce_local_provider(swarm: &mut Swarm<EdgeBehaviour>, key: kad::RecordKey) {
    use libp2p::kad::store::RecordStore;

    // A persisted local provider record makes start_providing report
    // AlreadyProviding after restart, which does not necessarily republish it
    // to the current routing table. Remove only this node's local lease first,
    // then publish it again to the peers currently reachable in the DHT.
    let local_peer = swarm.local_peer_id().clone();
    swarm
        .behaviour_mut()
        .dht
        .store_mut()
        .remove_provider(&key, &local_peer);
    let _ = swarm.behaviour_mut().dht.start_providing(key);
}

fn dial_provider_records(
    swarm: &mut Swarm<EdgeBehaviour>,
    key: &kad::RecordKey,
    discovered: &HashSet<PeerId>,
) -> HashSet<PeerId> {
    use libp2p::kad::store::RecordStore;

    // Provider records are untrusted hints. Only dial globally routable addresses;
    // the signed GPT response is still required before the peer is admitted.
    let records = swarm.behaviour_mut().dht.store_mut().providers(key);
    let mut dialable = HashSet::new();
    for record in records {
        if dialable.len() >= 16 {
            break;
        }
        if &record.provider == swarm.local_peer_id() || !discovered.contains(&record.provider) {
            continue;
        }
        if swarm.is_connected(&record.provider) {
            dialable.insert(record.provider.clone());
            continue;
        }
        let mut addresses = Vec::new();
        for advertised in record.addresses {
            let Some(canonical) = discovered_peer_address(&advertised, &record.provider) else {
                continue;
            };
            let Some((transport, _)) = canonical.rsplit_once("/p2p/") else {
                continue;
            };
            let Ok(address) = Multiaddr::from_str(transport) else {
                continue;
            };
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        if !addresses.is_empty() {
            let provider = record.provider.clone();
            let options = DialOpts::peer_id(provider.clone())
                .condition(PeerCondition::DisconnectedAndNotDialing)
                .addresses(addresses)
                .build();
            let _ = swarm.dial(options);
            dialable.insert(provider);
        }
    }
    dialable
}

fn gpt_provider_content_key(network_id: &str) -> Result<Vec<u8>, EdgeNodeError> {
    let bytes = network_id.as_bytes();
    if !(3..=64).contains(&bytes.len())
        || !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit()
        || !bytes[1..].iter().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || *byte == b'.'
                || *byte == b'_'
                || *byte == b'-'
        })
    {
        return Err(EdgeNodeError::DialFailed);
    }
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("IAOGPT_GPT_PROVIDER_V1:{network_id}").as_bytes());
    Ok(digest.to_vec())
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

fn dial_peer_once(swarm: &mut Swarm<EdgeBehaviour>, address: Multiaddr) {
    let peer_id = address.iter().last().and_then(|protocol| match protocol {
        libp2p::multiaddr::Protocol::P2p(peer_id) => Some(peer_id),
        _ => None,
    });
    if let Some(peer_id) = peer_id {
        let mut transport_address = address;
        let _ = transport_address.pop();
        let options = DialOpts::peer_id(peer_id)
            .condition(PeerCondition::DisconnectedAndNotDialing)
            .addresses(vec![transport_address])
            .build();
        let _ = swarm.dial(options);
    } else {
        let _ = swarm.dial(address);
    }
}

fn build_swarm(
    identity_seed: Vec<u8>,
    dht_store_path: PathBuf,
) -> Result<Swarm<EdgeBehaviour>, ()> {
    let mut seed = Zeroizing::new(identity_seed);
    let keypair = identity::Keypair::ed25519_from_bytes(&mut seed).map_err(|_| ())?;
    seed.zeroize();
    let local_peer_id = keypair.public().to_peer_id();
    // Open the durable store before constructing the behaviour. The builder's
    // behaviour closure returns EdgeBehaviour directly and cannot propagate
    // storage initialization errors with ?.
    let record_store = DurableRecordStore::open(&dht_store_path, local_peer_id).map_err(|_| ())?;
    let swarm = libp2p::SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(|_| ())?
        .with_quic()
        // DNS is part of the transport stack so /dns*, TCP and QUIC
        // bootstrap multiaddrs can actually be resolved when dialed.
        .with_dns()
        .map_err(|_| ())?
        .with_relay_client(noise::Config::new, yamux::Config::default)
        .map_err(|_| ())?
        .with_behaviour(move |key, relay_client| {
            let local_peer_id = key.public().to_peer_id();
            // Use an IAOGPT-specific Kademlia protocol. The libp2p default
            // is the public IPFS DHT protocol; joining it would mix unrelated
            // routing/provider records with this application's federation.
            // Kademlia records and provider leases are persisted in a bounded,
            // crash-safe store owned by this node. Content itself remains in the
            // consent-gated ShardStore; provider records are pointers, not content.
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
                    request_response::Config::default()
                        .with_request_timeout(Duration::from_secs(75)),
                ),
            }
        })
        .map_err(|_| ())?
        .build();
    Ok(swarm)
}

async fn run_swarm(
    mut command_rx: tokio_mpsc::UnboundedReceiver<HostCommand>,
    ready_tx: mpsc::SyncSender<Result<(String, String), ()>>,
    identity_seed: Zeroizing<Vec<u8>>,
    active_connections: Arc<AtomicU32>,
    connected_peer_ids: Arc<Mutex<Vec<String>>>,
    storage: Arc<Mutex<Option<StorageConfig>>>,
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
    let mut provider_queries: HashMap<kad::QueryId, mpsc::SyncSender<Result<Vec<String>, ()>>> =
        HashMap::new();
    // Kademlia streams provider results across progress events; retain them
    // until the query reaches its terminal event.
    let mut provider_results: HashMap<kad::QueryId, HashSet<PeerId>> = HashMap::new();
    let mut provider_query_keys: HashMap<kad::QueryId, kad::RecordKey> = HashMap::new();
    let mut bootstrap_retry_states: HashMap<String, BootstrapRetryState> = HashMap::new();
    // Identify data is only a discovery hint. Keep it volatile until the
    // peer completes the IAOGPT network-bound Ed25519 challenge.
    let mut discovered_peer_addresses: HashMap<PeerId, Vec<String>> = HashMap::new();
    let mut admitted_peers: HashSet<PeerId> = HashSet::new();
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
                        if let Ok(address) = Multiaddr::from_str(&address) { dial_peer_once(&mut swarm, address); }
                    }
                    Some(HostCommand::Bootstrap(address)) => {
                        if let Ok(address) = Multiaddr::from_str(&address) {
                            let canonical = address.to_string();
                            if let Some((peer, _)) = canonical.rsplit_once("/p2p/") {
                                if let Ok(peer_id) = PeerId::from_str(canonical.rsplit('/').next().unwrap_or_default()) {
                                    if let Ok(peer_addr) = Multiaddr::from_str(peer) {
                                        swarm.behaviour_mut().dht.add_address(&peer_id, peer_addr);
                                        let _ = swarm.behaviour_mut().dht.bootstrap();
                                    }
                                }
                            }
                            dial_peer_once(&mut swarm, address);
                            bootstrap_retry_states
                                .entry(canonical)
                                .or_insert_with(|| BootstrapRetryState::after_attempt(Instant::now()));
                        }
                    }
                    // No discovered-peer cache exists before the Swarm is ready.
                    Some(HostCommand::AdmitPeer(_)) => {}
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
                                        reannounce_local_provider(&mut swarm, key);
                                    }
                                }
                            }
                        }
                    }
                    Some(HostCommand::FindProviders { key, reply }) => {
                        let record_key = kad::RecordKey::new(&key);
                        let query = swarm.behaviour_mut().dht.get_providers(record_key.clone());
                        provider_queries.insert(query, reply);
                        provider_results.insert(query, HashSet::new());
                        provider_query_keys.insert(query, record_key);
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
        if !bootstrap_addresses.contains(&configured) {
            if bootstrap_addresses.len() >= MAX_CACHED_BOOTSTRAP_PEERS {
                bootstrap_addresses.remove(0);
            }
            bootstrap_addresses.push(configured.clone());
            if let Some(path) = peer_cache_path.as_ref() {
                let _ = write_bootstrap_cache(path, &bootstrap_addresses);
            }
        }
    }
    for cached in &bootstrap_addresses {
        bootstrap_retry_states
            .entry(cached.clone())
            .or_insert_with(|| BootstrapRetryState::after_attempt(Instant::now()));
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
            dial_peer_once(&mut swarm, address);
        }
    }
    let _ = ready_tx.send(Ok((peer_id, listen_address)));
    let mut bootstrap_retry_tick = tokio::time::interval(Duration::from_secs(5));
    let mut bootstrap_source_refresh_tick = tokio::time::interval(Duration::from_secs(30));
    let mut reannounce_tick = tokio::time::interval(Duration::from_secs(12 * 60 * 60));

    loop {
        tokio::select! {
            _ = bootstrap_source_refresh_tick.tick() => {
                // Re-read independent local discovery feeds while running. This
                // lets an IPFS/Tor/sidecar feed add fresh hints without restarting
                // the node; every candidate still passes the same strict parser.
                let now = Instant::now();
                let mut added_peer_address = false;
                for discovered in configured_bootstrap_addresses() {
                    if bootstrap_addresses.contains(&discovered) {
                        continue;
                    }
                    if bootstrap_addresses.len() >= MAX_CACHED_BOOTSTRAP_PEERS {
                        let evicted = bootstrap_addresses.remove(0);
                        bootstrap_retry_states.remove(&evicted);
                    }
                    bootstrap_addresses.push(discovered.clone());
                    if let Some(path) = peer_cache_path.as_ref() {
                        let _ = write_bootstrap_cache(path, &bootstrap_addresses);
                    }
                    bootstrap_retry_states.insert(
                        discovered.clone(),
                        BootstrapRetryState {
                            attempts: 0,
                            next_attempt: now,
                        },
                    );
                    if let Some((peer, _)) = discovered.rsplit_once("/p2p/") {
                        if let Some(peer_component) = discovered.rsplit('/').next() {
                            if let (Ok(peer_id), Ok(peer_addr)) = (
                                PeerId::from_str(peer_component),
                                Multiaddr::from_str(peer),
                            ) {
                                swarm.behaviour_mut().dht.add_address(&peer_id, peer_addr);
                                added_peer_address = true;
                            }
                        }
                    }
                    if let Ok(address) = Multiaddr::from_str(&discovered) {
                        dial_peer_once(&mut swarm, address);
                        if let Some(state) = bootstrap_retry_states.get_mut(&discovered) {
                            state.defer_after_failure(now);
                        }
                    }
                }
                if added_peer_address {
                    let _ = swarm.behaviour_mut().dht.bootstrap();
                }
            }
            _ = bootstrap_retry_tick.tick() => {
                let now = Instant::now();
                let due = bootstrap_retry_states
                    .iter()
                    .filter(|(_, state)| state.is_due(now))
                    .map(|(address, _)| address.clone())
                    .collect::<Vec<_>>();
                let mut attempted_dial = false;
                for cached in due {
                    if let Ok(address) = Multiaddr::from_str(&cached) {
                        dial_peer_once(&mut swarm, address);
                        attempted_dial = true;
                    }
                    if let Some(state) = bootstrap_retry_states.get_mut(&cached) {
                        state.defer_after_failure(now);
                    }
                }
                // Do not refresh the DHT every five seconds while all seeds are
                // connected or sleeping in backoff. Bootstrap only after a
                // scheduled dial attempt actually occurs.
                if attempted_dial {
                    let _ = swarm.behaviour_mut().dht.bootstrap();
                }
            }
            _ = reannounce_tick.tick() => {
                let config = storage.lock().ok().and_then(|guard| guard.clone());
                if let Some(config) = config {
                    if let Ok(store) = ShardStore::open(&config.root, config.offered_bytes) {
                        if let Ok(shards) = store.verified_shards(&config.trusted_manifest_key) {
                            for (manifest_id, shard_index) in shards {
                                let key = kad::RecordKey::new(&shard_provider_key(&manifest_id, shard_index));
                                reannounce_local_provider(&mut swarm, key);
                            }
                        }
                    }
                }
            }
            command = command_rx.recv() => {
                match command {
                    Some(HostCommand::Stop) | None => break,
                    Some(HostCommand::Dial(address)) => {
                        if let Ok(address) = Multiaddr::from_str(&address) { dial_peer_once(&mut swarm, address); }
                    }
                    Some(HostCommand::Bootstrap(address)) => {
                        if let Ok(address) = Multiaddr::from_str(&address) {
                            let canonical = address.to_string();
                            if !bootstrap_addresses.contains(&canonical) {
                                if bootstrap_addresses.len() >= MAX_CACHED_BOOTSTRAP_PEERS {
                                    bootstrap_addresses.remove(0);
                                }
                                bootstrap_addresses.push(canonical.clone());
                                if let Some(path) = peer_cache_path.as_ref() {
                                    let _ = write_bootstrap_cache(path, &bootstrap_addresses);
                                }
                            }
                            bootstrap_retry_states
                                .entry(canonical.clone())
                                .or_insert_with(|| BootstrapRetryState::after_attempt(Instant::now()));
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
                            dial_peer_once(&mut swarm, address);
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
                    Some(HostCommand::AdmitPeer(peer_id)) => {
                        if let Ok(peer) = PeerId::from_str(&peer_id) {
                            admitted_peers.insert(peer.clone());
                            if let Some(discovered) = discovered_peer_addresses.remove(&peer) {
                                let _ = remember_admitted_peer_addresses(
                                    &mut bootstrap_addresses,
                                    discovered,
                                    peer_cache_path.as_ref(),
                                );
                                let peer_suffix = format!("/p2p/{peer}");
                                let dormant_until = Instant::now() + Duration::from_secs(24 * 60 * 60);
                                for address in bootstrap_addresses
                                    .iter()
                                    .filter(|address| address.ends_with(&peer_suffix))
                                {
                                    bootstrap_retry_states
                                        .entry(address.clone())
                                        .or_insert(BootstrapRetryState {
                                            attempts: 0,
                                            next_attempt: dormant_until,
                                        });
                                }
                            }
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
                                        reannounce_local_provider(&mut swarm, key);
                                    }
                                }
                            }
                        }
                    }
                    Some(HostCommand::FindProviders { key, reply }) => {
                        let record_key = kad::RecordKey::new(&key);
                        let query = swarm.behaviour_mut().dht.get_providers(record_key.clone());
                        provider_queries.insert(query, reply);
                        provider_results.insert(query, HashSet::new());
                        provider_query_keys.insert(query, record_key);
                    }
                }
            }
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Mdns(mdns::Event::Discovered(peers))) => {
                        // LAN discovery is active only while the owner has explicitly started
                        // the network-only node. mDNS hints are never persisted or trusted:
                        // Noise authenticates the advertised PeerID on every dial.
                        for (peer, address) in peers {
                            if peer == local_peer_id { continue; }
                            // mDNS may already return a peer-qualified multiaddr. Appending
                            // another /p2p component creates an invalid dial target.
                            let address_peer = address.iter().find_map(|protocol| {
                                match protocol {
                                    libp2p::multiaddr::Protocol::P2p(existing) => Some(existing),
                                    _ => None,
                                }
                            });
                            let address = match address_peer {
                                Some(existing) if existing == peer => address,
                                Some(_) => {
                                    eprintln!("IAOGPT_MDNS_PEER_ADDRESS_MISMATCH discovered={peer} address={address}");
                                    continue;
                                }
                                None => address.with(libp2p::multiaddr::Protocol::P2p(peer)),
                            };
                            eprintln!("IAOGPT_MDNS_DISCOVERED peer={peer} address={address}");
                            dial_peer_once(&mut swarm, address);
                        }
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Edge(request_response::Event::Message {
                        peer, message: request_response::Message::Request { request, channel, .. }, ..
                    })) => {
                        eprintln!("IAOGPT_EDGE_INBOUND_REQUEST peer={peer} type={}", request.get("type").and_then(|v| v.as_str()).unwrap_or("unknown"));
                        let response = handle_edge_request(request, &local_peer_id, &identity_seed, &storage);
                        if response.get("type").and_then(|v| v.as_str()) == Some("edge.shard.receipt") {
                            if let (Some(manifest_id), Some(index)) = (
                                response.get("receipt").and_then(|v| v.get("manifest_id")).and_then(|v| v.as_str()),
                                response.get("receipt").and_then(|v| v.get("shard_index")).and_then(|v| v.as_u64()),
                            ) {
                                let key = kad::RecordKey::new(&shard_provider_key(manifest_id, index as u32));
                                reannounce_local_provider(&mut swarm, key);
                            }
                        }
                        let _ = swarm.behaviour_mut().edge.send_response(channel, response);
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Edge(request_response::Event::Message {
                        peer, message: request_response::Message::Response { request_id, response }, ..
                    })) => {
                        if let Some((expected_peer, reply)) = pending.remove(&request_id) {
                            if peer == expected_peer {
                                let _ = reply.send(Ok((peer.to_string(), response)));
                            } else {
                                let _ = reply.send(Err(()));
                            }
                        }
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Edge(request_response::Event::InboundFailure { peer, request_id, error, .. })) => {
                        eprintln!("IAOGPT_EDGE_INBOUND_FAILURE peer={peer} request_id={request_id:?} error={error:?}");
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Edge(request_response::Event::OutboundFailure { peer, request_id, error, .. })) => {
                        eprintln!("IAOGPT_EDGE_OUTBOUND_FAILURE peer={peer} error={error:?}");
                        if let Some((_peer, reply)) = pending.remove(&request_id) { let _ = reply.send(Err(())); }
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Dht(kad::Event::OutboundQueryProgressed {
                        id, result: kad::QueryResult::GetProviders(Ok(kad::GetProvidersOk::FoundProviders { key, providers, .. })), step, ..
                    })) => {
                        provider_results.entry(id).or_default().extend(providers);
                        if step.last {
                            provider_query_keys.remove(&id);
                            let found = provider_results.remove(&id).unwrap_or_default();
                            let dialable = dial_provider_records(&mut swarm, &key, &found);
                            let mut peers = dialable.into_iter().map(|peer| peer.to_string()).collect::<Vec<_>>();
                            peers.sort();
                            if let Some(reply) = provider_queries.remove(&id) {
                                let _ = reply.send(Ok(peers));
                            }
                        }
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Dht(kad::Event::OutboundQueryProgressed {
                        id, result: kad::QueryResult::GetProviders(Ok(kad::GetProvidersOk::FinishedWithNoAdditionalRecord { .. })), ..
                    })) => {
                        let found = provider_results.remove(&id).unwrap_or_default();
                        let dialable = provider_query_keys.remove(&id)
                            .map(|key| dial_provider_records(&mut swarm, &key, &found))
                            .unwrap_or_default();
                        let mut peers = dialable.into_iter().map(|peer| peer.to_string()).collect::<Vec<_>>();
                        peers.sort();
                        if let Some(reply) = provider_queries.remove(&id) {
                            let _ = reply.send(Ok(peers));
                        }
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Dht(kad::Event::OutboundQueryProgressed {
                        id, result: kad::QueryResult::GetProviders(Err(_)), ..
                    })) => {
                        provider_query_keys.remove(&id);
                        provider_results.remove(&id);
                        if let Some(reply) = provider_queries.remove(&id) { let _ = reply.send(Err(())); }
                    }
                    SwarmEvent::Behaviour(EdgeBehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
                        // Identify authenticates only the libp2p transport identity.
                        // It does NOT prove membership in the IAOGPT mesh. Keep
                        // candidate addresses volatile until AdmitPeer follows a
                        // successful network-bound Ed25519 challenge.
                        let mut candidates = Vec::new();
                        for advertised in info.listen_addrs {
                            let Some(canonical) = discovered_peer_address(&advertised, &peer_id) else {
                                continue;
                            };
                            if let Some((transport, _)) = canonical.rsplit_once("/p2p/") {
                                if let Ok(transport_address) = Multiaddr::from_str(transport) {
                                    swarm.behaviour_mut().dht.add_address(&peer_id, transport_address);
                                }
                            }
                            if !candidates.contains(&canonical) {
                                candidates.push(canonical);
                            }
                        }
                        if !candidates.is_empty() {
                            if admitted_peers.contains(&peer_id) {
                                // The challenge can finish just before Identify arrives.
                                // Retain admission state so this ordering cannot lose
                                // otherwise verified discovery hints.
                                let _ = remember_admitted_peer_addresses(
                                    &mut bootstrap_addresses,
                                    candidates,
                                    peer_cache_path.as_ref(),
                                );
                            } else {
                                if discovered_peer_addresses.len() >= 128
                                    && !discovered_peer_addresses.contains_key(&peer_id)
                                {
                                    if let Some(oldest_peer) =
                                        discovered_peer_addresses.keys().next().cloned()
                                    {
                                        discovered_peer_addresses.remove(&oldest_peer);
                                    }
                                }
                                discovered_peer_addresses.insert(peer_id, candidates);
                            }
                        }
                        // Add addresses to the in-memory routing table only.
                        let _ = swarm.behaviour_mut().dht.bootstrap();
                    }
                    SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                        eprintln!("IAOGPT_OUTGOING_CONNECTION_ERROR peer={peer_id:?} error={error:?}");
                    }
                    SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                        // Keep the address but suppress retries while the peer is
                        // connected. A final disconnect re-arms bounded backoff.
                        let peer_suffix = format!("/p2p/{peer_id}");
                        let dormant_until = Instant::now() + Duration::from_secs(24 * 60 * 60);
                        for (address, state) in bootstrap_retry_states.iter_mut() {
                            if address.ends_with(&peer_suffix) {
                                state.attempts = 0;
                                state.next_attempt = dormant_until;
                            }
                        }
                        // Kademlia needs the live transport address even when it is
                        // loopback/private (for LAN peers and deterministic local
                        // recovery tests). Keep this address only in the in-memory
                        // routing table: private addresses are never written to the
                        // durable public bootstrap cache.
                        swarm.behaviour_mut().dht.add_address(
                            &peer_id,
                            endpoint.get_remote_address().clone(),
                        );
                        if let Ok(mut peers) = connected_peer_ids.lock() {
                            let peer = peer_id.to_string();
                            if !peers.contains(&peer) { peers.push(peer); }
                        }
                        active_connections.fetch_add(1, Ordering::SeqCst);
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
                                        reannounce_local_provider(&mut swarm, key);
                                    }
                                }
                            }
                        }
                    }
                    SwarmEvent::ConnectionClosed { peer_id, num_established, cause, .. } => {
                        eprintln!("IAOGPT_CONNECTION_CLOSED peer={peer_id} remaining={num_established} cause={cause:?}");
                        if num_established == 0 {
                            if let Ok(mut peers) = connected_peer_ids.lock() {
                                peers.retain(|peer| peer != &peer_id.to_string());
                            }
                            let peer_suffix = format!("/p2p/{peer_id}");
                            for (address, state) in bootstrap_retry_states.iter_mut() {
                                if address.ends_with(&peer_suffix) {
                                    state.defer_after_failure(Instant::now());
                                }
                            }
                        }
                        let _ = active_connections.try_update(
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                            |count| Some(count.saturating_sub(1)),
                        );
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

    #[tokio::test]
    async fn swarm_uses_an_iaogpt_specific_kademlia_protocol() {
        let swarm =
            build_swarm(vec![17u8; 32], test_dht_store_path()).expect("valid test identity");
        assert_eq!(
            swarm.behaviour().dht.protocol_names(),
            &[StreamProtocol::new("/iaogpt/kad/1.0.0")]
        );
    }

    #[cfg(feature = "server-node")]
    #[tokio::test]
    async fn standalone_server_node_participates_as_a_kademlia_server() {
        let swarm =
            build_swarm(vec![18u8; 32], test_dht_store_path()).expect("valid test identity");
        assert_eq!(swarm.behaviour().dht.mode(), kad::Mode::Server);
    }

    #[cfg(not(feature = "server-node"))]
    #[tokio::test]
    async fn mobile_build_does_not_force_kademlia_server_mode() {
        let swarm =
            build_swarm(vec![18u8; 32], test_dht_store_path()).expect("valid test identity");
        assert_eq!(swarm.behaviour().dht.mode(), kad::Mode::Client);
    }

    #[test]
    fn bootstrap_sources_are_aggregated_deduplicated_and_bounded() {
        let mut seed_a = [31u8; 32];
        let peer_a = identity::Keypair::ed25519_from_bytes(&mut seed_a)
            .unwrap()
            .public()
            .to_peer_id();
        let mut seed_b = [32u8; 32];
        let peer_b = identity::Keypair::ed25519_from_bytes(&mut seed_b)
            .unwrap()
            .public()
            .to_peer_id();
        let first = format!("/ip4/8.8.8.8/tcp/4001/p2p/{peer_a}");
        let second = format!("/ip4/1.1.1.1/tcp/4001/p2p/{peer_b}");
        let sources = [
            format!("# public seed list\n{first}; invalid"),
            format!("{first}\n{second}, /ip4/127.0.0.1/tcp/4001/p2p/{peer_a}"),
        ];
        let parsed = parse_bootstrap_sources(&[sources[0].as_str(), sources[1].as_str()]);
        assert_eq!(parsed, vec![first, second]);
    }

    #[test]
    fn persistent_bootstrap_rejects_unresolved_dns_to_prevent_rebinding() {
        let mut seed = [33u8; 32];
        let peer_id = identity::Keypair::ed25519_from_bytes(&mut seed)
            .unwrap()
            .public()
            .to_peer_id();
        let dns = format!("/dns4/bootstrap.example.org/tcp/4001/p2p/{peer_id}");
        let public_ip = format!("/ip4/8.8.8.8/tcp/4001/p2p/{peer_id}");
        assert!(!is_persistable_bootstrap_address(&dns));
        assert!(is_persistable_bootstrap_address(&public_ip));
    }

    #[test]
    fn bootstrap_retry_uses_bounded_exponential_backoff() {
        let now = Instant::now();
        let mut state = BootstrapRetryState::after_attempt(now);
        assert!(state.is_due(now + Duration::from_secs(5)));
        state.defer_after_failure(now);
        assert_eq!(
            state.next_attempt.duration_since(now),
            Duration::from_secs(5)
        );
        for _ in 0..20 {
            state.defer_after_failure(now);
        }
        assert_eq!(
            state.next_attempt.duration_since(now),
            Duration::from_secs(300)
        );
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
        ] {
            let private = Multiaddr::from_str(private_address).unwrap();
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
    fn bootstrap_cache_rejects_reserved_and_non_global_ip_ranges() {
        let mut seed = [53u8; 32];
        let peer_id = identity::Keypair::ed25519_from_bytes(&mut seed)
            .unwrap()
            .public()
            .to_peer_id();
        for address in [
            format!("/ip4/100.64.0.1/tcp/4001/p2p/{peer_id}"),
            format!("/ip4/198.18.0.1/tcp/4001/p2p/{peer_id}"),
            format!("/ip4/203.0.113.10/tcp/4001/p2p/{peer_id}"),
            format!("/ip6/2001:db8::1/tcp/4001/p2p/{peer_id}"),
            format!("/ip6/fd00::1/tcp/4001/p2p/{peer_id}"),
        ] {
            assert!(!is_persistable_bootstrap_address(&address), "{address}");
        }
        let public = format!("/ip4/8.8.8.8/tcp/4001/p2p/{peer_id}");
        assert!(is_persistable_bootstrap_address(&public));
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
        // The bounded cache rotates out its oldest hint when a new verified
        // address is persisted; it must remain capped and retain the new hint.
        assert!(persist_bootstrap_address(&path, &extra));
        let cached = load_bootstrap_cache(&path);
        assert_eq!(cached.len(), MAX_CACHED_BOOTSTRAP_PEERS);
        assert!(cached.contains(&extra));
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
        // Loopback addresses are valid for one-shot local tests but must
        // never enter the persistent public bootstrap cache. Exercise the
        // same public dial + wait + signed challenge path used by the client;
        // calling authenticate_peer_identity immediately after observing
        // ConnectionEstablished can race request-response substream negotiation.
        let network_id =
            crate::self_certifying::derive_mesh_network_id(MESH_GENESIS_MANIFEST.to_owned())
                .unwrap();
        let descriptor = node_a
            .connect_and_admit_peer(target, network_id)
            .expect("peer self-certification succeeds without shard-storage consent");
        let parsed: serde_json::Value = serde_json::from_str(&descriptor).unwrap();
        assert_eq!(parsed["peer_id"].as_str(), Some(status_b.peer_id.as_str()));

        node_a.stop_node().unwrap();
        node_b.stop_node().unwrap();
        let _ = fs::remove_dir_all(root);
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
                "nonce":"A".repeat(64),"protocol_version":"1.0","issued_at":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
            }),
            &local_peer,
            &seed,
            &storage,
        );
        assert_eq!(invalid_nonce["code"], "PEER_HELLO_NONCE_INVALID");
        let extra_field = handle_edge_request(
            serde_json::json!({
                "type":"edge.peer.hello","network_id":network_id,
                "nonce":"b".repeat(64),"protocol_version":"1.0","issued_at":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64,"unexpected":true
            }),
            &local_peer,
            &seed,
            &storage,
        );
        assert_eq!(extra_field["code"], "PEER_HELLO_SCHEMA_INVALID");
        let stale_timestamp = handle_edge_request(
            serde_json::json!({
                "type":"edge.peer.hello","network_id":network_id,
                "nonce":"c".repeat(64),"protocol_version":"1.0","issued_at":1
            }),
            &local_peer,
            &seed,
            &storage,
        );
        assert_eq!(stale_timestamp["code"], "PEER_HELLO_TIMESTAMP_STALE");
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

    #[tokio::test]
    async fn libp2p_identity_is_stable_for_the_same_owner_seed() {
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
        while {
            let peers = sender.status().connected_peer_ids;
            !(peers.contains(&receiver_status.peer_id) && peers.contains(&backup_status.peer_id))
        } && std::time::Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(25));
        }
        let connected = sender.status().connected_peer_ids;
        assert!(
            connected.contains(&receiver_status.peer_id)
                && connected.contains(&backup_status.peer_id),
            "three Swarms establish connections to both intended independent PeerIDs"
        );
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
            // Kademlia provider announcements are eventually consistent. A
            // transport reconnection is not proof that both provider records
            // have reached this node's routing table yet, so poll the real DHT
            // lookup within a bounded recovery window instead of racing it.
            let provider_deadline = std::time::Instant::now() + Duration::from_secs(15);
            let mut providers = Vec::new();
            let mut last_lookup_error = None;
            while std::time::Instant::now() < provider_deadline {
                match sender.find_shard_providers(manifest_id.clone(), 0) {
                    Ok(found) => {
                        providers = found;
                        last_lookup_error = None;
                    }
                    Err(error) => last_lookup_error = Some(format!("{error:?}")),
                }
                if providers.contains(&restarted_status.peer_id)
                    && providers.contains(&backup_status.peer_id)
                {
                    break;
                }
                thread::sleep(Duration::from_millis(150));
            }
            assert!(
                providers.contains(&restarted_status.peer_id)
                    && providers.contains(&backup_status.peer_id),
                "the DHT must rediscover both independent replicas after restart; providers={providers:?}, last_lookup_error={last_lookup_error:?}"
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
    fn bootstrap_batch_accepts_multiple_independent_public_peers_and_deduplicates() {
        let mut first_seed = [41u8; 32];
        let first = identity::Keypair::ed25519_from_bytes(&mut first_seed)
            .unwrap()
            .public()
            .to_peer_id();
        let mut second_seed = [42u8; 32];
        let second = identity::Keypair::ed25519_from_bytes(&mut second_seed)
            .unwrap()
            .public()
            .to_peer_id();
        let first_address = format!("/ip4/8.8.8.8/tcp/4001/p2p/{first}");
        let second_address = format!("/ip4/1.1.1.1/tcp/4001/p2p/{second}");
        let peers = canonical_public_bootstrap_addresses(&[
            first_address.clone(),
            second_address.clone(),
            first_address.clone(),
        ])
        .expect("valid independent public bootstrap hints");
        assert_eq!(peers, vec![first_address, second_address]);
    }

    #[test]
    fn bootstrap_batch_rejects_private_missing_identity_and_oversized_pool() {
        let mut seed = [43u8; 32];
        let peer = identity::Keypair::ed25519_from_bytes(&mut seed)
            .unwrap()
            .public()
            .to_peer_id();
        let public = format!("/ip4/8.8.4.4/tcp/4001/p2p/{peer}");
        let private = format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}");
        assert!(canonical_public_bootstrap_addresses(&[private]).is_err());
        assert!(canonical_public_bootstrap_addresses(&["/ip4/8.8.8.8/tcp/4001".into()]).is_err());
        assert!(canonical_public_bootstrap_addresses(&vec![
            public;
            MAX_CACHED_BOOTSTRAP_PEERS + 1
        ])
        .is_err());
        assert!(canonical_public_bootstrap_addresses(&[]).is_err());
    }

    #[test]
    fn bootstrap_cache_rotation_persists_the_new_bounded_peer_set() {
        let path = test_dht_store_path().with_extension("bootstrap-cache.txt");
        let addresses = (1u8..=33)
            .map(|value| {
                let mut seed = [value; 32];
                let peer = identity::Keypair::ed25519_from_bytes(&mut seed)
                    .unwrap()
                    .public()
                    .to_peer_id();
                format!("/ip4/8.8.8.8/tcp/{}/p2p/{peer}", 4000 + u16::from(value))
            })
            .collect::<Vec<_>>();
        assert!(write_bootstrap_cache(
            &path,
            &addresses[..MAX_CACHED_BOOTSTRAP_PEERS]
        ));
        assert_eq!(
            load_bootstrap_cache(&path).len(),
            MAX_CACHED_BOOTSTRAP_PEERS
        );
        assert!(write_bootstrap_cache(
            &path,
            &addresses[1..=MAX_CACHED_BOOTSTRAP_PEERS]
        ));
        let cached = load_bootstrap_cache(&path);
        assert_eq!(cached.len(), MAX_CACHED_BOOTSTRAP_PEERS);
        assert!(!cached.contains(&addresses[0]));
        assert!(cached.contains(&addresses[MAX_CACHED_BOOTSTRAP_PEERS]));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn only_verified_admission_path_can_persist_public_discovery_hints() {
        let mut seed = [73u8; 32];
        let peer = identity::Keypair::ed25519_from_bytes(&mut seed)
            .unwrap()
            .public()
            .to_peer_id();
        let candidate = format!("/ip4/8.8.8.8/tcp/4100/p2p/{peer}");
        let private = format!("/ip4/127.0.0.1/tcp/4100/p2p/{peer}");
        let root = test_dht_store_path().with_extension("admitted-peer-cache");
        fs::create_dir_all(&root).unwrap();
        let path = root.join("peers.txt");
        let mut bootstrap_addresses = Vec::new();

        assert!(remember_admitted_peer_addresses(
            &mut bootstrap_addresses,
            vec![private.clone()],
            Some(&path),
        ));
        assert!(bootstrap_addresses.is_empty());
        assert!(!path.exists());

        assert!(remember_admitted_peer_addresses(
            &mut bootstrap_addresses,
            vec![candidate.clone(), candidate.clone(), private],
            Some(&path),
        ));
        assert_eq!(bootstrap_addresses, vec![candidate.clone()]);
        assert_eq!(load_bootstrap_cache(&path), vec![candidate]);

        let _ = fs::remove_dir_all(root);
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
    fn discovered_multiaddr_is_dialed_and_admitted_with_one_call() {
        let root = std::env::temp_dir().join(format!(
            "iaogpt-auto-admission-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let joining = EdgeNode::new(vec![61; 32]).unwrap();
        let remote = EdgeNode::new(vec![62; 32]).unwrap();
        joining
            .configure_peer_cache(root.join("joining.json").to_string_lossy().to_string())
            .unwrap();
        remote
            .configure_peer_cache(root.join("remote.json").to_string_lossy().to_string())
            .unwrap();
        joining.start_node().unwrap();
        let remote_status = remote.start_node().unwrap();
        let tcp = remote_status
            .listen_address
            .split(" ; ")
            .find(|value| value.contains("/tcp/"))
            .unwrap();
        let address = format!(
            "{}/p2p/{}",
            tcp.replace("/ip4/0.0.0.0", "/ip4/127.0.0.1"),
            remote_status.peer_id
        );
        let network_id =
            crate::self_certifying::derive_mesh_network_id(MESH_GENESIS_MANIFEST.to_owned())
                .unwrap();
        let descriptor = joining
            .connect_and_admit_peer(address, network_id.clone())
            .expect("discovered node must pass the signed network admission challenge");
        let parsed: serde_json::Value = serde_json::from_str(&descriptor).unwrap();
        let nonce = parsed
            .get("nonce")
            .and_then(|value| value.as_str())
            .unwrap()
            .to_owned();
        let issued_at = parsed
            .get("created_at")
            .and_then(|value| value.as_i64())
            .unwrap();
        assert!(crate::self_certifying::verify_self_signed_peer_descriptor(
            descriptor, network_id, nonce, issued_at
        ));
        assert!(joining
            .status()
            .connected_peer_ids
            .contains(&remote_status.peer_id));
        joining.stop_node().unwrap();
        remote.stop_node().unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn gpt_provider_rendezvous_key_matches_python_contract() {
        assert_eq!(
            hex_encode(&gpt_provider_content_key("iaogpt-mainnet-v1").unwrap()),
            "59f72ccb34f61893bc06fc26856750efcb2832dd52017dc34b0f887fc03cd985",
        );
        assert!(gpt_provider_content_key("Invalid-Network").is_err());
        assert!(gpt_provider_content_key("ab").is_err());
    }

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
            "protocol_version":"1.0",
            "issued_at":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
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
}
