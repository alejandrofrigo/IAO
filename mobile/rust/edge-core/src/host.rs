use std::{
    str::FromStr,
    sync::{
        atomic::{AtomicU32, Ordering},
        mpsc, Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use futures::StreamExt;
use libp2p::{
    identify, identity, noise, ping, request_response,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm,
};
use tokio::sync::mpsc as tokio_mpsc;
use zeroize::{Zeroize, Zeroizing};
use std::path::PathBuf;
use crate::{protocol::{EdgeCodec, EDGE_FEDERATION_PROTOCOL}, shard_store::ShardStore};

#[derive(NetworkBehaviour)]
struct EdgeBehaviour {
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    edge: request_response::Behaviour<EdgeCodec>,
}

enum HostCommand {
    Dial(String),
    Stop,
}

struct RuntimeState {
    command_tx: Option<tokio_mpsc::UnboundedSender<HostCommand>>,
    join: Option<JoinHandle<()>>,
    peer_id: String,
    listen_address: String,
    active_connections: Arc<AtomicU32>,
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self {
            command_tx: None,
            join: None,
            peer_id: String::new(),
            listen_address: String::new(),
            active_connections: Arc::new(AtomicU32::new(0)),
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
}

#[derive(uniffi::Object)]
pub struct EdgeNode {
    state: Mutex<RuntimeState>,
    identity_seed: Zeroizing<Vec<u8>>,
    storage: Arc<Mutex<Option<StorageConfig>>>,
}

#[derive(Clone)]
struct StorageConfig { root: PathBuf, offered_bytes: u64, trusted_manifest_key: [u8; 32] }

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
        })
    }

    /// Starts a TCP/QUIC libp2p Swarm with Noise authentication,
    /// Yamux multiplexing, Identify and Ping on a dedicated Tokio thread.
    pub fn start(&self) -> Result<EdgeNodeStatus, EdgeNodeError> {
        let mut state = self.state.lock().map_err(|_| EdgeNodeError::StartFailed)?;
        if state.join.is_some() {
            return Err(EdgeNodeError::AlreadyRunning);
        }

        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (command_tx, command_rx) = tokio_mpsc::unbounded_channel();

        let thread_command_tx = command_tx.clone();
        let active_connections = Arc::clone(&state.active_connections);
        let thread_active_connections = Arc::clone(&active_connections);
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
                    storage,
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
        state.command_tx = Some(command_tx);
        state.join = Some(join);

        Ok(EdgeNodeStatus {
            running: true,
            peer_id: state.peer_id.clone(),
            listen_address: state.listen_address.clone(),
            active_connections: state.active_connections.load(Ordering::SeqCst),
        })
    }

    /// Enables inbound ciphertext storage after explicit owner consent.
    pub fn enable_storage(&self, root: String, offered_bytes: u64, trusted_manifest_key_hex: String) -> Result<(), EdgeNodeError> {
        if offered_bytes == 0 || offered_bytes > crate::MAX_DEVICE_STORAGE_BYTES {
            return Err(EdgeNodeError::StoragePolicyRejected);
        }
        let bytes = decode_hex_key(&trusted_manifest_key_hex).ok_or(EdgeNodeError::StoragePolicyRejected)?;
        let key: [u8; 32] = bytes.try_into().map_err(|_| EdgeNodeError::StoragePolicyRejected)?;
        std::fs::create_dir_all(&root).map_err(|_| EdgeNodeError::StoragePolicyRejected)?;
        *self.storage.lock().map_err(|_| EdgeNodeError::StoragePolicyRejected)? =
            Some(StorageConfig { root: PathBuf::from(root), offered_bytes, trusted_manifest_key: key });
        Ok(())
    }

    pub fn disable_storage(&self) -> Result<(), EdgeNodeError> {
        *self.storage.lock().map_err(|_| EdgeNodeError::StoragePolicyRejected)? = None;
        Ok(())
    }

    /// Dials a peer using a complete libp2p multiaddress.
    pub fn dial(&self, multiaddr: String) -> Result<(), EdgeNodeError> {
        Multiaddr::from_str(&multiaddr).map_err(|_| EdgeNodeError::InvalidMultiaddr)?;
        let state = self.state.lock().map_err(|_| EdgeNodeError::DialFailed)?;
        let tx = state.command_tx.as_ref().ok_or(EdgeNodeError::NotRunning)?;
        tx.send(HostCommand::Dial(multiaddr))
            .map_err(|_| EdgeNodeError::DialFailed)
    }

    /// Stops the Swarm and joins its runtime thread.
    pub fn stop(&self) -> Result<(), EdgeNodeError> {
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
        Ok(())
    }

    pub fn status(&self) -> EdgeNodeStatus {
        let state = self.state.lock().expect("edge node state poisoned");
        EdgeNodeStatus {
            running: state.join.is_some(),
            peer_id: state.peer_id.clone(),
            listen_address: state.listen_address.clone(),
            active_connections: state.active_connections.load(Ordering::SeqCst),
        }
    }
}

fn build_swarm(identity_seed: Vec<u8>) -> Result<Swarm<EdgeBehaviour>, ()> {
    let mut seed = Zeroizing::new(identity_seed);
    let keypair = identity::Keypair::ed25519_from_bytes(&mut seed).map_err(|_| ())?;
    seed.zeroize();
    let swarm = libp2p::SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(|_| ())?
        .with_quic()
        .with_behaviour(|key| EdgeBehaviour {
            identify: identify::Behaviour::new(identify::Config::new(
                "/iao/federation/1.0.0".into(), key.public(),
            )),
            ping: ping::Behaviour::default(),
            edge: request_response::Behaviour::with_codec(
                EdgeCodec,
                [(StreamProtocol::new(EDGE_FEDERATION_PROTOCOL), request_response::ProtocolSupport::Full)],
                request_response::Config::default(),
            ),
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
    storage: Arc<Mutex<Option<StorageConfig>>>,
) {
    let mut swarm = match build_swarm(identity_seed.to_vec()) {
        Ok(swarm) => swarm,
        Err(_) => {
            let _ = ready_tx.send(Err(()));
            return;
        }
    };

    let peer_id = swarm.local_peer_id().to_string();
    let listen_addr: Multiaddr = match "/ip4/0.0.0.0/tcp/0".parse() {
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
    let quic_addr: Multiaddr = match "/ip4/0.0.0.0/udp/0/quic-v1".parse() {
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

    let mut addresses = Vec::new();
    let listen_address = loop {
        tokio::select! {
            command = command_rx.recv() => {
                match command {
                    Some(HostCommand::Stop) | None => {
                        let _ = ready_tx.send(Err(()));
                        return;
                    }
                    Some(HostCommand::Dial(address)) => {
                        if let Ok(address) = Multiaddr::from_str(&address) {
                            let _ = swarm.dial(address);
                        }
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

    let _ = ready_tx.send(Ok((peer_id, listen_address)));

    loop {
        tokio::select! {
            command = command_rx.recv() => {
                match command {
                    Some(HostCommand::Stop) | None => break,
                    Some(HostCommand::Dial(address)) => {
                        if let Ok(address) = Multiaddr::from_str(&address) {
                            let _ = swarm.dial(address);
                        }
                    }
                }
            }
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::Behaviour(request_response::Event::Message {
                        peer, message: request_response::Message::Request { request, channel, .. }
                    }) => {
                        let response = handle_edge_request(request, &peer, &identity_seed, &storage);
                        let _ = swarm.behaviour_mut().edge.send_response(channel, response);
                    }
                    SwarmEvent::ConnectionEstablished { .. } => {
                        active_connections.fetch_add(1, Ordering::SeqCst);
                    }
                    SwarmEvent::ConnectionClosed { .. } => {
                        let _ = active_connections.fetch_update(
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

    #[test]
    fn host_starts_reports_identity_and_stops_cleanly() {
        let node = EdgeNode::new(vec![7; 32]).expect("valid Ed25519 seed");
        let status = node.start().expect("Swarm should start");
        assert!(status.running);
        assert!(!status.peer_id.is_empty());
        assert!(status.listen_address.contains("/tcp/"));
        node.stop().expect("Swarm should stop");
        assert!(!node.status().running);
    }

    #[test]
    fn libp2p_identity_is_stable_for_the_same_owner_seed() {
        let first = build_swarm(vec![9; 32]).expect("first Swarm");
        let second = build_swarm(vec![9; 32]).expect("second Swarm");
        assert_eq!(first.local_peer_id(), second.local_peer_id());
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
