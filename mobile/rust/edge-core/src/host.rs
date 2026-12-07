use std::{
    net::SocketAddr,
    str::FromStr,
    sync::{mpsc, Mutex},
    thread::{self, JoinHandle},
    time::Duration,
};

use futures::StreamExt;
use libp2p::{
    identify, noise, ping,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, Swarm,
};
use tokio::sync::{mpsc as tokio_mpsc, oneshot};

#[derive(NetworkBehaviour)]
struct EdgeBehaviour {
    identify: identify::Behaviour,
    ping: ping::Behaviour,
}

enum HostCommand {
    Dial(String),
}

struct RuntimeState {
    command_tx: Option<tokio_mpsc::UnboundedSender<HostCommand>>,
    stop_tx: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<()>>,
    peer_id: String,
    listen_address: String,
    connected_peers: u32,
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self {
            command_tx: None,
            stop_tx: None,
            join: None,
            peer_id: String::new(),
            listen_address: String::new(),
            connected_peers: 0,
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
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct EdgeNodeStatus {
    pub running: bool,
    pub peer_id: String,
    pub listen_address: String,
    pub connected_peers: u32,
}

#[derive(uniffi::Object)]
pub struct EdgeNode {
    state: Mutex<RuntimeState>,
}

#[uniffi::export]
impl EdgeNode {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self { state: Mutex::new(RuntimeState::default()) }
    }

    /// Starts a real TCP/QUIC libp2p Swarm with Noise authentication,
    /// Yamux multiplexing, Identify and Ping. The Swarm is polled on its
    /// own Tokio runtime thread until stop() is called.
    pub fn start(&self) -> Result<EdgeNodeStatus, EdgeNodeError> {
        let mut state = self.state.lock().map_err(|_| EdgeNodeError::StartFailed)?;
        if state.join.is_some() {
            return Err(EdgeNodeError::AlreadyRunning);
        }

        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (stop_tx, stop_rx) = oneshot::channel();
        let (command_tx, command_rx) = tokio_mpsc::unbounded_channel();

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

                runtime.block_on(async move {
                    let result = run_swarm(stop_rx, command_rx, ready_tx).await;
                    let _ = result;
                });
            })
            .map_err(|_| EdgeNodeError::StartFailed)?;

        let (peer_id, listen_address) = match ready_rx.recv_timeout(Duration::from_secs(15)) {
            Ok(Ok(value)) => value,
            Ok(Err(())) => {
                let _ = join.join();
                return Err(EdgeNodeError::StartFailed);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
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
        state.connected_peers = 0;
        state.command_tx = Some(command_tx);
        state.stop_tx = Some(stop_tx);
        state.join = Some(join);

        Ok(EdgeNodeStatus {
            running: true,
            peer_id: state.peer_id.clone(),
            listen_address: state.listen_address.clone(),
            connected_peers: state.connected_peers,
        })
    }

    /// Dials a peer using a complete libp2p multiaddress.
    pub fn dial(&self, multiaddr: String) -> Result<(), EdgeNodeError> {
        Multiaddr::from_str(&multiaddr).map_err(|_| EdgeNodeError::InvalidMultiaddr)?;
        let state = self.state.lock().map_err(|_| EdgeNodeError::DialFailed)?;
        let tx = state.command_tx.as_ref().ok_or(EdgeNodeError::NotRunning)?;
        tx.send(HostCommand::Dial(multiaddr)).map_err(|_| EdgeNodeError::DialFailed)
    }

    /// Stops the Swarm and joins its runtime thread.
    pub fn stop(&self) -> Result<(), EdgeNodeError> {
        let (stop_tx, join) = {
            let mut state = self.state.lock().map_err(|_| EdgeNodeError::StartFailed)?;
            let stop_tx = state.stop_tx.take().ok_or(EdgeNodeError::NotRunning)?;
            let join = state.join.take().ok_or(EdgeNodeError::NotRunning)?;
            state.command_tx = None;
            (stop_tx, join)
        };
        let _ = stop_tx.send(());
        join.join().map_err(|_| EdgeNodeError::StartFailed)?;
        let mut state = self.state.lock().map_err(|_| EdgeNodeError::StartFailed)?;
        state.peer_id.clear();
        state.listen_address.clear();
        state.connected_peers = 0;
        Ok(())
    }

    pub fn status(&self) -> EdgeNodeStatus {
        let state = self.state.lock().expect("edge node state poisoned");
        EdgeNodeStatus {
            running: state.join.is_some(),
            peer_id: state.peer_id.clone(),
            listen_address: state.listen_address.clone(),
            connected_peers: state.connected_peers,
        }
    }
}

async fn run_swarm(
    mut stop_rx: oneshot::Receiver<()>,
    mut command_rx: tokio_mpsc::UnboundedReceiver<HostCommand>,
    ready_tx: mpsc::SyncSender<Result<(String, String), ()>>,
) -> Result<(), ()> {
    let mut swarm = libp2p::SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(tcp::Config::default(), noise::Config::new, yamux::Config::default)
        .map_err(|_| ())?
        .with_quic()
        .with_behaviour(|key| EdgeBehaviour {
            identify: identify::Behaviour::new(identify::Config::new(
                "/iao/federation/1.0.0".into(),
                key.public(),
            )),
            ping: ping::Behaviour::default(),
        })
        .map_err(|_| ())?
        .build();

    let peer_id = swarm.local_peer_id().to_string();
    let listen_addr: Multiaddr = "/ip4/0.0.0.0/tcp/0".parse().map_err(|_| ())?;
    swarm.listen_on(listen_addr).map_err(|_| ())?;

    // QUIC is enabled as a second transport. A separate listener allows
    // platforms and networks to use whichever transport is reachable.
    let quic_addr: Multiaddr = "/ip4/0.0.0.0/udp/0/quic-v1".parse().map_err(|_| ())?;
    swarm.listen_on(quic_addr).map_err(|_| ())?;

    let mut addresses = Vec::new();
    let listen_address = loop {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr { address, .. } => {
                addresses.push(address.to_string());
                if addresses.len() == 2 {
                    break addresses.join(" ; ");
                }
            }
            SwarmEvent::ListenerError { .. } => {
                let _ = ready_tx.send(Err(()));
                return Err(());
            }
            _ => {}
        }
    };

    let _ = ready_tx.send(Ok((peer_id, listen_address)));

    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            command = command_rx.recv() => {
                match command {
                    Some(HostCommand::Dial(address)) => {
                        if let Ok(address) = Multiaddr::from_str(&address) {
                            let _ = swarm.dial(address);
                        }
                    }
                    None => break,
                }
            }
            event = swarm.select_next_some() => {
                if let SwarmEvent::ConnectionEstablished { .. } = event {
                    // Connection counts are surfaced in a later telemetry slice.
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_starts_reports_identity_and_stops_cleanly() {
        let node = EdgeNode::new();
        let status = node.start().expect("Swarm should start");
        assert!(status.running);
        assert!(!status.peer_id.is_empty());
        assert!(status.listen_address.contains("/tcp/"));
        node.stop().expect("Swarm should stop");
        assert!(!node.status().running);
    }

    #[test]
    fn host_rejects_dial_when_stopped() {
        let node = EdgeNode::new();
        assert!(matches!(node.dial("/ip4/127.0.0.1/tcp/1234".into()), Err(EdgeNodeError::NotRunning)));
    }
}
