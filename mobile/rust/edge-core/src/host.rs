use std::{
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
    Stop,
}

struct RuntimeState {
    command_tx: Option<tokio_mpsc::UnboundedSender<HostCommand>>,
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
                    let result = run_swarm(command_rx, ready_tx).await;
                    let _ = result;
                });
            })
            .map_err(|_| EdgeNodeError::StartFailed)?;

        let (peer_id, listen_address) = match ready_rx.recv_timeout(Duration::from_secs(15)) {
            Ok(Ok(value)) => value,
            Ok(Err(())) => {
                let _ = command_tx.send(HostCommand::Stop);
                let _ = command_tx.send(HostCommand::Stop);
                let _ = join.join();
                return Err(EdgeNodeError::StartFailed);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = command_tx.send(HostCommand::Stop);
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
            let command_tx = state.command_tx.take().ok_or(EdgeNodeError::NotRunning)?;
            let join = state.join.take().ok_or(EdgeNodeError::NotRunning)?;
            (command_tx, join)
        };
        let _ = command_tx.send(HostCommand::Stop);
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
    mut command_rx: tokio_mpsc::UnboundedReceiver<HostCommand>,
    ready_tx: mpsc::SyncSender<Result<(String, String), ()>>,
) -> Result<(), ()> {
    let swarm_result = libp2p::SwarmBuilder::with_new_identity()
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
    let mut swarm = match swarm_result {
        Ok(swarm) => swarm,
        Err(_) => {
            let _ = ready_tx.send(Err(()));
            return Err(());
        }
    };

    let peer_id = swarm.local_peer_id().to_string();
    let listen_addr: Multiaddr = match "/ip4/0.0.0.0/tcp/0".parse() {
        Ok(addr) => addr,
        Err(_) => { let _ = ready_tx.send(Err(())); return Err(()); }
    };
    if swarm.listen_on(listen_addr).is_err() {
        let _ = ready_tx.send(Err(()));
        return Err(());
    }

    // QUIC is enabled as a second transport. A separate listener allows
    // platforms and networks to use whichever transport is reachable.
    let quic_addr: Multiaddr = match "/ip4/0.0.0.0/udp/0/quic-v1".parse() {
        Ok(addr) => addr,
        Err(_) => { let _ = ready_tx.send(Err(())); return Err(()); }
    };
    if swarm.listen_on(quic_addr).is_err() {
        let _ = ready_tx.send(Err(()));
        return Err(());
    }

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
