//! Self-operated Mainline UDP address-index service for IAOGPT.
//!
//! This service is a replaceable rendezvous component, not an identity or
//! membership authority. Endpoint records are signed by their publishers.
use std::{env, error::Error};

use n0_mainline::{Dht, Mode};
use serde::Serialize;
use udp_addr_index::Server;

const DEFAULT_PORT: u16 = 60125;
const RENDEZVOUS_HASH: [u8; 20] = [
    0xb8, 0x6c, 0x3d, 0x91, 0x0e, 0x1a, 0x67, 0xec, 0x9b, 0xa8, 0xa6, 0x9a, 0x95, 0xbd, 0x7f, 0x8b,
    0x08, 0xbe, 0x92, 0x3b,
];

#[derive(Serialize)]
struct Ready<'a> {
    schema: &'static str,
    status: &'static str,
    service: &'static str,
    bind: String,
    rendezvous_hash: &'a str,
    trust_authority: &'static str,
    storage: &'static str,
}

fn configured_port() -> Result<u16, Box<dyn Error>> {
    match env::var("IAO_IROH_INDEX_DHT_PORT") {
        Ok(value) => {
            let port = value.parse::<u16>()?;
            if port == 0 {
                return Err("IAO_IROH_INDEX_DHT_PORT_MUST_BE_NONZERO".into());
            }
            Ok(port)
        }
        Err(env::VarError::NotPresent) => Ok(DEFAULT_PORT),
        Err(error) => Err(error.into()),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let port = configured_port()?;

    // Server mode is intentional: this process must be independently
    // reachable on its advertised public UDP port and run persistently.
    let mut builder = Dht::builder();
    builder.mode(Mode::Server).port(port);
    let bootstrap_mode = match env::var("IAO_IROH_INDEX_BOOTSTRAP") {
        Ok(value) if value.trim().eq_ignore_ascii_case("none") => {
            builder.no_bootstrap();
            "disabled"
        }
        Ok(value) => {
            let nodes = value
                .split(',')
                .map(str::trim)
                .filter(|node| !node.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>();
            if nodes.is_empty() {
                return Err("IAO_IROH_INDEX_BOOTSTRAP_EMPTY".into());
            }
            builder.no_bootstrap().bootstrap(&nodes);
            "custom"
        }
        Err(env::VarError::NotPresent) => "default-mainline",
        Err(error) => return Err(error.into()),
    };
    let starting = serde_json::json!({
        "schema": "iaogpt-mainline-index-v1",
        "status": "starting",
        "bind": format!("0.0.0.0:{port}/udp"),
        "bootstrap_mode": bootstrap_mode,
        "membership_granted": false,
        "discovery": "pending until Mainline bootstrap completes",
        "trust_authority": "none; endpoint records are publisher-signed",
    });
    println!("{}", serde_json::to_string(&starting)?);
    std::io::Write::flush(&mut std::io::stdout())?;

    // The bootstrap list is replaceable. Operators can supply independent
    // Mainline nodes or disable outbound bootstrap for isolated diagnostics.
    let dht = builder.build()?;
    let index = Server::default();
    let _service = index
        .attach_with_rendezvous(dht, Some(RENDEZVOUS_HASH))
        .await?;

    let hash_hex = RENDEZVOUS_HASH
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let ready = Ready {
        schema: "iaogpt-mainline-index-v1",
        status: "serving",
        service: "udp-addr-index",
        bind: format!("0.0.0.0:{port}/udp"),
        rendezvous_hash: &hash_hex,
        trust_authority: "none; endpoint records are publisher-signed and verified by clients",
        storage: "in-memory with protocol TTL; not a durable federation replica",
    };
    println!("{}", serde_json::to_string(&ready)?);

    tokio::signal::ctrl_c().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use n0_future::StreamExt;
    use std::time::Duration;

    #[tokio::test]
    async fn address_index_announces_on_mainline_rendezvous() {
        let network = n0_mainline::Testnet::new(3).await.unwrap();
        let server_dht = network.nodes[0].clone();
        let index = Server::default();
        let _service = index
            .attach_with_rendezvous(server_dht, Some(RENDEZVOUS_HASH))
            .await
            .unwrap();

        let client = Dht::builder()
            .bootstrap(&network.bootstrap)
            .port(0)
            .build()
            .unwrap();
        let mut peers = client.get_peers(RENDEZVOUS_HASH.into()).await.unwrap();
        let found = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(batch) = peers.next().await {
                if !batch.is_empty() {
                    return true;
                }
            }
            false
        })
        .await
        .expect("Mainline address-index announcement lookup timed out");
        assert!(
            found,
            "local Mainline testnet did not return the address-index service"
        );
    }

    #[tokio::test]
    async fn no_bootstrap_mode_starts_without_external_dns() {
        let dht = Dht::builder()
            .mode(Mode::Server)
            .no_bootstrap()
            .port(0)
            .build()
            .unwrap();
        let index = Server::default();
        let _service = index
            .attach_with_rendezvous(dht, Some(RENDEZVOUS_HASH))
            .await
            .unwrap();
    }

    #[test]
    fn rendezvous_hash_is_the_public_addr_index_namespace() {
        assert_eq!(
            RENDEZVOUS_HASH,
            [
                0xb8, 0x6c, 0x3d, 0x91, 0x0e, 0x1a, 0x67, 0xec, 0x9b, 0xa8, 0xa6, 0x9a, 0x95, 0xbd,
                0x7f, 0x8b, 0x08, 0xbe, 0x92, 0x3b,
            ]
        );
    }

    #[test]
    fn default_port_is_nonzero() {
        assert_ne!(DEFAULT_PORT, 0);
    }
}
