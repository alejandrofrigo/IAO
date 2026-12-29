import { createLibp2p } from "libp2p";
import { multiaddr } from "@multiformats/multiaddr";
import { webTransport } from "@libp2p/webtransport";
import { webSockets } from "@libp2p/websockets";
import { webRTC } from "@libp2p/webrtc";
import { circuitRelayTransport } from "@libp2p/circuit-relay-v2";
import { dcutr } from "@libp2p/dcutr";
import { noise } from "@libp2p/noise";
import { yamux } from "@libp2p/yamux";
import { identify } from "@libp2p/identify";
import { kadDHT, removePrivateAddressesMapper } from "@libp2p/kad-dht";
import { ping } from "@libp2p/ping";

const api = {
  multiaddr,
  createNode: async options => {
    const transports = [];
    const listen = ["/p2p-circuit"];
    if (typeof WebTransport === "function") transports.push(webTransport());
    if (typeof WebSocket === "function") transports.push(webSockets());
    if (typeof RTCPeerConnection === "function") {
      transports.push(webRTC());
      listen.push("/webrtc");
    }
    if (transports.length === 0) throw new Error("LIBP2P_BROWSER_NO_SUPPORTED_BASE_TRANSPORT");
    transports.push(circuitRelayTransport());
    const node = await createLibp2p({
      addresses: { listen },
      transports,
      connectionEncryption: [noise()],
      streamMuxers: [yamux()],
      services: {
        identify: identify(),
        ping: ping(),
        dcutr: dcutr(),
        dht: kadDHT({
          protocol: "/ipfs/kad/1.0.0",
          clientMode: true,
          peerInfoMapper: removePrivateAddressesMapper
        })
      }
    });
    return node;
  }
};

window.IAOGPT_LIBP2P_BROWSER = api;
