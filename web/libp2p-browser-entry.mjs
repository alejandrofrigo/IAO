import { createLibp2p } from "libp2p";
import { webTransport } from "@libp2p/webtransport";
import { circuitRelayTransport } from "@libp2p/circuit-relay-v2";
import { webRTC } from "@libp2p/webrtc";
import { identify } from "@libp2p/identify";
import { dcutr } from "@libp2p/dcutr";
import { noise } from "@libp2p/noise";
import { yamux } from "@libp2p/yamux";
import { multiaddr } from "@multiformats/multiaddr";
import { webSockets } from "@libp2p/websockets";

const createNode = async () => createLibp2p({
  addresses: { listen: ["/p2p-circuit", "/webrtc"] },
  transports: [circuitRelayTransport(), webSockets(), ...(typeof RTCPeerConnection === "function" ? [webRTC()] : []), ...(typeof WebTransport === "function" ? [webTransport()] : [])],
  connectionEncrypters: [noise()],
  streamMuxers: [yamux()],
  services: {
    identify: identify(),
    dcutr: dcutr()
  }
});

window.IAOGPT_LIBP2P_BROWSER = Object.freeze({
  createNode,
  multiaddr,
  transports: ["websockets", "webtransport", "webrtc", "circuit-relay-v2", "dcutr"],
  version: "libp2p-3.6.2"
});
