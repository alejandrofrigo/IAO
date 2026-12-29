import { createLibp2p } from "libp2p";
import { webTransport } from "@libp2p/webtransport";
import { circuitRelayTransport } from "@libp2p/circuit-relay-v2";
import { webRTC } from "@libp2p/webrtc";
import { identify } from "@libp2p/identify";
import { noise } from "@chainsafe/libp2p-noise";
import { yamux } from "@chainsafe/libp2p-yamux";
import { multiaddr } from "@multiformats/multiaddr";

const createNode = async () => createLibp2p({
  addresses: { listen: ["/p2p-circuit"] },
  transports: [webTransport(), webRTC(), circuitRelayTransport()],
  connectionEncrypters: [noise()],
  streamMuxers: [yamux()],
  services: {
    identify: identify()
  }
});

window.IAOGPT_LIBP2P_BROWSER = Object.freeze({
  createNode,
  multiaddr,
  transports: ["webtransport", "webrtc", "circuit-relay-v2"],
  version: "libp2p-2.7.4"
});
