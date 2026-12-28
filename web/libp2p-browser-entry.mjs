import { createLibp2p } from "libp2p";
import { webTransport } from "@libp2p/webtransport";
import { identify } from "@libp2p/identify";
import { noise } from "@chainsafe/libp2p-noise";
import { yamux } from "@chainsafe/libp2p-yamux";
import { multiaddr } from "@multiformats/multiaddr";

const createNode = async () => createLibp2p({
  transports: [webTransport()],
  connectionEncrypters: [noise()],
  streamMuxers: [yamux()],
  services: {
    identify: identify()
  }
});

window.IAOGPT_LIBP2P_BROWSER = Object.freeze({
  createNode,
  multiaddr,
  transports: ["webtransport"],
  version: "libp2p-2.7.4"
});
