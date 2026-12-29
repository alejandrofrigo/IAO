(() => {
  async function probe(candidates, options = {}) {
    const api = window.IAOGPT_LIBP2P_BROWSER;
    if (!api || typeof api.createNode !== "function") throw new Error("LIBP2P_BROWSER_BUNDLE_NOT_READY");
    const timeoutMs = Number(options.timeoutMs || 30000);
    const node = await api.createNode();
    const results = [];
    try {
      await node.start();
      const localMultiaddrs = node.getMultiaddrs().map(address => address.toString());
      const webrtcListenerAvailable = localMultiaddrs.some(address => address.includes("/webrtc/p2p/" + node.peerId.toString()));
      if (typeof RTCPeerConnection === "function" && !webrtcListenerAvailable) throw new Error("LIBP2P_WEBRTC_LISTENER_UNAVAILABLE");
      const attempts = candidates.map(async candidate => {
        try {
          const connection = await Promise.race([
            node.dial(api.multiaddr(candidate.multiaddr)),
            new Promise((_, reject) => setTimeout(() => reject(new Error("WEBTRANSPORT_DIAL_TIMEOUT")), timeoutMs))
          ]);
          const actualPeerId = connection.remotePeer.toString();
          const relayDeadline = Date.now() + Math.min(timeoutMs, 10000);
          let relayMultiaddrs = [];
          while (Date.now() < relayDeadline) {
            relayMultiaddrs = node.getMultiaddrs().map(address => address.toString())
              .filter(address => address.includes("/p2p-circuit/p2p/" + node.peerId.toString()));
            if (relayMultiaddrs.length) break;
            await new Promise(resolve => setTimeout(resolve, 250));
          }
          let remoteProtocols = [];
          const identifyDeadline = Date.now() + 5000;
          while (Date.now() < identifyDeadline) {
            try {
              const remoteInfo = await node.peerStore.get(connection.remotePeer);
              remoteProtocols = Array.from(remoteInfo.protocols || []);
              if (remoteProtocols.some(protocol => protocol.includes("/libp2p/circuit/relay/0.2.0/"))) break;
            } catch {}
            await new Promise(resolve => setTimeout(resolve, 200));
          }
          const relayServiceSupported = relayMultiaddrs.length > 0 || remoteProtocols.some(protocol =>
            protocol.includes("/libp2p/circuit/relay/0.2.0/hop") ||
            protocol.includes("/libp2p/circuit/relay/0.2.0/stop"));
          const result = {
            peerId: candidate.peerId,
            actualPeerId,
            multiaddr: candidate.multiaddr,
            status: actualPeerId === candidate.peerId ? "PASS" : "PEER_ID_MISMATCH",
            transport: candidate.transport || (candidate.multiaddr.includes("/tls/ws") ? "websockets" : "webtransport"),
            source: candidate.source || "bootstrap-manifest",
            relayServiceSupported,
            relayMultiaddrs,
            relayReservationEstablished: relayMultiaddrs.length > 0,
            webrtcListenerAvailable,
            webrtcRelayMultiaddrs: relayMultiaddrs.map(address => address.replace("/p2p-circuit/p2p/" + node.peerId.toString(), "/p2p-circuit/webrtc/p2p/" + node.peerId.toString()))
          };
          await node.hangUp(connection.remotePeer).catch(() => {});
          return result;
        } catch (error) {
          return {
            peerId: candidate.peerId,
            multiaddr: candidate.multiaddr,
            status: "FAILED",
            error: error?.message || String(error),
            transport: candidate.transport || (candidate.multiaddr.includes("/tls/ws") ? "websockets" : "webtransport"),
            source: candidate.source || "bootstrap-manifest"
          };
        }
      });
      results.push(...await Promise.all(attempts));
      return {
        schema: "IAOGPT_BROWSER_LIBP2P_RELAY_PROBE_V1",
        result: webrtcListenerAvailable && results.some(item => item.status === "PASS" && item.relayServiceSupported === true && item.relayReservationEstablished === true) ? "PASS" : "FAILED",
        webTransportAvailable: typeof window.WebTransport === "function",
        webSocketsAvailable: typeof window.WebSocket === "function",
        webrtcListenerAvailable,
        localPeerId: node.peerId.toString(),
        localMultiaddrs,
        results,
        relayReservationEstablished: results.some(item => item.relayReservationEstablished === true),
        relayFallbackAvailable: webrtcListenerAvailable && results.some(item => item.status === "PASS" && item.relayServiceSupported === true && item.relayReservationEstablished === true),
        relayCandidatesSupportingService: results.filter(item => item.relayServiceSupported).map(item => item.peerId),
        observedAt: new Date().toISOString()
      };
    } finally {
      await node.stop().catch(() => {});
    }
  }
  window.IAOGPTBrowserLibp2pProbe = Object.freeze({ probe });
})();
