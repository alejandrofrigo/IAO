(() => {
  async function probe(candidates, options = {}) {
    const api = window.IAOGPT_LIBP2P_BROWSER;
    if (!api || typeof api.createNode !== "function") throw new Error("LIBP2P_BROWSER_BUNDLE_NOT_READY");
    if (typeof window.WebTransport !== "function") throw new Error("WEBTRANSPORT_API_UNAVAILABLE");
    const timeoutMs = Number(options.timeoutMs || 30000);
    const node = await api.createNode();
    const results = [];
    try {
      await node.start();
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
          try {
            const remoteInfo = await node.peerStore.get(connection.remotePeer);
            remoteProtocols = Array.from(remoteInfo.protocols || []);
          } catch {}
          const relayServiceSupported = remoteProtocols.some(protocol =>
            protocol.includes("/libp2p/circuit/relay/0.2.0/stop"));
          const result = {
            peerId: candidate.peerId,
            actualPeerId,
            multiaddr: candidate.multiaddr,
            status: actualPeerId === candidate.peerId ? "PASS" : "PEER_ID_MISMATCH",
            transport: "webtransport",
            relayServiceSupported,
            relayMultiaddrs,
            relayReservationEstablished: relayMultiaddrs.length > 0,
            webrtcRelayMultiaddrs: relayMultiaddrs
          };
          await node.hangUp(connection.remotePeer).catch(() => {});
          return result;
        } catch (error) {
          return {
            peerId: candidate.peerId,
            multiaddr: candidate.multiaddr,
            status: "FAILED",
            error: error?.message || String(error),
            transport: "webtransport"
          };
        }
      });
      results.push(...await Promise.all(attempts));
      return {
        schema: "IAOGPT_BROWSER_WEBTRANSPORT_PROBE_V1",
        result: results.some(item => item.status === "PASS") ? "PASS" : "FAILED",
        webTransportAvailable: true,
        localPeerId: node.peerId.toString(),
        results,
        relayReservationEstablished: results.some(item => item.relayReservationEstablished),
        relayCandidatesSupportingService: results.filter(item => item.relayServiceSupported).map(item => item.peerId),
        observedAt: new Date().toISOString()
      };
    } finally {
      await node.stop().catch(() => {});
    }
  }
  window.IAOGPTBrowserLibp2pProbe = Object.freeze({ probe });
})();
