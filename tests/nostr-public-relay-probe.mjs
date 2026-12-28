import fs from "node:fs";
import { randomUUID } from "node:crypto";
import WebSocket from "ws";

const config = JSON.parse(fs.readFileSync("web/federation-bootstrap.json", "utf8"));
const filter = {
  kinds: [20000],
  "#t": ["iaogpt-federation-v1"],
  since: Math.floor(Date.now() / 1000) - 60,
  limit: 1
};

function probe(url) {
  return new Promise(resolve => {
    const started = Date.now();
    const subscriptionId = "iao-probe-" + randomUUID().replace(/-/g, "").slice(0, 20);
    let socket;
    let connected = false;
    let finished = false;
    const finish = (status, detail = "") => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      try { if (connected) socket.send(JSON.stringify(["CLOSE", subscriptionId])); } catch {}
      try { socket?.close(); } catch {}
      resolve({ url, status, detail, elapsed_ms: Date.now() - started });
    };
    const timer = setTimeout(() => finish(connected ? "SUBSCRIPTION_TIMEOUT" : "CONNECT_TIMEOUT"), 8000);
    try {
      socket = new WebSocket(url, { handshakeTimeout: 6000, perMessageDeflate: false });
      socket.on("open", () => {
        connected = true;
        socket.send(JSON.stringify(["REQ", subscriptionId, filter]));
      });
      socket.on("message", raw => {
        let message;
        try { message = JSON.parse(String(raw)); } catch { return; }
        if (!Array.isArray(message)) return;
        if (message[0] === "EOSE" && message[1] === subscriptionId) finish("NIP01_SUBSCRIBED");
        else if (message[0] === "CLOSED" && message[1] === subscriptionId) finish("SUBSCRIPTION_REJECTED", String(message[2] || ""));
        else if (message[0] === "NOTICE") finish("RELAY_NOTICE", String(message[1] || ""));
      });
      socket.on("error", error => finish(connected ? "WEBSOCKET_ERROR" : "CONNECT_ERROR", error.message));
      socket.on("close", (code, reason) => {
        if (!finished) finish(connected ? "CLOSED_BEFORE_EOSE" : "CLOSED_BEFORE_CONNECT", String(reason || code));
      });
    } catch (error) {
      finish("CONNECT_ERROR", error.message);
    }
  });
}

const results = await Promise.all(config.signal_relays.map(probe));
const reachable = results.filter(item => item.status === "NIP01_SUBSCRIBED").length;
const summary = {
  schema: "IAOGPT_PUBLIC_NOSTR_RELAY_PROBE_V1",
  observed_at: new Date().toISOString(),
  protocol: "NIP-01",
  published_events: 0,
  configured_relays: config.signal_relays.length,
  nip01_subscribed_relays: reachable,
  status: reachable >= 2 ? "MULTI_RELAY_READY" : "DEGRADED",
  relay_results: results
};
fs.mkdirSync("artifacts/nostr-relay-probe", { recursive: true });
fs.writeFileSync("artifacts/nostr-relay-probe/summary.json", JSON.stringify(summary, null, 2));
console.log(JSON.stringify(summary));
console.log(reachable >= 2 ? "NOSTR_PUBLIC_RELAYS_READY" : "NOSTR_PUBLIC_RELAYS_DEGRADED");
