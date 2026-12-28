import fs from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import WebSocket from "ws";
import { schnorr } from "@noble/curves/secp256k1";

const config = JSON.parse(fs.readFileSync("web/federation-bootstrap.json", "utf8"));
const secretKey = schnorr.utils.randomPrivateKey();
const pubkey = Buffer.from(schnorr.getPublicKey(secretKey)).toString("hex");
const created_at = Math.floor(Date.now() / 1000);
const tags = [["t", "iaogpt-federation-v1"], ["t", "iaogpt-federation-probe-v1"]];
const content = JSON.stringify({ type: "probe", nonce: randomUUID(), expiresAt: Date.now() + 30000 });
const id = createHash("sha256").update(JSON.stringify([0, pubkey, created_at, 20000, tags, content])).digest("hex");
const event = {
  pubkey,
  created_at,
  kind: 20000,
  tags,
  content,
  id,
  sig: Buffer.from(schnorr.sign(Buffer.from(id, "hex"), secretKey)).toString("hex")
};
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
    let sent = false;
    let finished = false;
    const finish = (status, detail = "") => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      try { if (connected) socket.send(JSON.stringify(["CLOSE", subscriptionId])); } catch {}
      try { socket?.close(); } catch {}
      resolve({ url, status, detail, elapsed_ms: Date.now() - started });
    };
    const timer = setTimeout(() => finish(connected ? (sent ? "WRITE_TIMEOUT" : "SUBSCRIPTION_TIMEOUT") : "CONNECT_TIMEOUT"), 9000);
    try {
      socket = new WebSocket(url, { handshakeTimeout: 6500, perMessageDeflate: false });
      socket.on("open", () => {
        connected = true;
        socket.send(JSON.stringify(["REQ", subscriptionId, filter]));
      });
      socket.on("message", raw => {
        let message;
        try { message = JSON.parse(String(raw)); } catch { return; }
        if (!Array.isArray(message)) return;
        if (message[0] === "EOSE" && message[1] === subscriptionId && !sent) {
          sent = true;
          socket.send(JSON.stringify(["EVENT", event]));
        } else if (message[0] === "OK" && message[1] === id) {
          finish(message[2] === true ? "NIP01_WRITE_ACCEPTED" : "WRITE_REJECTED", String(message[3] || ""));
        } else if (message[0] === "CLOSED" && message[1] === subscriptionId) {
          finish("SUBSCRIPTION_REJECTED", String(message[2] || ""));
        } else if (message[0] === "NOTICE") {
          finish("RELAY_NOTICE", String(message[1] || ""));
        }
      });
      socket.on("error", error => finish(connected ? "WEBSOCKET_ERROR" : "CONNECT_ERROR", error.message));
      socket.on("close", (code, reason) => {
        if (!finished) finish(connected ? "CLOSED_BEFORE_WRITE_ACK" : "CLOSED_BEFORE_CONNECT", String(reason || code));
      });
    } catch (error) {
      finish("CONNECT_ERROR", error.message);
    }
  });
}

const results = await Promise.all(config.signal_relays.map(probe));
const accepted = results.filter(item => item.status === "NIP01_WRITE_ACCEPTED").length;
const summary = {
  schema: "IAOGPT_PUBLIC_NOSTR_RELAY_PROBE_V1",
  observed_at: new Date().toISOString(),
  protocol: "NIP-01",
  probe_event_kind: 20000,
  published_events: 1,
  probe_event_ephemeral: true,
  probe_event_contains_user_data: false,
  configured_relays: config.signal_relays.length,
  relay_writes_accepted: accepted,
  status: accepted >= 2 ? "MULTI_RELAY_READY" : "DEGRADED",
  relay_results: results
};
fs.mkdirSync("artifacts/nostr-relay-probe", { recursive: true });
fs.writeFileSync("artifacts/nostr-relay-probe/summary.json", JSON.stringify(summary, null, 2));
console.log(JSON.stringify(summary));
console.log(accepted >= 2 ? "NOSTR_PUBLIC_RELAYS_READY" : "NOSTR_PUBLIC_RELAYS_DEGRADED");
