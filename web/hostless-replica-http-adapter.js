/* Content-addressed HTTPS adapter for independently operated IAOGPT peers.
 * The remote peer is untrusted until its Ed25519 receipt and content hash verify.
 * CID format for this adapter: sha256:<lowercase-hex-digest>.
 */
(() => {
  "use strict";
  const enc = new TextEncoder();
  const decode64 = value => {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    return Uint8Array.from(atob(normalized + "=".repeat((4 - normalized.length % 4) % 4)), c => c.charCodeAt(0));
  };
  const encode64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  const canonical = value => Array.isArray(value) ? "[" + value.map(canonical).join(",") + "]" :
    value && typeof value === "object" ? "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}" :
    JSON.stringify(value);
  const hex = bytes => [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2, "0")).join("");
  const digest = async bytes => crypto.subtle.digest("SHA-256", bytes);
  const blockBytes = block => decode64(block.bytes);

  class HttpReplicaAdapter {
    constructor({ endpoint, peerId, fetchImpl = fetch }) {
      if (typeof endpoint !== "string") throw new Error("REPLICA_ENDPOINT_REQUIRED");
      const url = new URL(endpoint);
      if (url.protocol !== "https:" || url.username || url.password) throw new Error("HTTPS_REPLICA_ENDPOINT_REQUIRED");
      if (typeof peerId !== "string" || !peerId) throw new Error("REPLICA_PEER_ID_REQUIRED");
      if (typeof fetchImpl !== "function") throw new Error("FETCH_IMPLEMENTATION_REQUIRED");
      this.endpoint = url.toString().replace(/\/$/, "");
      this.peerId = peerId;
      this.fetch = fetchImpl;
    }

    async verifyBlock(block, expectedCid = block?.cid) {
      if (!block || typeof block.bytes !== "string" || typeof block.cid !== "string" || block.cid !== expectedCid) {
        throw new Error("INVALID_REPLICA_BLOCK");
      }
      const actual = "sha256:" + hex(await digest(blockBytes(block)));
      if (actual !== block.cid) throw new Error("REPLICA_BLOCK_CONTENT_HASH_MISMATCH");
      return true;
    }

    async verifyReceipt(receipt, { cid, retentionUntil } = {}) {
      const body = receipt?.body;
      if (receipt?.schema !== "IAOGPT_REPLICA_RECEIPT_V1" || !body ||
          body.peerId !== this.peerId || body.cid !== cid || body.durable !== true ||
          !Number.isSafeInteger(body.storedAt) || !Number.isSafeInteger(body.retentionUntil) ||
          body.retentionUntil < (retentionUntil || 0) || typeof receipt.signature !== "string" ||
          typeof receipt.publicKey !== "string") throw new Error("REPLICA_RECEIPT_CLAIM_INVALID");
      const rawKey = decode64(receipt.publicKey);
      const keyId = encode64(await digest(rawKey));
      if (keyId !== this.peerId) throw new Error("REPLICA_RECEIPT_IDENTITY_MISMATCH");
      const key = await crypto.subtle.importKey("raw", rawKey, { name: "Ed25519" }, false, ["verify"]);
      const valid = await crypto.subtle.verify("Ed25519", key, decode64(receipt.signature), enc.encode(canonical(body)));
      if (!valid) throw new Error("REPLICA_RECEIPT_SIGNATURE_INVALID");
      return receipt;
    }

    async storeBlock(block, { retentionUntil, durable = true } = {}) {
      await this.verifyBlock(block);
      if (!Number.isSafeInteger(retentionUntil) || retentionUntil <= Date.now()) throw new Error("REPLICA_RETENTION_LEASE_REQUIRED");
      if (durable !== true) throw new Error("DURABLE_REPLICA_REQUIRED");
      const response = await this.fetch(this.endpoint + "/v1/replica/blocks", {
        method: "POST",
        headers: { "content-type": "application/json" },
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "no-referrer",
        body: JSON.stringify({ block, retentionUntil, durable: true })
      });
      if (!response.ok) throw new Error("REPLICA_STORE_HTTP_" + response.status);
      return this.verifyReceipt(await response.json(), { cid: block.cid, retentionUntil });
    }

    async fetchBlock(cid) {
      if (typeof cid !== "string" || !/^sha256:[a-f0-9]{64}$/.test(cid)) throw new Error("INVALID_BLOCK_CID");
      const response = await this.fetch(this.endpoint + "/v1/replica/blocks/" + encodeURIComponent(cid), {
        method: "GET",
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "no-referrer"
      });
      if (response.status === 404) return null;
      if (!response.ok) throw new Error("REPLICA_FETCH_HTTP_" + response.status);
      const block = await response.json();
      await this.verifyBlock(block, cid);
      return block;
    }
  }

  window.IAOGPTHttpReplicaAdapter = HttpReplicaAdapter;
})();
