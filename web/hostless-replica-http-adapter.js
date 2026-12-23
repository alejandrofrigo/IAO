/* Optional HTTPS adapter for independently operated IAOGPT replica peers.
 * The remote peer must implement the documented /v1/replica/blocks contract and
 * sign durable receipts with the Ed25519 key matching the configured peerId.
 */
(() => {
  "use strict";

  class HttpReplicaAdapter {
    constructor({ endpoint, peerId, fetchImpl = fetch }) {
      if (typeof endpoint !== "string") throw new Error("REPLICA_ENDPOINT_REQUIRED");
      const url = new URL(endpoint);
      if (url.protocol !== "https:" || url.username || url.password) {
        throw new Error("HTTPS_REPLICA_ENDPOINT_REQUIRED");
      }
      if (typeof peerId !== "string" || !peerId) throw new Error("REPLICA_PEER_ID_REQUIRED");
      if (typeof fetchImpl !== "function") throw new Error("FETCH_IMPLEMENTATION_REQUIRED");
      this.endpoint = url.toString().replace(/\/$/, "");
      this.peerId = peerId;
      this.fetch = fetchImpl;
    }

    async storeBlock(block, { retentionUntil, durable = true } = {}) {
      if (!block || typeof block.cid !== "string" || typeof block.bytes !== "string") {
        throw new Error("INVALID_REPLICA_BLOCK");
      }
      const response = await this.fetch(this.endpoint + "/v1/replica/blocks", {
        method: "POST",
        headers: { "content-type": "application/json" },
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "no-referrer",
        body: JSON.stringify({ block, retentionUntil, durable })
      });
      if (!response.ok) throw new Error("REPLICA_STORE_HTTP_" + response.status);
      const receipt = await response.json();
      if (!receipt || receipt.peerId !== this.peerId || receipt.cid !== block.cid) {
        throw new Error("REPLICA_RECEIPT_IDENTITY_MISMATCH");
      }
      return receipt;
    }

    async fetchBlock(cid) {
      if (typeof cid !== "string" || !cid) throw new Error("INVALID_BLOCK_CID");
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
      if (!block || block.cid !== cid) throw new Error("REPLICA_BLOCK_CID_MISMATCH");
      return block;
    }
  }

  window.IAOGPTHttpReplicaAdapter = HttpReplicaAdapter;
})();
