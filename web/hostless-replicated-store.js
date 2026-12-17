/* Content-addressed browser store with signed replica receipts.
 * Replication adapters are injected; this module never treats local IndexedDB
 * as a remote durable replica or claims quorum without independently verified receipts.
 */
(() => {
  "use strict";
  const DB = "iaogpt-replicated-store-v1";
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
  const unb64 = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
  const canonical = value => JSON.stringify(value);
  const digest = async bytes => b64(await crypto.subtle.digest("SHA-256", bytes));

  class ReplicatedStore {
    constructor({ identity, replicas = [], quorum = 2, retentionMs = 86400000, onApply = async () => {} }) {
      if (!identity || !identity.privateKey || !identity.publicKey) throw new Error("AUTHOR_IDENTITY_REQUIRED");
      if (!Number.isInteger(quorum) || quorum < 1) throw new Error("INVALID_QUORUM");
      if (!Array.isArray(replicas) || replicas.length < quorum) throw new Error("REPLICA_SET_BELOW_QUORUM");
      this.identity = identity;
      this.replicas = replicas;
      this.quorum = quorum;
      this.retentionMs = retentionMs;
      this.onApply = onApply;
      this.db = null;
      this.authorPublicKey = null;
      this.authorId = null;
    }

    async open() {
      this.db = await new Promise((resolve, reject) => {
        const req = indexedDB.open(DB, 1);
        req.onupgradeneeded = () => {
          const db = req.result;
          for (const name of ["blocks", "receipts", "applied"]) {
            if (!db.objectStoreNames.contains(name)) db.createObjectStore(name, { keyPath: "id" });
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
      this.authorPublicKey = b64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      this.authorId = await digest(encoder.encode(this.authorPublicKey));
      return this;
    }

    request(store, method, value) {
      return new Promise((resolve, reject) => {
        const tx = this.db.transaction(store, "readwrite");
        const req = tx.objectStore(store)[method](value);
        let result;
        req.onsuccess = () => { result = req.result; };
        req.onerror = () => reject(req.error);
        tx.oncomplete = () => resolve(result);
        tx.onabort = () => reject(tx.error || new Error("INDEXEDDB_TRANSACTION_ABORTED"));
        tx.onerror = () => reject(tx.error || new Error("INDEXEDDB_TRANSACTION_FAILED"));
      });
    }

    async sign(value) {
      return b64(await crypto.subtle.sign("Ed25519", this.identity.privateKey, encoder.encode(canonical(value))));
    }

    async verify(publicKey, value, signature) {
      const key = await crypto.subtle.importKey("raw", unb64(publicKey), { name: "Ed25519" }, false, ["verify"]);
      return crypto.subtle.verify("Ed25519", key, unb64(signature), encoder.encode(canonical(value)));
    }

    async put(value) {
      if (!this.db) throw new Error("STORE_NOT_OPEN");
      const bytes = encoder.encode(typeof value === "string" ? value : canonical(value));
      const cid = await digest(bytes);
      const metadata = { cid, authorId: this.authorId, authorPublicKey: this.authorPublicKey, size: bytes.byteLength, createdAt: Date.now(), schema: "iaogpt-block-v1" };
      const signature = await this.sign(metadata);
      await this.request("blocks", "put", { id: cid, bytes: b64(bytes), metadata, signature });
      const block = { cid, bytes: b64(bytes), metadata, signature };
      const requestedRetentionUntil = Date.now() + this.retentionMs;
      const settled = await Promise.allSettled(this.replicas.map(replica => replica.storeBlock(block, {
        retentionUntil: requestedRetentionUntil,
        durable: true
      })));
      const receipts = [];
      for (let i = 0; i < settled.length; i++) {
        const item = settled[i];
        if (item.status !== "fulfilled") continue;
        const receipt = item.value;
        if (await this.verifyReceipt(receipt, cid, this.replicas[i].peerId, requestedRetentionUntil)) {
          receipts.push(receipt);
          await this.request("receipts", "put", { id: cid + ":" + receipt.peerId, ...receipt });
        }
      }
      const unique = new Set(receipts.map(r => r.peerId));
      return { cid, state: unique.size >= this.quorum ? "QUORUM_CONFIRMED" : "QUORUM_PENDING", quorum: this.quorum, durableReceipts: unique.size };
    }

    async verifyReceipt(receipt, cid, expectedPeerId, minRetentionUntil = Date.now() + this.retentionMs) {
      if (!receipt || receipt.cid !== cid || receipt.peerId !== expectedPeerId ||
          receipt.durable !== true || !Number.isFinite(receipt.retentionUntil) ||
          receipt.retentionUntil < minRetentionUntil ||
          typeof receipt.publicKey !== "string" || typeof receipt.signature !== "string") return false;
      if (await digest(encoder.encode(receipt.publicKey)) !== receipt.peerId) return false;
      const body = { cid: receipt.cid, peerId: receipt.peerId, durable: receipt.durable, retentionUntil: receipt.retentionUntil, storedAt: receipt.storedAt };
      return this.verify(receipt.publicKey, body, receipt.signature);
    }

    async rehydrate(cid, providers = this.replicas) {
      const local = await new Promise((resolve, reject) => {
        const tx = this.db.transaction("blocks", "readonly");
        const req = tx.objectStore("blocks").get(cid);
        req.onsuccess = () => resolve(req.result || null);
        req.onerror = () => reject(req.error);
      });
      const candidates = local ? [local] : [];
      if (!candidates.length) {
        const remote = await Promise.allSettled(providers.map(p => p.fetchBlock(cid)));
        for (const result of remote) if (result.status === "fulfilled" && result.value) candidates.push(result.value);
      }
      for (const block of candidates) {
        const bytes = unb64(block.bytes);
        if (await digest(bytes) !== cid || block.cid !== cid ||
            block.metadata.cid !== cid || block.metadata.schema !== "iaogpt-block-v1" ||
            await digest(encoder.encode(block.metadata.authorPublicKey)) !== block.metadata.authorId ||
            !await this.verify(block.metadata.authorPublicKey, block.metadata, block.signature)) continue;
        await this.request("blocks", "put", { id: cid, ...block });
        const alreadyApplied = await new Promise((resolve, reject) => {
          const tx = this.db.transaction("applied", "readonly");
          const req = tx.objectStore("applied").get(cid);
          req.onsuccess = () => resolve(Boolean(req.result));
          req.onerror = () => reject(req.error);
        });
        if (!alreadyApplied) {
          // The handler must use idempotencyKey for any external side effect.
          // IndexedDB cannot atomically commit an arbitrary application side effect.
          await this.onApply({ cid, idempotencyKey: "iaogpt:" + cid, value: decoder.decode(bytes), metadata: block.metadata });
          await this.request("applied", "put", { id: cid, appliedAt: Date.now(), idempotencyKey: "iaogpt:" + cid });
        }
        return { cid, restored: true, applied: !alreadyApplied, deliverySemantics: "at-least-once-handler-must-be-idempotent" };
      }
      return { cid, restored: false, reason: "NO_VERIFIED_REPLICA" };
    }
  }

  window.IAOGPTReplicatedStore = ReplicatedStore;
})();
