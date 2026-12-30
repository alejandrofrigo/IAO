(function (global) {
  "use strict";

  const CHUNK_BYTES = 32 * 1024;
  const WINDOW_CHUNKS = 16;
  const DEFAULT_MAX_BYTES = 512 * 1024 * 1024;
  const REQUEST = "IAOGPT_P2P_ARTIFACT_REQUEST_V1";
  const OFFER = "IAOGPT_P2P_ARTIFACT_OFFER_V1";
  const START = "IAOGPT_P2P_ARTIFACT_START_V1";
  const WINDOW_END = "IAOGPT_P2P_ARTIFACT_WINDOW_END_V1";
  const WINDOW_ACK = "IAOGPT_P2P_ARTIFACT_WINDOW_ACK_V1";
  const COMPLETE = "IAOGPT_P2P_ARTIFACT_COMPLETE_V1";
  const CANCEL = "IAOGPT_P2P_ARTIFACT_CANCEL_V1";
  const ERROR = "IAOGPT_P2P_ARTIFACT_ERROR_V1";

  class P2PArtifactTransfer {
    constructor({ transport, openArtifact, canServe = async () => false, onStatus = () => {}, offerTimeoutMs = 5000 }) {
      if (!transport || typeof transport.send !== "function" || typeof transport.sendBinary !== "function") {
        throw new Error("P2P_ARTIFACT_TRANSPORT_INVALID");
      }
      if (typeof openArtifact !== "function" || typeof canServe !== "function") {
        throw new Error("P2P_ARTIFACT_PROVIDER_CALLBACKS_INVALID");
      }
      this.transport = transport;
      this.openArtifact = openArtifact;
      this.canServe = canServe;
      this.onStatus = onStatus;
      this.offerTimeoutMs = offerTimeoutMs;
      this.pending = new Map();
      this.offers = new Map();
      this.closed = false;
    }

    async requestArtifact({ sha256, maxBytes = DEFAULT_MAX_BYTES, offerTimeoutMs = this.offerTimeoutMs } = {}) {
      if (this.closed) throw new Error("P2P_ARTIFACT_TRANSFER_CLOSED");
      if (!/^[0-9a-f]{64}$/.test(sha256 || "") ||
          !Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > DEFAULT_MAX_BYTES) {
        throw new Error("P2P_ARTIFACT_REQUEST_INVALID");
      }
      if (!this.transport.authenticatedPeers?.size) return null;
      const requestId = crypto.randomUUID().replace(/-/g, "").toLowerCase();
      let resolveOffer;
      const offerPromise = new Promise(resolve => { resolveOffer = resolve; });
      const pending = {
        requestId, sha256, maxBytes, resolveOffer, offer: null, providerPeerId: null,
        expectedSize: null, nextIndex: 0, receivedBytes: 0, controller: null,
        bufferedChunks: [], lastDeliveredIndex: -1, windowEndIndex: null,
        done: false, cancelled: false
      };
      this.pending.set(requestId, pending);
      const sent = await this.transport.send(JSON.stringify({
        schema: REQUEST, requestId, sha256, requesterPeerId: this.transport.peerId,
        maxBytes, chunkBytes: CHUNK_BYTES
      }));
      if (!sent?.delivered) {
        this.pending.delete(requestId);
        return null;
      }
      let timer;
      const offer = await Promise.race([
        offerPromise,
        new Promise(resolve => { timer = setTimeout(() => resolve(null), offerTimeoutMs); })
      ]);
      clearTimeout(timer);
      if (!offer || this.closed) {
        this.pending.delete(requestId);
        return null;
      }
      if (offer.size > maxBytes) {
        this.pending.delete(requestId);
        await this.sendControl(CANCEL, {
          requestId, requesterPeerId: this.transport.peerId,
          providerPeerId: offer.providerPeerId, targetPeerId: offer.providerPeerId,
          reason: "ARTIFACT_SIZE_EXCEEDS_REQUEST_LIMIT"
        });
        return null;
      }
      pending.offer = offer;
      pending.providerPeerId = offer.providerPeerId;
      pending.expectedSize = offer.size || null;
      const stream = new ReadableStream({
        start: controller => { pending.controller = controller; },
        pull: () => this.drainPending(pending),
        cancel: reason => {
          pending.cancelled = true;
          pending.done = true;
          this.pending.delete(requestId);
          this.sendControl(CANCEL, {
            requestId, requesterPeerId: this.transport.peerId,
            providerPeerId: offer.providerPeerId, targetPeerId: offer.providerPeerId,
            reason: String(reason || "consumer-cancelled").slice(0, 120)
          }).catch(() => {});
        }
      }, { highWaterMark: 1 });
      const startResult = await this.sendControl(START, {
        requestId, sha256, requesterPeerId: this.transport.peerId,
        providerPeerId: offer.providerPeerId, targetPeerId: offer.providerPeerId
      });
      if (!startResult?.delivered) {
        pending.controller.error(new Error("P2P_ARTIFACT_START_NOT_DELIVERED"));
        this.pending.delete(requestId);
        return null;
      }
      this.onStatus({ state: "P2P_ARTIFACT_RECEIVING", requestId, sha256, providerPeerId: offer.providerPeerId, size: offer.size });
      const headers = { "content-type": "application/octet-stream" };
      if (offer.size > 0) headers["content-length"] = String(offer.size);
      return new Response(stream, { status: 200, headers });
    }

    async handleMessage(message) {
      if (this.closed || !message || !this.transport.authenticatedPeers?.has(message.peerId)) return;
      let payload;
      try { payload = JSON.parse(message.payload); } catch { return; }
      if (!payload || typeof payload.schema !== "string") return;
      const peerId = message.peerId;

      if (payload.schema === REQUEST) {
        if (payload.requesterPeerId !== peerId || (payload.targetPeerId && payload.targetPeerId !== this.transport.peerId) ||
            !/^[0-9a-f]{32}$/.test(payload.requestId || "") ||
            !/^[0-9a-f]{64}$/.test(payload.sha256 || "") ||
            !Number.isSafeInteger(payload.maxBytes) || payload.maxBytes < 1 || payload.maxBytes > DEFAULT_MAX_BYTES) return;
        if (!await this.canServe(payload.sha256, peerId, payload.maxBytes)) return;
        const response = await this.openArtifact(payload.sha256, peerId);
        if (!response?.ok || !response.body) return;
        const rawSize = Number(response.headers.get("content-length") || 0);
        const size = Number.isSafeInteger(rawSize) && rawSize >= 0 ? rawSize : 0;
        if (size > payload.maxBytes || size > DEFAULT_MAX_BYTES) return;
        const offer = {
          requestId: payload.requestId, sha256: payload.sha256, peerId,
          response, size, maxBytes: payload.maxBytes, cancelled: false,
          reader: null, awaitingAck: null, resolveAck: null, ackTimer: null
        };
        this.offers.set(payload.requestId, offer);
        offer.expiryTimer = setTimeout(() => {
          if (this.offers.get(payload.requestId) === offer) {
            offer.cancelled = true;
            offer.reader?.cancel().catch(() => {});
            this.clearOffer(offer);
          }
        }, 30000);
        await this.sendControl(OFFER, {
          requestId: payload.requestId, sha256: payload.sha256,
          requesterPeerId: peerId, providerPeerId: this.transport.peerId,
          targetPeerId: peerId, size, chunkBytes: CHUNK_BYTES
        });
        this.onStatus({ state: "P2P_ARTIFACT_OFFERED", requestId: payload.requestId, sha256: payload.sha256, requesterPeerId: peerId, size });
      } else if (payload.schema === OFFER) {
        if (payload.requesterPeerId !== this.transport.peerId || payload.targetPeerId !== this.transport.peerId ||
            payload.providerPeerId !== peerId || !Number.isSafeInteger(payload.size) || payload.size < 0) return;
        const pending = this.pending.get(payload.requestId);
        if (!pending || pending.sha256 !== payload.sha256 || pending.done) return;
        if (pending.offer) {
          await this.sendControl(CANCEL, {
            requestId: payload.requestId, requesterPeerId: this.transport.peerId,
            providerPeerId: peerId, targetPeerId: peerId, reason: "ANOTHER_PROVIDER_SELECTED"
          });
          return;
        }
        pending.offer = payload;
        pending.resolveOffer(payload);
      } else if (payload.schema === START) {
        if (payload.providerPeerId !== this.transport.peerId || payload.targetPeerId !== this.transport.peerId ||
            payload.requesterPeerId !== peerId) return;
        const offer = this.offers.get(payload.requestId);
        if (!offer || offer.peerId !== peerId || offer.sha256 !== payload.sha256 || offer.cancelled) return;
        clearTimeout(offer.expiryTimer);
        this.streamOffer(offer).catch(error => this.failOffer(offer, error));
      } else if (payload.schema === WINDOW_END) {
        const pending = this.pending.get(payload.requestId);
        if (!pending || pending.providerPeerId !== peerId || payload.targetPeerId !== this.transport.peerId ||
            payload.requesterPeerId !== this.transport.peerId || payload.lastIndex !== pending.nextIndex - 1) return;
        if (pending.lastDeliveredIndex >= payload.lastIndex) {
          await this.sendWindowAck(pending, payload.lastIndex);
        } else {
          pending.windowEndIndex = payload.lastIndex;
          this.drainPending(pending);
        }
      } else if (payload.schema === WINDOW_ACK) {
        const offer = this.offers.get(payload.requestId);
        if (!offer || offer.peerId !== peerId || payload.providerPeerId !== this.transport.peerId ||
            payload.targetPeerId !== this.transport.peerId || payload.requesterPeerId !== peerId ||
            payload.lastIndex !== offer.awaitingAck) return;
        offer.resolveAck?.();
      } else if (payload.schema === COMPLETE) {
        const pending = this.pending.get(payload.requestId);
        if (!pending || pending.providerPeerId !== peerId || payload.targetPeerId !== this.transport.peerId ||
            payload.requesterPeerId !== this.transport.peerId) return;
        if (payload.sha256 !== pending.sha256 || payload.totalBytes !== pending.receivedBytes ||
            payload.totalChunks !== pending.nextIndex ||
            (pending.expectedSize && payload.totalBytes !== pending.expectedSize)) {
          this.failPending(pending, new Error("P2P_ARTIFACT_COMPLETION_MISMATCH"));
          return;
        }
        pending.done = true;
        pending.controller.close();
        this.pending.delete(payload.requestId);
        this.onStatus({ state: "P2P_ARTIFACT_RECEIVED", requestId: payload.requestId, sha256: payload.sha256, bytes: payload.totalBytes, providerPeerId: peerId });
      } else if (payload.schema === CANCEL) {
        const offer = this.offers.get(payload.requestId);
        if (offer && offer.peerId === peerId && payload.providerPeerId === this.transport.peerId &&
            payload.targetPeerId === this.transport.peerId) {
          offer.cancelled = true;
          offer.reader?.cancel().catch(() => {});
          clearTimeout(offer.expiryTimer);
          this.clearOffer(offer);
        }
      } else if (payload.schema === ERROR) {
        const pending = this.pending.get(payload.requestId);
        if (pending && pending.providerPeerId === peerId) {
          this.failPending(pending, new Error(payload.code || "P2P_ARTIFACT_PROVIDER_ERROR"));
        }
      }
    }

    handleBinary(frame) {
      if (this.closed || !frame) return;
      const pending = this.pending.get(frame.requestId);
      if (!pending || pending.done || pending.cancelled || pending.providerPeerId !== frame.peerId) return;
      if (frame.index !== pending.nextIndex || !(frame.chunk instanceof Uint8Array) ||
          frame.chunk.length < 1 || frame.chunk.length > CHUNK_BYTES ||
          pending.receivedBytes + frame.chunk.length > pending.maxBytes) {
        this.failPending(pending, new Error("P2P_ARTIFACT_CHUNK_INVALID"));
        return;
      }
      pending.nextIndex++;
      pending.receivedBytes += frame.chunk.length;
      pending.bufferedChunks.push({ index: frame.index, chunk: frame.chunk });
      if (pending.bufferedChunks.length > WINDOW_CHUNKS) {
        this.failPending(pending, new Error("P2P_ARTIFACT_RECEIVE_WINDOW_EXCEEDED"));
        return;
      }
      this.drainPending(pending);
    }

    drainPending(pending) {
      if (!pending.controller || pending.done) return;
      while (pending.bufferedChunks.length && pending.controller.desiredSize > 0) {
        const item = pending.bufferedChunks.shift();
        pending.controller.enqueue(item.chunk);
        pending.lastDeliveredIndex = item.index;
      }
      if (pending.windowEndIndex !== null && pending.lastDeliveredIndex >= pending.windowEndIndex) {
        const lastIndex = pending.windowEndIndex;
        pending.windowEndIndex = null;
        this.sendWindowAck(pending, lastIndex).catch(error => this.failPending(pending, error));
      }
    }

    async sendWindowAck(pending, lastIndex) {
      return this.sendControl(WINDOW_ACK, {
        requestId: pending.requestId, requesterPeerId: this.transport.peerId,
        providerPeerId: pending.providerPeerId, targetPeerId: pending.providerPeerId, lastIndex
      });
    }

    async streamOffer(offer) {
      const reader = offer.response.body.getReader();
      offer.reader = reader;
      let totalBytes = 0;
      let totalChunks = 0;
      let windowCount = 0;
      try {
        while (!offer.cancelled) {
          const { done, value } = await reader.read();
          if (done) break;
          const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
          for (let offset = 0; offset < bytes.length && !offer.cancelled; offset += CHUNK_BYTES) {
            const chunk = bytes.subarray(offset, Math.min(offset + CHUNK_BYTES, bytes.length));
            await this.transport.sendBinary(offer.peerId, offer.requestId, totalChunks, chunk);
            totalBytes += chunk.length;
            totalChunks++;
            windowCount++;
            if (windowCount >= WINDOW_CHUNKS) {
              await this.waitForWindowAck(offer, totalChunks - 1);
              windowCount = 0;
            }
          }
        }
        if (offer.cancelled) return;
        if (windowCount > 0) await this.waitForWindowAck(offer, totalChunks - 1);
        await this.sendControl(COMPLETE, {
          requestId: offer.requestId, sha256: offer.sha256,
          providerPeerId: this.transport.peerId, requesterPeerId: offer.peerId,
          targetPeerId: offer.peerId, totalBytes, totalChunks
        });
        this.onStatus({ state: "P2P_ARTIFACT_SERVED", requestId: offer.requestId, sha256: offer.sha256, bytes: totalBytes, requesterPeerId: offer.peerId });
      } finally {
        try { reader.releaseLock(); } catch {}
        this.clearOffer(offer);
      }
    }

    async waitForWindowAck(offer, lastIndex) {
      offer.awaitingAck = lastIndex;
      const ack = new Promise((resolve, reject) => {
        offer.resolveAck = resolve;
        offer.ackTimer = setTimeout(() => reject(new Error("P2P_ARTIFACT_WINDOW_ACK_TIMEOUT")), 30000);
      });
      await this.sendControl(WINDOW_END, {
        requestId: offer.requestId, providerPeerId: this.transport.peerId,
        requesterPeerId: offer.peerId, targetPeerId: offer.peerId, lastIndex
      });
      await ack;
      clearTimeout(offer.ackTimer);
      offer.awaitingAck = null;
      offer.resolveAck = null;
    }

    async failOffer(offer, error) {
      offer.cancelled = true;
      offer.reader?.cancel().catch(() => {});
      await this.sendControl(ERROR, {
        requestId: offer.requestId, providerPeerId: this.transport.peerId,
        requesterPeerId: offer.peerId, targetPeerId: offer.peerId,
        code: String(error?.message || error || "P2P_ARTIFACT_TRANSFER_FAILED").slice(0, 120)
      }).catch(() => {});
      this.onStatus({ state: "P2P_ARTIFACT_FAILED", requestId: offer.requestId, error: String(error?.message || error) });
      this.clearOffer(offer);
    }

    failPending(pending, error) {
      pending.done = true;
      try { pending.controller?.error(error); } catch {}
      this.pending.delete(pending.requestId);
      this.onStatus({ state: "P2P_ARTIFACT_FAILED", requestId: pending.requestId, error: String(error?.message || error) });
      this.sendControl(CANCEL, {
        requestId: pending.requestId, requesterPeerId: this.transport.peerId,
        providerPeerId: pending.providerPeerId, targetPeerId: pending.providerPeerId,
        reason: String(error?.message || error).slice(0, 120)
      }).catch(() => {});
    }

    clearOffer(offer) {
      clearTimeout(offer.expiryTimer);
      clearTimeout(offer.ackTimer);
      this.offers.delete(offer.requestId);
    }

    sendControl(schema, fields) {
      return this.transport.send(JSON.stringify({ schema, ...fields }));
    }

    close() {
      this.closed = true;
      for (const pending of [...this.pending.values()]) this.failPending(pending, new Error("P2P_ARTIFACT_TRANSFER_CLOSED"));
      for (const offer of [...this.offers.values()]) {
        offer.cancelled = true;
        offer.reader?.cancel().catch(() => {});
        this.clearOffer(offer);
      }
    }
  }

  global.IAOGPTP2PArtifactTransfer = P2PArtifactTransfer;
})(window);
