/* Browser federation transport. WebSocket relays are optional signaling helpers.
 * First contact also supports user-transferred WebRTC offer/answer, so no relay,
 * registry, or coordinator is mandatory. Manual exchange is not automatic discovery.
 */
(() => {
  "use strict";
  const DB = "iaogpt-federation-v1";
  const STORE = "outbox";
  const SEEN = "seen";
  const MAX_MESSAGE_BYTES = 64 * 1024;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  const bytesToB64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
  const b64ToBytes = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
  const canonical = value => JSON.stringify(value);
  const digest = async value => bytesToB64(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
  const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  function libp2pEd25519PeerId(publicKeyBytes) {
    if (!(publicKeyBytes instanceof Uint8Array) || publicKeyBytes.length !== 32) throw new Error("INVALID_ED25519_PUBLIC_KEY");
    // libp2p protobuf PublicKey: Type=Ed25519, Data=32-byte raw key.
    const protobuf = new Uint8Array([0x08, 0x01, 0x12, 0x20, ...publicKeyBytes]);
    // A 36-byte protobuf key uses the identity multihash (0x00, length, key).
    const multihash = new Uint8Array([0x00, protobuf.length, ...protobuf]);
    let value = 0n;
    for (const byte of multihash) value = (value << 8n) | BigInt(byte);
    let encoded = "";
    while (value > 0n) {
      const remainder = Number(value % 58n);
      value /= 58n;
      encoded = BASE58[remainder] + encoded;
    }
    let leadingZeroes = 0;
    while (leadingZeroes < multihash.length && multihash[leadingZeroes] === 0) leadingZeroes++;
    return "1".repeat(leadingZeroes) + encoded;
  }

  class HostlessFederation {
    constructor({ signalingUrls = [], roomId, iceServers = [], onMessage = () => {}, onStatus = () => {} }) {
      if (!Array.isArray(signalingUrls) || signalingUrls.some(url => !/^wss:\/\//.test(url))) throw new Error("INVALID_SIGNALING_URLS");
      if (signalingUrls.length && (!roomId || typeof roomId !== "string")) throw new Error("ROOM_ID_REQUIRED");
      if (!Array.isArray(iceServers)) throw new Error("INVALID_ICE_SERVERS");
      this.urls = [...new Set(signalingUrls)];
      this.iceServers = iceServers;
      this.room = roomId;
      this.onMessage = onMessage;
      this.onStatus = onStatus;
      this.sockets = [];
      this.peers = new Map();
      this.pendingIce = new Map();
      this.seenMemory = new Set();
      this.seenSignals = new Set();
      this.authenticatedPeers = new Set();
      this.db = null;
      this.identity = null;
      this.peerId = null;
      this.closed = false;
      this.autoDiscover = true;
      this.reconnectAttempts = new Map();
      this.reconnectTimers = new Map();
    }

    async start() {
      this.db = await this.openDb();
      this.identity = await this.loadIdentity();
      this.peerId = libp2pEd25519PeerId(new Uint8Array(await crypto.subtle.exportKey("raw", this.identity.publicKey)));
      const relayResults = await Promise.allSettled(this.urls.map(url => this.connectRelay(url)));
      const relayCount = this.sockets.filter(s => s.readyState === WebSocket.OPEN).length;
      this.onStatus({ state: relayCount ? "SIGNALING_CONNECTED" : "AWAITING_PEER_INVITATION", peerId: this.peerId, relayCount, relayFailures: relayResults.filter(r => r.status === "rejected").length });
      return { peerId: this.peerId, relayCount, manualFirstContactAvailable: true };
    }

    openDb() {
      return new Promise((resolve, reject) => {
        const request = indexedDB.open(DB, 1);
        request.onupgradeneeded = () => {
          const db = request.result;
          if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE, { keyPath: "id" });
          if (!db.objectStoreNames.contains(SEEN)) db.createObjectStore(SEEN, { keyPath: "id" });
          if (!db.objectStoreNames.contains("identity")) db.createObjectStore("identity");
        };
        request.onsuccess = () => { request.result.onversionchange = () => request.result.close(); resolve(request.result); };
        request.onerror = () => reject(request.error);
      });
    }

    async loadIdentity() {
      const stored = await new Promise((resolve, reject) => {
        const tx = this.db.transaction("identity", "readonly");
        const req = tx.objectStore("identity").get("ed25519");
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      }).catch(() => null);
      if (stored) return stored;
      const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
      // Private CryptoKey is non-extractable; persist via structured clone.
      await new Promise((resolve, reject) => {
        const tx = this.db.transaction("identity", "readwrite");
        tx.objectStore("identity").put(pair, "ed25519");
        tx.oncomplete = resolve; tx.onerror = () => reject(tx.error);
      });
      return pair;
    }

    async connectRelay(url) {
      const socket = new WebSocket(url);
      this.sockets.push(socket);
      await new Promise((resolve, reject) => {
        socket.onopen = resolve;
        socket.onerror = () => reject(new Error("SIGNALING_RELAY_UNAVAILABLE"));
      });
      socket.onmessage = event => this.onSignal(event.data).catch(() => {});
      socket.onclose = () => this.onStatus({ state: "SIGNALING_RELAY_LOST", url });
      const publicKey = bytesToB64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      const join = {
        type: "join", room: this.room, peerId: this.peerId,
        protocol: "iaogpt-federation-v1", publicKey,
        nonce: crypto.randomUUID(), issuedAt: Date.now()
      };
      socket.send(JSON.stringify({ ...join, signature: await this.sign(join) }));
    }

    broadcastSignal(to, payload) {
      const envelope = JSON.stringify({ type: "signal", signalId: crypto.randomUUID(), room: this.room, from: this.peerId, to, payload });
      let sent = 0;
      for (const socket of this.sockets) if (socket.readyState === WebSocket.OPEN) {
        socket.send(envelope); sent++;
      }
      if (!sent) throw new Error("NO_SIGNALING_RELAY_AVAILABLE");
    }

    async onSignal(raw) {
      if (typeof raw !== "string" || raw.length > 256 * 1024) return;
      const msg = JSON.parse(raw);
      if (msg.type === "peer_join") {
        if (msg.room !== this.room || typeof msg.peerId !== "string" || msg.peerId === this.peerId) return;
        // Deterministic dialer prevents both peers racing to create offers.
        if (this.autoDiscover && this.peerId.localeCompare(msg.peerId) < 0 && !this.peers.has(msg.peerId)) {
          this.connectPeer(msg.peerId).catch(error => this.onStatus({ state: "PEER_DIAL_FAILED", peerId: msg.peerId, reason: error.message }));
        }
        return;
      }
      if (msg.type !== "signal" || msg.room !== this.room || msg.from === this.peerId ||
          (msg.to && msg.to !== this.peerId) || typeof msg.from !== "string" ||
          typeof msg.signalId !== "string" || this.seenSignals.has(msg.signalId)) return;
      this.seenSignals.add(msg.signalId);
      const { from, payload } = msg;
      if (!payload || typeof payload.kind !== "string") return;
      let pc = this.peers.get(from);
      if (pc && (pc.connectionState === "closed" || pc.connectionState === "failed" || pc.signalingState === "closed")) {
        this.peers.delete(from);
        this.authenticatedPeers.delete(from);
        pc = null;
      }
      if (!pc) pc = this.createPeer(from, false);
      if (payload.kind === "offer") {
        await pc.setRemoteDescription(payload.description);
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        this.broadcastSignal(from, { kind: "answer", description: pc.localDescription });
        await this.flushIce(from);
      } else if (payload.kind === "answer" && pc.signalingState === "have-local-offer") {
        await pc.setRemoteDescription(payload.description);
        await this.flushIce(from);
      } else if (payload.kind === "ice" && payload.candidate) {
        if (pc.remoteDescription) await pc.addIceCandidate(payload.candidate);
        else this.pendingIce.set(from, [...(this.pendingIce.get(from) || []), payload.candidate]);
      }
    }

    async flushIce(peerId) {
      const pc = this.peers.get(peerId);
      for (const candidate of this.pendingIce.get(peerId) || []) await pc.addIceCandidate(candidate);
      this.pendingIce.delete(peerId);
    }

    createPeer(peerId, initiator) {
      const pc = new RTCPeerConnection({ iceServers: this.iceServers });
      this.peers.set(peerId, pc);
      pc.onicecandidate = event => {
        if (event.candidate && this.sockets.some(socket => socket.readyState === WebSocket.OPEN)) this.broadcastSignal(peerId, { kind: "ice", candidate: event.candidate });
      };
      pc.onconnectionstatechange = () => {
        if (pc.connectionState === "closed" || pc.connectionState === "failed") {
          this.authenticatedPeers.delete(peerId);
          if (this.peers.get(peerId) === pc) this.peers.delete(peerId);
          this.scheduleReconnect(peerId);
        }
        this.onStatus({ state: pc.connectionState, peerId });
      };
      pc.ondatachannel = event => this.bindChannel(peerId, event.channel);
      if (initiator) this.bindChannel(peerId, pc.createDataChannel("iaogpt-v1", { ordered: true }));
      return pc;
    }

    scheduleReconnect(peerId) {
      // Only the lexicographically smaller identity dials, avoiding offer glare.
      if (this.closed || this.peerId.localeCompare(peerId) >= 0 || this.reconnectTimers.has(peerId)) return;
      const attempt = this.reconnectAttempts.get(peerId) || 0;
      if (attempt >= 8) {
        this.onStatus({ state: "PEER_RECONNECT_EXHAUSTED", peerId, attempts: attempt });
        return;
      }
      this.reconnectAttempts.set(peerId, attempt + 1);
      const delay = Math.min(30000, 500 * (2 ** attempt));
      const timer = setTimeout(() => {
        this.reconnectTimers.delete(peerId);
        if (this.closed) return;
        const existing = this.peers.get(peerId);
        if (existing) {
          const channel = existing._iaoChannel;
          if (channel && channel.readyState === "open" &&
              ["connected", "connecting", "new"].includes(existing.connectionState)) return;
          try { existing.close(); } catch (_) {}
          if (this.peers.get(peerId) === existing) this.peers.delete(peerId);
          this.authenticatedPeers.delete(peerId);
          this.pendingIce.delete(peerId);
        }
        this.connectPeer(peerId).catch(error => {
          this.onStatus({ state: "PEER_RECONNECT_FAILED", peerId, attempt: attempt + 1, reason: error.message });
          this.scheduleReconnect(peerId);
        });
      }, delay);
      this.reconnectTimers.set(peerId, timer);
    }

    async connectPeer(peerId) {
      if (!peerId || peerId === this.peerId) throw new Error("INVALID_REMOTE_PEER");
      if (this.peers.has(peerId)) return;
      const pc = this.createPeer(peerId, true);
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      this.broadcastSignal(peerId, { kind: "offer", description: pc.localDescription });
    }

    async createPeerCard() {
      if (!this.identity) throw new Error("FEDERATION_NOT_STARTED");
      const publicKey = bytesToB64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      return { protocol: "iaogpt-federation-v1", peerId: this.peerId, publicKey };
    }

    async waitForIceGathering(pc, timeoutMs = 12000) {
      if (pc.iceGatheringState === "complete") return;
      await new Promise(resolve => {
        let finished = false;
        const finish = () => {
          if (finished) return;
          finished = true;
          clearTimeout(timer);
          pc.removeEventListener("icegatheringstatechange", check);
          resolve();
        };
        const check = () => { if (pc.iceGatheringState === "complete") finish(); };
        const timer = setTimeout(finish, timeoutMs);
        pc.addEventListener("icegatheringstatechange", check);
        check();
      });
    }

    async validatePeerCard(card) {
      if (!card || card.protocol !== "iaogpt-federation-v1" || typeof card.peerId !== "string" || typeof card.publicKey !== "string") throw new Error("INVALID_PEER_CARD");
      if (libp2pEd25519PeerId(b64ToBytes(card.publicKey)) !== card.peerId || card.peerId === this.peerId) throw new Error("PEER_CARD_IDENTITY_MISMATCH");
      return card.peerId;
    }

    async createOfflineOffer(peerCard) {
      const peerId = await this.validatePeerCard(peerCard);
      if (this.peers.has(peerId)) throw new Error("PEER_ALREADY_EXISTS");
      const pc = this.createPeer(peerId, true);
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await this.waitForIceGathering(pc);
      return { version: 1, from: await this.createPeerCard(), to: peerId, description: pc.localDescription };
    }

    async acceptOfflineOffer(invitation) {
      if (!invitation || invitation.version !== 1 || !invitation.from || invitation.to !== this.peerId ||
          !invitation.description || invitation.description.type !== "offer") throw new Error("INVALID_OFFLINE_OFFER");
      const peerId = await this.validatePeerCard(invitation.from);
      if (this.peers.has(peerId)) throw new Error("PEER_ALREADY_EXISTS");
      const pc = this.createPeer(peerId, false);
      await pc.setRemoteDescription(invitation.description);
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      await this.waitForIceGathering(pc);
      return { version: 1, from: await this.createPeerCard(), to: peerId, description: pc.localDescription };
    }

    async acceptOfflineAnswer(answer) {
      if (!answer || answer.version !== 1 || !answer.from || answer.to !== this.peerId ||
          !answer.description || answer.description.type !== "answer") throw new Error("INVALID_OFFLINE_ANSWER");
      const peerId = await this.validatePeerCard(answer.from);
      const pc = this.peers.get(peerId);
      if (!pc || pc.signalingState !== "have-local-offer") throw new Error("OFFLINE_OFFER_NOT_PENDING");
      await pc.setRemoteDescription(answer.description);
      return { peerId, state: "OFFLINE_ANSWER_APPLIED" };
    }

    bindChannel(peerId, channel) {
      this.peers.get(peerId)._iaoChannel = channel;
      channel.onopen = async () => {
        const challenge = crypto.randomUUID();
        const body = { protocol: "iaogpt-federation-v1", peerId: this.peerId, challenge, issuedAt: Date.now() };
        const signature = await crypto.subtle.sign("Ed25519", this.identity.privateKey, encoder.encode(canonical(body)));
        channel.send(JSON.stringify({ type: "hello", body, publicKey: bytesToB64(await crypto.subtle.exportKey("raw", this.identity.publicKey)), signature: bytesToB64(signature) }));
        await this.retransmit(channel);
      };
      channel.onmessage = event => this.receive(peerId, channel, event.data).catch(() => {});
      channel.onclose = () => {
        this.onStatus({ state: "PEER_DISCONNECTED", peerId, queued: true });
        this.scheduleReconnect(peerId);
      };
    }

    async sign(body) {
      return bytesToB64(await crypto.subtle.sign("Ed25519", this.identity.privateKey, encoder.encode(canonical(body))));
    }

    async receive(peerId, channel, raw) {
      if (typeof raw !== "string" || encoder.encode(raw).length > MAX_MESSAGE_BYTES) return;
      const msg = JSON.parse(raw);
      if (msg.type === "hello") {
        const key = await crypto.subtle.importKey("raw", b64ToBytes(msg.publicKey), { name: "Ed25519" }, false, ["verify"]);
        const derivedId = libp2pEd25519PeerId(b64ToBytes(msg.publicKey));
        if (derivedId !== peerId || msg.body.peerId !== peerId ||
            msg.body.protocol !== "iaogpt-federation-v1" ||
            typeof msg.body.challenge !== "string" || msg.body.challenge.length < 16 ||
            Math.abs(Date.now() - msg.body.issuedAt) > 120000 ||
            !await crypto.subtle.verify("Ed25519", key, b64ToBytes(msg.signature), encoder.encode(canonical(msg.body)))) {
          channel.close(); throw new Error("SIGNED_HANDSHAKE_INVALID");
        }
        this.authenticatedPeers.add(peerId);
        this.reconnectAttempts.delete(peerId);
        const reconnectTimer = this.reconnectTimers.get(peerId);
        if (reconnectTimer) clearTimeout(reconnectTimer);
        this.reconnectTimers.delete(peerId);
        this.onStatus({ state: "PEER_AUTHENTICATED", peerId });
        return;
      }
      if (msg.type === "data") {
        if (!this.authenticatedPeers.has(peerId)) throw new Error("PEER_HANDSHAKE_REQUIRED");
        if (!msg.body || typeof msg.body.id !== "string" || typeof msg.body.payload !== "string" ||
            msg.body.origin !== peerId || !msg.signature || !msg.publicKey) return;
        const key = await crypto.subtle.importKey("raw", b64ToBytes(msg.publicKey), { name: "Ed25519" }, false, ["verify"]);
        if (libp2pEd25519PeerId(b64ToBytes(msg.publicKey)) !== peerId ||
            !await crypto.subtle.verify("Ed25519", key, b64ToBytes(msg.signature), encoder.encode(canonical(msg.body)))) return;
        const claimed = await this.claimSeen(msg.body.id, peerId);
        if (claimed) {
          this.seenMemory.add(msg.body.id);
          this.onMessage({ ...msg.body, peerId });
        }
        const ack = { id: msg.body.id, ackedAt: Date.now(), from: this.peerId };
        const ackPublicKey = bytesToB64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
        channel.send(JSON.stringify({ type: "ack", body: ack, publicKey: ackPublicKey, signature: await this.sign(ack) }));
      } else if (msg.type === "ack" && msg.body && typeof msg.body.id === "string" &&
                 msg.body.from === peerId && msg.publicKey && msg.signature) {
        if (!this.authenticatedPeers.has(peerId)) throw new Error("PEER_HANDSHAKE_REQUIRED");
        const key = await crypto.subtle.importKey("raw", b64ToBytes(msg.publicKey), { name: "Ed25519" }, false, ["verify"]);
        if (await digest(msg.publicKey) !== peerId ||
            !await crypto.subtle.verify("Ed25519", key, b64ToBytes(msg.signature), encoder.encode(canonical(msg.body)))) return;
        await this.deleteOutbox(msg.body.id);
      }
    }

    async send(payload) {
      const serialized = typeof payload === "string" ? payload : canonical(payload);
      if (encoder.encode(serialized).length > MAX_MESSAGE_BYTES) throw new Error("P2P_MESSAGE_TOO_LARGE");
      const body = { id: crypto.randomUUID(), origin: this.peerId, createdAt: Date.now(), payload: serialized };
      const signature = await this.sign(body);
      const publicKey = bytesToB64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      await this.putOutbox({ id: body.id, body, signature, publicKey, state: "PENDING" });
      const packet = JSON.stringify({ type: "data", body, signature, publicKey });
      let delivered = 0;
      for (const pc of this.peers.values()) {
        const channel = pc._iaoChannel;
        if (channel && channel.readyState === "open") { channel.send(packet); delivered++; }
      }
      return { id: body.id, state: delivered ? "SENT_UNACKNOWLEDGED" : "QUEUED_OFFLINE", delivered };
    }

    async retransmit(channel) {
      const rows = await this.allOutbox();
      for (const row of rows) channel.send(JSON.stringify({ type: "data", body: row.body, signature: row.signature, publicKey: row.publicKey }));
    }

    storeRequest(store, method, value) {
      return new Promise((resolve, reject) => {
        const tx = this.db.transaction(store, "readwrite");
        const req = tx.objectStore(store)[method](value);
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
    }
    async putOutbox(row) { return this.storeRequest(STORE, "put", row); }
    async deleteOutbox(id) { return this.storeRequest(STORE, "delete", id); }
    async claimSeen(id, peerId) {
      return new Promise((resolve, reject) => {
        const tx = this.db.transaction(SEEN, "readwrite");
        const req = tx.objectStore(SEEN).add({ id, peerId, receivedAt: Date.now() });
        let duplicate = false;
        req.onerror = event => {
          if (req.error && req.error.name === "ConstraintError") {
            duplicate = true;
            event.preventDefault();
            event.stopPropagation();
          } else {
            reject(req.error || new Error("SEEN_CLAIM_FAILED"));
          }
        };
        tx.oncomplete = () => resolve(!duplicate);
        tx.onabort = () => duplicate ? resolve(false) : reject(tx.error || new Error("SEEN_CLAIM_ABORTED"));
        tx.onerror = () => {};
      });
    }
    async allOutbox() {
      return new Promise((resolve, reject) => {
        const tx = this.db.transaction(STORE, "readonly");
        const req = tx.objectStore(STORE).getAll();
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
    }
    close() {
      this.closed = true;
      for (const timer of this.reconnectTimers.values()) clearTimeout(timer);
      this.reconnectTimers.clear();
      for (const socket of this.sockets) socket.close();
      for (const pc of this.peers.values()) pc.close();
      this.onStatus({ state: "STOPPED" });
    }
  }

  window.IAOGPTHostlessFederation = HostlessFederation;
})();