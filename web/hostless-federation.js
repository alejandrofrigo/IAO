/* Browser federation transport. WebSocket relays are optional signaling helpers.
 * First contact also supports user-transferred WebRTC offer/answer, so no relay,
 * registry, or coordinator is mandatory. Manual exchange is not automatic discovery.
 */
(() => {
  "use strict";
  const DB = "iaogpt-federation-v1";
  const STORE = "outbox";
  const SEEN = "seen";
  const RECEIVED = "received";
  const MAX_MESSAGE_BYTES = 64 * 1024;
  const MAX_SYNC_MESSAGES = 200;
  const MAX_SYNC_BATCH_BYTES = 48 * 1024;
  const MAX_BINARY_CHUNK_BYTES = 32 * 1024;
  const BINARY_HEADER_BYTES = 20;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  const bytesToB64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"");
  const b64ToBytes = value => { const normalized = value.replace(/-/g,"+").replace(/_/g,"/"); return Uint8Array.from(atob(normalized + "=".repeat((4-normalized.length%4)%4)), c => c.charCodeAt(0)); };
  const canonical = value => JSON.stringify(value);
  const digest = async bytes => bytesToB64(await crypto.subtle.digest("SHA-256", bytes));

  class HostlessFederation {
    constructor({ signalingUrls = [], roomId, nostrRelays, iceServers = [{ urls: ["stun:stun.l.google.com:19302", "stun:stun.sipgate.net:3478"] }], onMessage = () => {}, onBinaryMessage = () => {}, onStatus = () => {}, consentRecord = null, enableNostrDiscovery = true }) {
      if (!Array.isArray(signalingUrls) || signalingUrls.some(url => !/^wss:\/\//.test(url))) throw new Error("INVALID_SIGNALING_URLS");
      if (signalingUrls.length && (!roomId || typeof roomId !== "string")) throw new Error("ROOM_ID_REQUIRED");
      if (!Array.isArray(iceServers)) throw new Error("INVALID_ICE_SERVERS");
      this.urls = [...new Set(signalingUrls)];
      this.iceServers = iceServers;
      this.room = roomId || "iaogpt-global-federation-v1";
      this.nostrRelays = Array.isArray(nostrRelays) && nostrRelays.length ? [...new Set(nostrRelays)].slice(0, 8) : null;
      this.enableNostrDiscovery = enableNostrDiscovery === true;
      this.nostrSignaling = null;
      this.nostrDiscoveredPeers = new Set();
      this.nostrHelloSent = new Set();
      this.pendingNostrMessages = new Map();
      this.onMessage = onMessage;
      this.onBinaryMessage = onBinaryMessage;
      this.onStatus = onStatus;
      this.sockets = [];
      this.peers = new Map();
      this.pendingIce = new Map();
      this.seenMemory = new Set();
      this.seenSignals = new Set();
      this.authenticatedPeers = new Set();
      this.localHandshakes = new Map();
      this.db = null;
      this.identity = null;
      this.consentRecord = consentRecord;
      this.peerId = null;
      this.closed = false;
      this.autoDiscover = true;
      this.reconnectAttempts = new Map();
      this.reconnectTimers = new Map();
      this.lastSyncRequests = new Map();
    }

    async start(providedIdentity, providedConsentRecord) {
      this.db = await this.openDb();
      this.storagePersistence = await this.requestPersistentStorage();
      this.identity = await this.loadIdentity(providedIdentity);
      const publicKey = bytesToB64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      this.peerId = await digest(b64ToBytes(publicKey));
      this.consentRecord = providedConsentRecord || this.consentRecord;
      if (!await this.verifyConsentRecord(this.consentRecord, this.peerId, publicKey)) throw new Error("LOCAL_FEDERATION_CONSENT_INVALID");
      const relayResults = await Promise.allSettled(this.urls.map(url => this.connectRelay(url)));
      const relayCount = this.sockets.filter(s => s.readyState === WebSocket.OPEN).length;
      let nostrResult = { relayCount: 0, acceptedRelays: 0 };
      if (this.enableNostrDiscovery && typeof window.IAOGPTNostrSignaling === "function") {
        try {
          const nostrOptions = {
            room: this.room,
            onPeer: peer => {
              this.nostrDiscoveredPeers.add(peer.peerId);
              const shouldDial = this.autoDiscover && this.peerId < peer.peerId && !this.peers.has(peer.peerId);
              this.onStatus({ state: "PEER_DISCOVERED", peerId: peer.peerId, source: "nostr-multi-relay", shouldDial });
              if (!this.nostrHelloSent.has(peer.peerId)) {
                this.nostrHelloSent.add(peer.peerId);
                this.sendNostrHello(peer.peerId).catch(error =>
                  this.onStatus({ state: "NOSTR_HANDSHAKE_SEND_FAILED", peerId: peer.peerId, reason: error?.message || String(error) })
                );
              }
              if (shouldDial) {
                this.onStatus({ state: "PEER_DIALING", peerId: peer.peerId, strategy: "binary-peer-id-order" });
                this.connectPeer(peer.peerId).catch(error =>
                  this.onStatus({ state: "PEER_DIAL_FAILED", peerId: peer.peerId, reason: error?.message || String(error) })
                );
              }
            },
            onSignal: envelope => this.onSignal(JSON.stringify(envelope)).catch(error =>
              this.onStatus({ state: "NOSTR_SIGNAL_REJECTED", reason: error?.message || String(error) })
            ),
            onMessage: message => this.receiveNostrMessage(message.peerId, message.payload).catch(error =>
              this.onStatus({ state: "NOSTR_MESSAGE_REJECTED", peerId: message.peerId, reason: error?.message || String(error) })
            ),
            onStatus: event => this.onStatus(event)
          };
          if (this.nostrRelays) nostrOptions.relays = this.nostrRelays;
          this.nostrSignaling = new window.IAOGPTNostrSignaling(nostrOptions);
          nostrResult = await this.nostrSignaling.start(this.identity, this.peerId, this.consentRecord);
        } catch (error) {
          this.nostrSignaling?.close();
          this.nostrSignaling = null;
          this.onStatus({ state: "NOSTR_DISCOVERY_UNAVAILABLE", reason: error?.message || String(error), manualFirstContactAvailable: true });
        }
      }
      this.onStatus({
        state: relayCount || nostrResult.acceptedRelays ? "SIGNALING_CONNECTED" : "AWAITING_PEER_INVITATION",
        peerId: this.peerId,
        relayCount,
        nostrRelayCount: nostrResult.relayCount,
        nostrAcceptedRelays: nostrResult.acceptedRelays,
        relayFailures: relayResults.filter(r => r.status === "rejected").length
      });
      return {
        peerId: this.peerId,
        relayCount,
        nostrRelayCount: nostrResult.relayCount,
        nostrAcceptedRelays: nostrResult.acceptedRelays,
        globalDiscoveryActive: nostrResult.acceptedRelays > 0,
        storagePersistence: this.storagePersistence,
        manualFirstContactAvailable: true
      };
    }

    openDb() {
      return new Promise((resolve, reject) => {
        const request = indexedDB.open(DB, 2);
        request.onupgradeneeded = () => {
          const db = request.result;
          if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE, { keyPath: "id" });
          if (!db.objectStoreNames.contains(SEEN)) db.createObjectStore(SEEN, { keyPath: "id" });
          if (!db.objectStoreNames.contains(RECEIVED)) db.createObjectStore(RECEIVED, { keyPath: "id" });
          if (!db.objectStoreNames.contains("identity")) db.createObjectStore("identity");
        };
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
    }

    async requestPersistentStorage() {
      const storage = globalThis.navigator?.storage;
      if (!storage || typeof storage.persisted !== "function") {
        const result = { supported: false, persisted: false };
        this.onStatus({ state: "LOCAL_STORAGE_PERSISTENCE", ...result });
        return result;
      }
      let persisted = await storage.persisted().catch(() => false);
      if (!persisted && typeof storage.persist === "function") {
        persisted = await storage.persist().catch(() => false);
      }
      const result = { supported: true, persisted: persisted === true };
      this.onStatus({ state: "LOCAL_STORAGE_PERSISTENCE", ...result });
      return result;
    }

    async loadIdentity(providedIdentity) {
      const stored = await new Promise((resolve, reject) => {
        const tx = this.db.transaction("identity", "readonly");
        const req = tx.objectStore("identity").get("ed25519");
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      }).catch(() => null);
      const pair = providedIdentity || stored || await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
      const challenge = crypto.getRandomValues(new Uint8Array(32));
      const signature = await crypto.subtle.sign("Ed25519", pair.privateKey, challenge);
      if (!await crypto.subtle.verify("Ed25519", pair.publicKey, signature, challenge)) throw new Error("FEDERATION_IDENTITY_KEYPAIR_INVALID");
      if (providedIdentity || !stored) {
        // Reuse the chat's consent-bound, non-extractable keypair; never mint a second peer identity.
        await new Promise((resolve, reject) => {
          const tx = this.db.transaction("identity", "readwrite");
          tx.objectStore("identity").put(pair, "ed25519");
          tx.oncomplete = resolve; tx.onerror = () => reject(tx.error);
        });
      }
      return pair;
    }

    async verifyConsentRecord(record, peerId, publicKeyB64) {
      const body = record?.body;
      const denied = [
        "remote.task.execute", "storage.contribute", "relay.host",
        "federated.memory.sync", "device.control", "private.data.read"
      ];
      if (!body || !record.signature || record.publicKey !== publicKeyB64 ||
          body.schema !== "IAOGPT_FEDERATION_LOCAL_CONSENT_V1" ||
          body.subjectPeerId !== peerId || body.protocol !== "iaogpt-federation-v1" ||
          body.membershipScope !== "BASIC" ||
          !((body.consent === "EXPLICIT_NEW_CHAT_ACTION" && body.trigger === "NEW_CHAT_CLICK") ||
            (body.consent === "EXPLICIT_FIRST_SEND_AND_FEDERATION_OPT_IN" && body.trigger === "FIRST_CHAT_SEND")) ||
          !Array.isArray(body.capabilities) ||
          body.capabilities.length !== 1 || body.capabilities[0] !== "federation.message" ||
          !Array.isArray(body.deniedCapabilities) || denied.some(capability => !body.deniedCapabilities.includes(capability))) return false;
      const now = Date.now();
      if (!Number.isSafeInteger(body.issuedAt) || !Number.isSafeInteger(body.expiresAt) ||
          body.issuedAt > now + 60000 || body.expiresAt <= now ||
          body.expiresAt <= body.issuedAt || body.expiresAt - body.issuedAt > 366 * 24 * 60 * 60 * 1000) return false;
      const canonicalConsent = value => Array.isArray(value) ? "[" + value.map(canonicalConsent).join(",") + "]" :
        value && typeof value === "object" ? "{" + Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + canonicalConsent(value[key])).join(",") + "}" :
        JSON.stringify(value);
      const key = await crypto.subtle.importKey("raw", b64ToBytes(publicKeyB64), { name: "Ed25519" }, false, ["verify"]);
      return crypto.subtle.verify("Ed25519", key, b64ToBytes(record.signature), encoder.encode(canonicalConsent(body)));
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
      socket.send(JSON.stringify({ type: "join", room: this.room, peerId: this.peerId, protocol: "iaogpt-federation-v1" }));
    }

    async broadcastSignal(to, payload) {
      const envelope = { type: "signal", signalId: crypto.randomUUID(), room: this.room, from: this.peerId, to, payload };
      let sent = 0;
      const serialized = JSON.stringify(envelope);
      for (const socket of this.sockets) if (socket.readyState === WebSocket.OPEN) {
        socket.send(serialized); sent++;
      }
      if (this.nostrSignaling && await this.nostrSignaling.send(to, envelope)) sent++;
      if (!sent) throw new Error("NO_SIGNALING_RELAY_AVAILABLE");
    }

    async onSignal(raw) {
      if (typeof raw !== "string" || raw.length > 256 * 1024) return;
      const msg = JSON.parse(raw);
      if (msg.type === "peer_join") {
        if (msg.room !== this.room || typeof msg.peerId !== "string" || msg.peerId === this.peerId) return;
        // Deterministic dialer prevents both peers racing to create offers.
        if (this.autoDiscover && this.peerId < msg.peerId && !this.peers.has(msg.peerId)) {
          this.onStatus({ state: "PEER_DIALING", peerId: msg.peerId, strategy: "binary-peer-id-order" });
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
        await this.broadcastSignal(from, { kind: "answer", description: pc.localDescription });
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
        if (event.candidate) {
          this.onStatus({
            state: "ICE_CANDIDATE_GATHERED",
            peerId,
            candidateType: event.candidate.type || "unknown",
            protocol: event.candidate.protocol || "unknown"
          });
          if (this.sockets.some(socket => socket.readyState === WebSocket.OPEN) || this.nostrSignaling?.hasPeer(peerId)) {
            this.broadcastSignal(peerId, { kind: "ice", candidate: event.candidate }).catch(error => this.onStatus({ state: "SIGNAL_SEND_FAILED", peerId, reason: error?.message || String(error) }));
          }
        }
      };
      pc.onicecandidateerror = event => this.onStatus({
        state: "ICE_CANDIDATE_ERROR",
        peerId,
        url: event.url || "",
        errorCode: event.errorCode || 0,
        errorText: event.errorText || ""
      });
      pc.oniceconnectionstatechange = () => this.onStatus({
        state: "ICE_CONNECTION_STATE",
        peerId,
        iceConnectionState: pc.iceConnectionState,
        connectionState: pc.connectionState,
        gatheringState: pc.iceGatheringState
      });
      pc.onicegatheringstatechange = () => this.onStatus({
        state: "ICE_GATHERING_STATE",
        peerId,
        iceGatheringState: pc.iceGatheringState
      });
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
      if (this.closed || this.peerId >= peerId || this.reconnectTimers.has(peerId)) return;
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
      this.onStatus({ state: "PEER_CONNECTION_CREATED", peerId });
      try {
        const offer = await pc.createOffer();
        await pc.setLocalDescription(offer);
        await this.broadcastSignal(peerId, { kind: "offer", description: pc.localDescription });
        this.onStatus({ state: "PEER_OFFER_SENT", peerId });
      } catch (error) {
        pc.close();
        this.peers.delete(peerId);
        this.pendingIce.delete(peerId);
        throw error;
      }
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
      if (await digest(b64ToBytes(card.publicKey)) !== card.peerId || card.peerId === this.peerId) throw new Error("PEER_CARD_IDENTITY_MISMATCH");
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

    async createSignedHello(peerId) {
      const existing = this.localHandshakes.get(peerId);
      if (existing && Date.now() - existing.body.issuedAt < 60000) return existing;
      const challenge = crypto.randomUUID();
      const body = { protocol: "iaogpt-federation-v1", peerId: this.peerId, challenge, issuedAt: Date.now() };
      const signature = await crypto.subtle.sign("Ed25519", this.identity.privateKey, encoder.encode(canonical(body)));
      const publicKey = bytesToB64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      const signedHello = { body, publicKey, signature: bytesToB64(signature) };
      this.localHandshakes.set(peerId, signedHello);
      return signedHello;
    }

    async sendNostrHello(peerId) {
      if (!this.nostrSignaling?.hasPeer(peerId)) return false;
      const signedHello = await this.createSignedHello(peerId);
      const result = await this.nostrSignaling.sendMessage(peerId, { type: "hello", ...signedHello, consent: this.consentRecord });
      if (!result?.acceptedRelays) throw new Error("NOSTR_HANDSHAKE_NOT_ACCEPTED");
      this.onStatus({ state: "NOSTR_HANDSHAKE_PUBLISHED", peerId, acceptedRelays: result.acceptedRelays });
      return true;
    }

    prunePendingNostrMessages() {
      const now = Date.now();
      for (const [peerId, entries] of this.pendingNostrMessages) {
        const fresh = entries.filter(entry => entry.expiresAt > now);
        if (fresh.length) this.pendingNostrMessages.set(peerId, fresh);
        else this.pendingNostrMessages.delete(peerId);
      }
    }

    bufferPendingNostrMessage(peerId, payload) {
      this.prunePendingNostrMessages();
      const entries = this.pendingNostrMessages.get(peerId) || [];
      if (entries.length >= 16) entries.shift();
      let total = [...this.pendingNostrMessages.values()].reduce((count, list) => count + list.length, 0);
      while (total >= 64 && this.pendingNostrMessages.size) {
        const oldestPeerId = this.pendingNostrMessages.keys().next().value;
        const oldest = this.pendingNostrMessages.get(oldestPeerId) || [];
        oldest.shift();
        total -= 1;
        if (oldest.length) this.pendingNostrMessages.set(oldestPeerId, oldest);
        else this.pendingNostrMessages.delete(oldestPeerId);
      }
      entries.push({ payload, expiresAt: Date.now() + 120000 });
      this.pendingNostrMessages.set(peerId, entries);
      this.onStatus({ state: "NOSTR_APP_MESSAGE_BUFFERED", peerId, messageType: payload.type });
    }

    async flushPendingNostrMessages(peerId) {
      this.prunePendingNostrMessages();
      const entries = this.pendingNostrMessages.get(peerId) || [];
      this.pendingNostrMessages.delete(peerId);
      for (const entry of entries) {
        if (entry.expiresAt <= Date.now()) continue;
        await this.receiveNostrMessage(peerId, entry.payload);
      }
    }

    async receiveNostrMessage(peerId, payload) {
      // Nostr is discovery/signaling only. The encrypted hello is control-plane
      // material; application data and binary chunks are accepted only on WebRTC.
      if (!this.nostrDiscoveredPeers.has(peerId) || !payload || typeof payload !== "object" ||
          payload.type !== "hello") return;
      await this.receive(peerId, null, JSON.stringify(payload));
    }

    async sendPeerPacket(peerId, channel, packet) {
      if (!this.authenticatedPeers.has(peerId) || !channel || channel.readyState !== "open") {
        throw new Error("PEER_TRANSPORT_UNAVAILABLE");
      }
      channel.send(JSON.stringify(packet));
      return true;
    }

    bindChannel(peerId, channel) {
      this.peers.get(peerId)._iaoChannel = channel;
      channel.onopen = async () => {
        const signedHello = await this.createSignedHello(peerId);
        channel.send(JSON.stringify({ type: "hello", ...signedHello, consent: this.consentRecord }));
        await this.retransmit(channel);
        await this.syncReceived(channel);
      };
      channel.binaryType = "arraybuffer";
      channel.onmessage = event => {
        if (typeof event.data === "string") this.receive(peerId, channel, event.data).catch(() => {});
        else this.receiveBinary(peerId, channel, event.data).catch(() => {});
      };
      channel.onclose = () => {
        this.lastSyncRequests.delete(peerId);
        this.onStatus({ state: "PEER_DISCONNECTED", peerId, queued: true });
        this.scheduleReconnect(peerId);
      };
    }

    async sign(body) {
      return bytesToB64(await crypto.subtle.sign("Ed25519", this.identity.privateKey, encoder.encode(canonical(body))));
    }

    async receiveBinary(peerId, channel, raw) {
      if (!this.authenticatedPeers.has(peerId)) return;
      let buffer = null;
      if (raw instanceof ArrayBuffer) buffer = raw;
      else if (typeof Blob !== "undefined" && raw instanceof Blob) buffer = await raw.arrayBuffer();
      if (!buffer) return;
      const bytes = new Uint8Array(buffer);
      if (bytes.length < BINARY_HEADER_BYTES || bytes.length > BINARY_HEADER_BYTES + MAX_BINARY_CHUNK_BYTES) {
        throw new Error("P2P_BINARY_FRAME_SIZE_INVALID");
      }
      const requestId = Array.from(bytes.subarray(0, 16), byte => byte.toString(16).padStart(2, "0")).join("");
      const index = new DataView(buffer).getUint32(16, false);
      this.onBinaryMessage({ peerId, requestId, index, chunk: bytes.slice(BINARY_HEADER_BYTES) });
    }

    async sendBinary(peerId, requestId, index, chunk) {
      if (!this.authenticatedPeers.has(peerId)) throw new Error("PEER_HANDSHAKE_REQUIRED");
      if (!/^[0-9a-f]{32}$/.test(requestId || "") ||
          !Number.isSafeInteger(index) || index < 0 || index > 0xffffffff ||
          !(chunk instanceof Uint8Array) || chunk.length < 1 || chunk.length > MAX_BINARY_CHUNK_BYTES) {
        throw new Error("P2P_BINARY_FRAME_INVALID");
      }
      const channel = this.peers.get(peerId)?._iaoChannel;
      if (!channel || channel.readyState !== "open") throw new Error("P2P_BINARY_CHANNEL_UNAVAILABLE");
      const frame = new Uint8Array(BINARY_HEADER_BYTES + chunk.length);
      for (let offset = 0; offset < 16; offset++) frame[offset] = parseInt(requestId.slice(offset * 2, offset * 2 + 2), 16);
      new DataView(frame.buffer).setUint32(16, index, false);
      frame.set(chunk, BINARY_HEADER_BYTES);
      while (channel.bufferedAmount > 1024 * 1024) {
        await new Promise(resolve => {
          let settled = false;
          const done = () => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            channel.removeEventListener("bufferedamountlow", done);
            resolve();
          };
          channel.bufferedAmountLowThreshold = 256 * 1024;
          channel.addEventListener("bufferedamountlow", done, { once: true });
          const timer = setTimeout(done, 5000);
          if (channel.bufferedAmount <= 256 * 1024) done();
        });
        if (channel.readyState !== "open") throw new Error("P2P_BINARY_CHANNEL_CLOSED");
      }
      channel.send(frame.buffer);
      this.onStatus({ state: "P2P_BINARY_SENT", peerId, requestId, index, bytes: chunk.length, transport: "webrtc-datachannel" });
      return true;
    }

    async receive(peerId, channel, raw) {
      if (typeof raw !== "string" || encoder.encode(raw).length > MAX_MESSAGE_BYTES) return;
      const msg = JSON.parse(raw);
      if (!channel && msg.type !== "hello") return;
      if (msg.type === "hello") {
        const key = await crypto.subtle.importKey("raw", b64ToBytes(msg.publicKey), { name: "Ed25519" }, false, ["verify"]);
        const derivedId = await digest(b64ToBytes(msg.publicKey));
        if (derivedId !== peerId || msg.body.peerId !== peerId ||
            msg.body.protocol !== "iaogpt-federation-v1" ||
            typeof msg.body.challenge !== "string" || msg.body.challenge.length < 16 ||
            Math.abs(Date.now() - msg.body.issuedAt) > 120000 ||
            !await crypto.subtle.verify("Ed25519", key, b64ToBytes(msg.signature), encoder.encode(canonical(msg.body)))) {
          if (channel) channel.close(); throw new Error("SIGNED_HANDSHAKE_INVALID");
        }
        if (!await this.verifyConsentRecord(msg.consent, peerId, msg.publicKey)) {
          if (channel) channel.close(); throw new Error("SIGNED_FEDERATION_CONSENT_INVALID");
        }
        this.authenticatedPeers.add(peerId);
        this.reconnectAttempts.delete(peerId);
        const reconnectTimer = this.reconnectTimers.get(peerId);
        if (reconnectTimer) clearTimeout(reconnectTimer);
        this.reconnectTimers.delete(peerId);
        this.onStatus({ state: channel ? "PEER_AUTHENTICATED" : "PEER_IDENTITY_AUTHENTICATED", peerId, consentRecord: msg.consent, handshake: msg.body, signature: msg.signature, publicKey: msg.publicKey, localHandshake: this.localHandshakes.get(peerId), transport: channel ? "webrtc-datachannel" : "nostr-multi-relay" });
        // Nostr may carry only this signed hello control message. Application
        // packets and replication frames are accepted only on WebRTC channels.
        return;
      }
      if (msg.type === "data") {
        if (!this.authenticatedPeers.has(peerId)) throw new Error("PEER_HANDSHAKE_REQUIRED");
        if (!msg.body || typeof msg.body.id !== "string" || typeof msg.body.payload !== "string" ||
            msg.body.origin !== peerId || !msg.signature || !msg.publicKey) return;
        const key = await crypto.subtle.importKey("raw", b64ToBytes(msg.publicKey), { name: "Ed25519" }, false, ["verify"]);
        if (await digest(b64ToBytes(msg.publicKey)) !== peerId ||
            !await crypto.subtle.verify("Ed25519", key, b64ToBytes(msg.signature), encoder.encode(canonical(msg.body)))) return;
        const claimed = await this.claimSeen(msg.body.id, peerId);
        let membershipEventHash = null;
        let membershipVerified = null;
        if (claimed) {
          const stored = {
            id: msg.body.id, body: msg.body, signature: msg.signature,
            publicKey: msg.publicKey, receivedFrom: peerId,
            receivedAt: Date.now(), direction: "INCOMING"
          };
          stored.pinned = await this.putReceived(stored);
          let membershipPayload = null;
          try { membershipPayload = JSON.parse(msg.body.payload); } catch {}
          if (membershipPayload?.schema === "IAOGPT_FEDERATION_MEMBERSHIP_EVENT_V1") {
            membershipEventHash = membershipPayload.eventHash || null;
            membershipVerified = stored.pinned === true;
          }
          this.seenMemory.add(msg.body.id);
          this.onMessage({ ...msg.body, peerId });
          if (stored.pinned && channel) await this.forwardSyncRecords([stored], peerId);
        } else {
          const existingRow = (await this.allReceived()).find(row => row.id === msg.body.id && row.pinned);
          if (existingRow) {
            try {
              const membershipPayload = JSON.parse(existingRow.body.payload);
              if (membershipPayload?.schema === "IAOGPT_FEDERATION_MEMBERSHIP_EVENT_V1") {
                membershipEventHash = membershipPayload.eventHash || null;
                membershipVerified = true;
              }
            } catch {}
          }
        }
        const ack = { id: msg.body.id, ackedAt: Date.now(), from: this.peerId, membershipEventHash, membershipVerified };
        const ackPublicKey = bytesToB64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
        await this.sendPeerPacket(peerId, channel, { type: "ack", body: ack, publicKey: ackPublicKey, signature: await this.sign(ack) });
      } else if (["sync_request", "sync_batch", "sync_ack"].includes(msg.type)) {
        if (!this.authenticatedPeers.has(peerId)) throw new Error("PEER_HANDSHAKE_REQUIRED");
        if (!await this.verifyControl(peerId, msg)) return;
        if (msg.type === "sync_request") await this.handleSyncRequest(peerId, channel, msg.body);
        else if (msg.type === "sync_batch") await this.handleSyncBatch(peerId, channel, msg.body);
        else if (Array.isArray(msg.body.ids) && msg.body.ids.length <= MAX_SYNC_MESSAGES * 2) {
          for (const id of msg.body.ids) if (typeof id === "string") await this.deleteOutbox(id);
        }
      } else if (msg.type === "ack" && msg.body && typeof msg.body.id === "string" &&
                 msg.body.from === peerId && msg.publicKey && msg.signature) {
        if (!this.authenticatedPeers.has(peerId)) throw new Error("PEER_HANDSHAKE_REQUIRED");
        const key = await crypto.subtle.importKey("raw", b64ToBytes(msg.publicKey), { name: "Ed25519" }, false, ["verify"]);
        if (await digest(b64ToBytes(msg.publicKey)) !== peerId ||
            !await crypto.subtle.verify("Ed25519", key, b64ToBytes(msg.signature), encoder.encode(canonical(msg.body)))) return;
        await this.deleteOutbox(msg.body.id);
        const receipt = { body: msg.body, signature: msg.signature, publicKey: msg.publicKey };
        this.onStatus({
          state: "P2P_MESSAGE_ACKNOWLEDGED",
          id: msg.body.id,
          peerId,
          membershipEventHash: msg.body.membershipEventHash || null,
          membershipVerified: msg.body.membershipVerified === true,
          receipt
        });
      }
    }

    async send(payload) {
      const serialized = typeof payload === "string" ? payload : canonical(payload);
      if (encoder.encode(serialized).length > MAX_MESSAGE_BYTES) throw new Error("P2P_MESSAGE_TOO_LARGE");
      const body = { id: crypto.randomUUID(), origin: this.peerId, createdAt: Date.now(), payload: serialized };
      const signature = await this.sign(body);
      const publicKey = bytesToB64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      const row = { id: body.id, body, signature, publicKey, state: "PENDING" };
      await this.putOutbox(row);
      await this.claimSeen(body.id, this.peerId);
      await this.putReceived({ ...row, receivedFrom: this.peerId, receivedAt: Date.now(), direction: "OUTGOING" });
      const packet = JSON.stringify({ type: "data", body, signature, publicKey });
      let delivered = 0;
      for (const peerId of this.authenticatedPeers) {
        const channel = this.peers.get(peerId)?._iaoChannel;
        if (channel && channel.readyState === "open") {
          channel.send(packet);
          delivered++;
        }
      }
      const transport = delivered ? "webrtc-datachannel" : "offline";
      this.onStatus({ state: "P2P_MESSAGE_SENT", id: body.id, delivered, transport });
      return { id: body.id, state: delivered ? "SENT_UNACKNOWLEDGED" : "QUEUED_OFFLINE", delivered, transport };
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

    async verifyHistoricalConsentRecord(record, peerId, publicKeyB64, atTime) {
      const body = record?.body;
      const denied = [
        "remote.task.execute", "storage.contribute", "relay.host",
        "federated.memory.sync", "device.control", "private.data.read"
      ];
      if (!body || !record.signature || record.publicKey !== publicKeyB64 ||
          body.schema !== "IAOGPT_FEDERATION_LOCAL_CONSENT_V1" ||
          body.subjectPeerId !== peerId || body.protocol !== "iaogpt-federation-v1" ||
          body.membershipScope !== "BASIC" ||
          !((body.consent === "EXPLICIT_NEW_CHAT_ACTION" && body.trigger === "NEW_CHAT_CLICK") ||
            (body.consent === "EXPLICIT_FIRST_SEND_AND_FEDERATION_OPT_IN" && body.trigger === "FIRST_CHAT_SEND")) ||
          !Array.isArray(body.capabilities) || body.capabilities.length !== 1 ||
          body.capabilities[0] !== "federation.message" ||
          !Array.isArray(body.deniedCapabilities) ||
          denied.some(capability => !body.deniedCapabilities.includes(capability))) return false;
      if (!Number.isSafeInteger(atTime) || !Number.isSafeInteger(body.issuedAt) ||
          !Number.isSafeInteger(body.expiresAt) || body.issuedAt > atTime + 60000 ||
          body.expiresAt <= atTime || body.expiresAt <= body.issuedAt ||
          body.expiresAt - body.issuedAt > 366 * 24 * 60 * 60 * 1000) return false;
      const stableCanonical = value => Array.isArray(value) ? "[" + value.map(stableCanonical).join(",") + "]" :
        value && typeof value === "object" ? "{" + Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + stableCanonical(value[key])).join(",") + "}" :
        JSON.stringify(value);
      const key = await crypto.subtle.importKey("raw", b64ToBytes(publicKeyB64), { name: "Ed25519" }, false, ["verify"]);
      return crypto.subtle.verify("Ed25519", key, b64ToBytes(record.signature), encoder.encode(stableCanonical(body)));
    }

    async verifyMembershipPayload(payload, priorRows = null) {
      try {
        const body = payload?.body;
        if (payload?.schema !== "IAOGPT_FEDERATION_MEMBERSHIP_EVENT_V1" ||
            body?.schema !== "IAOGPT_FEDERATION_MEMBERSHIP_EVENT_BODY_V1" ||
            body?.type !== "BASIC_PEER_AUTHENTICATED" || body?.membershipScope !== "BASIC" ||
            typeof body.eventId !== "string" || !Number.isSafeInteger(body.sequence) || body.sequence < 1 ||
            typeof body.signerPeerId !== "string" || typeof body.peerId !== "string" ||
            !payload.signature || !payload.publicKey || !payload.eventHash) return false;
        if ((body.sequence === 1 && body.previousHash !== null) ||
            (body.sequence > 1 && typeof body.previousHash !== "string")) return false;
        const stableCanonical = value => Array.isArray(value) ? "[" + value.map(stableCanonical).join(",") + "]" :
          value && typeof value === "object" ? "{" + Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + stableCanonical(value[key])).join(",") + "}" :
          JSON.stringify(value);
        const publicBytes = b64ToBytes(payload.publicKey);
        if (await digest(publicBytes) !== body.signerPeerId) return false;
        const key = await crypto.subtle.importKey("raw", publicBytes, { name: "Ed25519" }, false, ["verify"]);
        if (!await crypto.subtle.verify("Ed25519", key, b64ToBytes(payload.signature), encoder.encode(stableCanonical(body)))) return false;
        const expectedHash = await digest(encoder.encode(stableCanonical({
          body, signature: payload.signature, publicKey: payload.publicKey
        })));
        if (expectedHash !== payload.eventHash) return false;
        const existingRows = Array.isArray(priorRows) ? priorRows : await this.allReceived();
        for (const row of existingRows) {
          if (!row.pinned) continue;
          let priorPayload;
          try { priorPayload = JSON.parse(row.body.payload); } catch { continue; }
          const priorBody = priorPayload?.body;
          if (priorBody?.signerPeerId !== body.signerPeerId) continue;
          if (priorBody.sequence === body.sequence && priorPayload.eventHash !== payload.eventHash) return false;
          if (priorBody.sequence === body.sequence - 1 && priorPayload.eventHash !== body.previousHash) return false;
        }
        if (!await this.verifyHistoricalConsentRecord(body.localConsent, body.signerPeerId, payload.publicKey, body.createdAt) ||
            !await this.verifyHistoricalConsentRecord(body.remoteConsent, body.peerId, body.remoteHandshake?.publicKey, body.createdAt)) return false;
        const verifyHandshake = async (record, peerId, atTime) => {
          if (!record?.body || record.body.peerId !== peerId || !record.signature || !record.publicKey ||
              !Number.isSafeInteger(record.body.issuedAt) || Math.abs(atTime - record.body.issuedAt) > 120000) return false;
          const handshakeBytes = b64ToBytes(record.publicKey);
          if (await digest(handshakeBytes) !== peerId) return false;
          const handshakeKey = await crypto.subtle.importKey("raw", handshakeBytes, { name: "Ed25519" }, false, ["verify"]);
          return crypto.subtle.verify("Ed25519", handshakeKey, b64ToBytes(record.signature), encoder.encode(JSON.stringify(record.body)));
        };
        return await verifyHandshake(body.localHandshake, body.signerPeerId, body.createdAt) &&
          await verifyHandshake(body.remoteHandshake, body.peerId, body.createdAt);
      } catch {
        return false;
      }
    }

    async putReceived(row) {
      let payload = null;
      try { payload = JSON.parse(row.body.payload); } catch {}
      const pinned = await this.verifyMembershipPayload(payload);
      await this.storeRequest(RECEIVED, "put", { ...row, pinned });
      await this.pruneReceived();
      return pinned;
    }

    async deleteReceived(id) { return this.storeRequest(RECEIVED, "delete", id); }
    async deleteSeen(id) { return this.storeRequest(SEEN, "delete", id); }

    async allReceived() {
      const rows = await new Promise((resolve, reject) => {
        const tx = this.db.transaction(RECEIVED, "readonly");
        const req = tx.objectStore(RECEIVED).getAll();
        req.onsuccess = () => resolve(req.result || []);
        req.onerror = () => reject(req.error);
      });
      const pinned = rows.filter(row => row.pinned);
      const recent = rows.filter(row => !row.pinned)
        .sort((a, b) => (a.body?.createdAt || 0) - (b.body?.createdAt || 0))
        .slice(-MAX_SYNC_MESSAGES);
      return [...pinned, ...recent].sort((a, b) => (a.body?.createdAt || 0) - (b.body?.createdAt || 0));
    }

    async pruneReceived() {
      const rows = await new Promise((resolve, reject) => {
        const tx = this.db.transaction(RECEIVED, "readonly");
        const req = tx.objectStore(RECEIVED).getAll();
        req.onsuccess = () => resolve(req.result || []);
        req.onerror = () => reject(req.error);
      });
      const pinned = rows.filter(row => row.pinned);
      const recent = rows.filter(row => !row.pinned)
        .sort((a, b) => (a.body?.createdAt || 0) - (b.body?.createdAt || 0));
      const remove = recent.slice(0, Math.max(0, recent.length - MAX_SYNC_MESSAGES));
      for (const row of remove) await this.storeRequest(RECEIVED, "delete", row.id);
      if (remove.length) this.onStatus({ state: "REPLICATED_MESSAGE_RETENTION", retained: pinned.length + recent.length - remove.length, pruned: remove.length });
    }

    async sendControl(channel, type, fields = {}) {
      if (!channel || channel.readyState !== "open") return false;
      const body = { id: crypto.randomUUID(), from: this.peerId, createdAt: Date.now(), ...fields };
      const publicKey = bytesToB64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      const packet = JSON.stringify({ type, body, publicKey, signature: await this.sign(body) });
      if (encoder.encode(packet).length > MAX_MESSAGE_BYTES) throw new Error("P2P_CONTROL_MESSAGE_TOO_LARGE");
      channel.send(packet);
      return true;
    }

    async verifyControl(peerId, message) {
      if (!message?.body || message.body.from !== peerId ||
          typeof message.body.id !== "string" || !message.publicKey || !message.signature) return false;
      const publicBytes = b64ToBytes(message.publicKey);
      if (await digest(publicBytes) !== peerId) return false;
      const key = await crypto.subtle.importKey("raw", publicBytes, { name: "Ed25519" }, false, ["verify"]);
      return crypto.subtle.verify("Ed25519", key, b64ToBytes(message.signature), encoder.encode(canonical(message.body)));
    }

    async syncReceived(channel) {
      const rows = (await this.allReceived()).filter(row => row.pinned);
      const knownIds = rows.map(row => row.id).slice(-MAX_SYNC_MESSAGES);
      return this.sendControl(channel, "sync_request", { knownIds });
    }

    async sendSyncRecords(channel, rows) {
      const snapshot = await this.allReceived();
      let batch = [];
      let bytes = 0;
      const flush = async () => {
        if (!batch.length) return;
        await this.sendControl(channel, "sync_batch", {
          records: batch,
          recordCount: batch.length
        });
        batch = [];
        bytes = 0;
      };
      for (const row of rows) {
        if (!row?.pinned || !row.body || !row.signature || !row.publicKey) continue;
        let payload = null;
        try { payload = JSON.parse(row.body.payload); } catch {}
        if (!await this.verifyMembershipPayload(payload, snapshot)) continue;
        const record = { body: row.body, signature: row.signature, publicKey: row.publicKey };
        const size = encoder.encode(JSON.stringify(record)).length;
        if (size > MAX_SYNC_BATCH_BYTES - 1024) {
          this.onStatus({ state: "REPLICATION_SKIPPED_OVERSIZE", messageId: row.id });
          continue;
        }
        if (batch.length && bytes + size > MAX_SYNC_BATCH_BYTES - 1024) await flush();
        batch.push(record);
        bytes += size;
      }
      await flush();
    }

    async handleSyncRequest(peerId, channel, body) {
      if (!Array.isArray(body.knownIds) || body.knownIds.length > MAX_SYNC_MESSAGES * 2 ||
          body.knownIds.some(id => typeof id !== "string")) return;
      const now = Date.now();
      if (now - (this.lastSyncRequests.get(peerId) || 0) < 1000) return;
      this.lastSyncRequests.set(peerId, now);
      const known = new Set(body.knownIds);
      const rows = (await this.allReceived()).filter(row => row.pinned && !known.has(row.id));
      await this.sendSyncRecords(channel, rows);
    }

    async handleSyncBatch(peerId, channel, body) {
      if (!Array.isArray(body.records) || body.records.length > MAX_SYNC_MESSAGES) return;
      const acceptedIds = [];
      const newlyStored = [];
      for (const record of body.records) {
        const original = record?.body;
        if (!original || typeof original.id !== "string" ||
            typeof original.origin !== "string" || typeof original.payload !== "string" ||
            !record.signature || !record.publicKey) continue;
        let membershipPayload = null;
        try { membershipPayload = JSON.parse(original.payload); } catch {}
        if (!await this.verifyMembershipPayload(membershipPayload)) continue;
        try {
          const publicBytes = b64ToBytes(record.publicKey);
          if (await digest(publicBytes) !== original.origin) continue;
          const key = await crypto.subtle.importKey("raw", publicBytes, { name: "Ed25519" }, false, ["verify"]);
          if (!await crypto.subtle.verify("Ed25519", key, b64ToBytes(record.signature), encoder.encode(canonical(original)))) continue;
          acceptedIds.push(original.id);
          const claimed = await this.claimSeen(original.id, original.origin);
          if (!claimed) continue;
          const stored = {
            id: original.id, body: original, signature: record.signature,
            publicKey: record.publicKey, receivedFrom: peerId,
            receivedAt: Date.now(), direction: "REPLICATED"
          };
          stored.pinned = await this.putReceived(stored);
          this.seenMemory.add(original.id);
          if (stored.pinned) newlyStored.push(stored);
          this.onMessage({ ...original, peerId: original.origin, relayedBy: peerId, replicated: true });
        } catch {}
      }
      if (acceptedIds.length) await this.sendControl(channel, "sync_ack", { ids: acceptedIds });
      if (newlyStored.length) await this.forwardSyncRecords(newlyStored, peerId);
    }

    async forwardSyncRecords(rows, exceptPeerId) {
      const sends = [];
      for (const [peerId, pc] of this.peers) {
        const channel = pc._iaoChannel;
        if (peerId !== exceptPeerId && this.authenticatedPeers.has(peerId) && channel?.readyState === "open") {
          sends.push(this.sendSyncRecords(channel, rows));
        }
      }
      await Promise.allSettled(sends);
    }
    close() {
      this.closed = true;
      for (const timer of this.reconnectTimers.values()) clearTimeout(timer);
      this.reconnectTimers.clear();
      for (const socket of this.sockets) socket.close();
      this.nostrSignaling?.close();
      this.nostrSignaling = null;
      this.nostrDiscoveredPeers.clear();
      this.nostrHelloSent.clear();
      this.pendingNostrMessages.clear();
      this.authenticatedPeers.clear();
      this.localHandshakes.clear();
      for (const pc of this.peers.values()) pc.close();
      this.peers.clear();
      if (this.db) { this.db.close(); this.db = null; }
      this.onStatus({ state: "STOPPED" });
    }
  }

  window.IAOGPTHostlessFederation = HostlessFederation;
})();