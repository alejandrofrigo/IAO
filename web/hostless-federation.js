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

  const bytesToB64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"");
  const b64ToBytes = value => { const normalized = value.replace(/-/g,"+").replace(/_/g,"/"); return Uint8Array.from(atob(normalized + "=".repeat((4-normalized.length%4)%4)), c => c.charCodeAt(0)); };
  const canonical = value => JSON.stringify(value);
  const digest = async bytes => bytesToB64(await crypto.subtle.digest("SHA-256", bytes));

  class HostlessFederation {
    constructor({ signalingUrls = [], roomId, iceServers = [{ urls: ["stun:stun.l.google.com:19302", "stun:stun.sipgate.net:3478"] }], onMessage = () => {}, onStatus = () => {}, consentRecord = null, enableNostrDiscovery = true }) {
      if (!Array.isArray(signalingUrls) || signalingUrls.some(url => !/^wss:\/\//.test(url))) throw new Error("INVALID_SIGNALING_URLS");
      if (signalingUrls.length && (!roomId || typeof roomId !== "string")) throw new Error("ROOM_ID_REQUIRED");
      if (!Array.isArray(iceServers)) throw new Error("INVALID_ICE_SERVERS");
      this.urls = [...new Set(signalingUrls)];
      this.iceServers = iceServers;
      this.room = roomId || "iaogpt-global-federation-v1";
      this.enableNostrDiscovery = enableNostrDiscovery === true;
      this.nostrSignaling = null;
      this.onMessage = onMessage;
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
    }

    async start(providedIdentity, providedConsentRecord) {
      this.db = await this.openDb();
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
          this.nostrSignaling = new window.IAOGPTNostrSignaling({
            room: this.room,
            onPeer: peer => {
              const shouldDial = this.autoDiscover && this.peerId < peer.peerId && !this.peers.has(peer.peerId);
              this.onStatus({ state: "PEER_DISCOVERED", peerId: peer.peerId, source: "nostr-multi-relay", shouldDial });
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
            onStatus: event => this.onStatus(event)
          });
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
        manualFirstContactAvailable: true
      };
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
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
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
          body.membershipScope !== "BASIC" || body.consent !== "EXPLICIT_FIRST_SEND_AND_FEDERATION_OPT_IN" ||
          body.trigger !== "FIRST_CHAT_SEND" || !Array.isArray(body.capabilities) ||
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
        if (event.candidate && (this.sockets.some(socket => socket.readyState === WebSocket.OPEN) || this.nostrSignaling?.hasPeer(peerId))) this.broadcastSignal(peerId, { kind: "ice", candidate: event.candidate }).catch(error => this.onStatus({ state: "SIGNAL_SEND_FAILED", peerId, reason: error?.message || String(error) }));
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

    async signInvitation(kind, to, description, replyTo = null) {
      const now = Date.now();
      const body = {
        protocol: "iaogpt-offline-invitation-v2", kind,
        from: this.peerId, to, issuedAt: now,
        expiresAt: now + 10 * 60 * 1000,
        nonce: bytesToB64(crypto.getRandomValues(new Uint8Array(24))),
        replyTo, description
      };
      const publicKey = bytesToB64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      const signature = await crypto.subtle.sign(
        "Ed25519", this.identity.privateKey,
        encoder.encode("IAOGPT_OFFLINE_INVITATION_V2\\n" + canonical(body))
      );
      return { version: 2, body, publicKey, signature: bytesToB64(signature) };
    }

    async verifyInvitation(envelope, expectedKind, expectedPeerId, expectedReplyTo = undefined) {
      const body = envelope?.body;
      const now = Date.now();
      if (!envelope || envelope.version !== 2 || !body ||
          body.protocol !== "iaogpt-offline-invitation-v2" || body.kind !== expectedKind ||
          body.to !== this.peerId || body.from !== expectedPeerId ||
          typeof body.nonce !== "string" || body.nonce.length < 24 ||
          !Number.isSafeInteger(body.issuedAt) || !Number.isSafeInteger(body.expiresAt) ||
          body.issuedAt > now + 30000 || body.expiresAt <= now ||
          body.expiresAt <= body.issuedAt || body.expiresAt - body.issuedAt > 10 * 60 * 1000 ||
          (expectedReplyTo !== undefined && body.replyTo !== expectedReplyTo) ||
          (expectedReplyTo === undefined && body.replyTo !== null) ||
          !body.description || body.description.type !== expectedKind) {
        throw new Error("OFFLINE_INVITATION_INVALID_OR_EXPIRED");
      }
      const keyBytes = b64ToBytes(envelope.publicKey || "");
      if (await digest(keyBytes) !== body.from) throw new Error("OFFLINE_INVITATION_IDENTITY_MISMATCH");
      const key = await crypto.subtle.importKey("raw", keyBytes, { name: "Ed25519" }, false, ["verify"]);
      const valid = await crypto.subtle.verify(
        "Ed25519", key, b64ToBytes(envelope.signature || ""),
        encoder.encode("IAOGPT_OFFLINE_INVITATION_V2\\n" + canonical(body))
      );
      if (!valid) throw new Error("OFFLINE_INVITATION_SIGNATURE_INVALID");
      await this.claimInvitationNonce(body.nonce, body.from, body.kind);
      return body;
    }

    async claimInvitationNonce(nonce, peerId, kind) {
      return this.storeRequest(SEEN, "add", {
        id: "offline-invitation:" + nonce, peerId, kind, receivedAt: Date.now()
      }).catch(error => {
        if (error?.name === "ConstraintError") throw new Error("OFFLINE_INVITATION_REPLAY");
        throw error;
      });
    }

    async createOfflineOffer(peerCard) {
      const peerId = await this.validatePeerCard(peerCard);
      if (this.peers.has(peerId)) throw new Error("PEER_ALREADY_EXISTS");
      const pc = this.createPeer(peerId, true);
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await this.waitForIceGathering(pc);
      const invitation = await this.signInvitation("offer", peerId, pc.localDescription);
      this.pendingInvitations ||= new Map();
      this.pendingInvitations.set(peerId, invitation.body.nonce);
      return invitation;
    }

    async acceptOfflineOffer(invitation) {
      const peerId = invitation?.body?.from;
      const body = await this.verifyInvitation(invitation, "offer", peerId);
      if (this.peers.has(peerId)) throw new Error("PEER_ALREADY_EXISTS");
      const pc = this.createPeer(peerId, false);
      await pc.setRemoteDescription(body.description);
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      await this.waitForIceGathering(pc);
      return this.signInvitation("answer", peerId, pc.localDescription, body.nonce);
    }

    async acceptOfflineAnswer(answer) {
      const peerId = answer?.body?.from;
      const expectedNonce = this.pendingInvitations?.get(peerId);
      if (!expectedNonce) throw new Error("OFFLINE_OFFER_NOT_PENDING");
      const body = await this.verifyInvitation(answer, "answer", peerId, expectedNonce);
      const pc = this.peers.get(peerId);
      if (!pc || pc.signalingState !== "have-local-offer") throw new Error("OFFLINE_OFFER_NOT_PENDING");
      await pc.setRemoteDescription(body.description);
      this.pendingInvitations.delete(peerId);
      return { peerId, state: "OFFLINE_ANSWER_APPLIED" };
    }

    bindChannel(peerId, channel) {
      this.peers.get(peerId)._iaoChannel = channel;
      channel.onopen = async () => {
        const challenge = crypto.randomUUID();
        const body = { protocol: "iaogpt-federation-v1", peerId: this.peerId, challenge, issuedAt: Date.now() };
        const signature = await crypto.subtle.sign("Ed25519", this.identity.privateKey, encoder.encode(canonical(body)));
        const publicKey = bytesToB64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
        const signedHello = { body, publicKey, signature: bytesToB64(signature) };
        this.localHandshakes.set(peerId, signedHello);
        channel.send(JSON.stringify({ type: "hello", ...signedHello, consent: this.consentRecord }));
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
        const derivedId = await digest(b64ToBytes(msg.publicKey));
        if (derivedId !== peerId || msg.body.peerId !== peerId ||
            msg.body.protocol !== "iaogpt-federation-v1" ||
            typeof msg.body.challenge !== "string" || msg.body.challenge.length < 16 ||
            Math.abs(Date.now() - msg.body.issuedAt) > 120000 ||
            !await crypto.subtle.verify("Ed25519", key, b64ToBytes(msg.signature), encoder.encode(canonical(msg.body)))) {
          channel.close(); throw new Error("SIGNED_HANDSHAKE_INVALID");
        }
        if (!await this.verifyConsentRecord(msg.consent, peerId, msg.publicKey)) {
          channel.close(); throw new Error("SIGNED_FEDERATION_CONSENT_INVALID");
        }
        this.authenticatedPeers.add(peerId);
        this.reconnectAttempts.delete(peerId);
        const reconnectTimer = this.reconnectTimers.get(peerId);
        if (reconnectTimer) clearTimeout(reconnectTimer);
        this.reconnectTimers.delete(peerId);
        this.onStatus({ state: "PEER_AUTHENTICATED", peerId, consentRecord: msg.consent, handshake: msg.body, signature: msg.signature, publicKey: msg.publicKey, localHandshake: this.localHandshakes.get(peerId) });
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
        if (await digest(b64ToBytes(msg.publicKey)) !== peerId ||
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
      this.nostrSignaling?.close();
      this.nostrSignaling = null;
      for (const pc of this.peers.values()) pc.close();
      if (this.db) { this.db.close(); this.db = null; }
      this.onStatus({ state: "STOPPED" });
    }
  }

  window.IAOGPTHostlessFederation = HostlessFederation;
})();