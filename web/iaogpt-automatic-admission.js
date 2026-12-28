/* Automatic, consent-bound browser admission for the new IAOGPT chat.
 * The caller invokes startWithBasicConsent only after the operator clicks New Chat.
 * A peer is admitted only after mutual signed BASIC consent and a nonce-bound signed ACK.
 * This browser session is not a persistent native libp2p node or a durable replica.
 */
(() => {
  "use strict";

  const DB_NAME = "iaogpt-federation-v1";
  const encoder = new TextEncoder();
  const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
  const unb64 = value => Uint8Array.from(atob(value), char => char.charCodeAt(0));
  const canonical = value => JSON.stringify(value);
  // Match the PeerID derivation used by hostless-federation.js: hash the
  // UTF-8 base64 representation of the raw Ed25519 public key.
  const peerIdFromPublicKey = async value =>
    b64(await crypto.subtle.digest("SHA-256", encoder.encode(value)));

  class IAOGPTAutomaticAdmission extends window.IAOGPTHostlessFederation {
    constructor(options = {}) {
      super(options);
      this.localConsent = null;
      this.localChallenges = new Map();
      this.remoteHellos = new Map();
      this.pendingProbes = new Map();
      this.probeSent = new Set();
      this.admissionResults = new Map();
      this.receiveQueues = new Map();
    }

    openDb() {
      return new Promise((resolve, reject) => {
        const request = indexedDB.open(DB_NAME, 2);
        request.onupgradeneeded = () => {
          const db = request.result;
          if (!db.objectStoreNames.contains("outbox")) db.createObjectStore("outbox", { keyPath: "id" });
          if (!db.objectStoreNames.contains("seen")) db.createObjectStore("seen", { keyPath: "id" });
          if (!db.objectStoreNames.contains("identity")) db.createObjectStore("identity");
          if (!db.objectStoreNames.contains("admissions")) db.createObjectStore("admissions", { keyPath: "peerId" });
        };
        request.onsuccess = () => {
          request.result.onversionchange = () => request.result.close();
          resolve(request.result);
        };
        request.onerror = () => reject(request.error);
      });
    }

    async startWithBasicConsent() {
      const configuredRelays = this.urls.slice();
      // Create identity and consent before joining any discovery room.
      this.urls = [];
      if (!this.db || !this.identity || !this.peerId) await super.start();
      this.urls = configuredRelays;
      if (!this.localConsent) await this.createLocalConsent();
      // Retry from a clean signaling set; do not accumulate stale sockets.
      for (const socket of this.sockets) {
        try { socket.close(); } catch (_) {}
      }
      this.sockets = [];

      const uniqueRelays = [...new Set(configuredRelays)];
      if (uniqueRelays.some(url => !/^wss:\/\//.test(url))) {
        throw new Error("SIGNALING_RELAY_MUST_USE_WSS");
      }
      const origins = uniqueRelays.map(url => new URL(url).origin);
      if (new Set(origins).size < 2) {
        const result = {
          state: "BLOCKED_TWO_RELAY_ORIGINS_REQUIRED",
          peerId: this.peerId,
          relayCount: 0,
          requiredDistinctRelayOrigins: 2,
          configuredRelayOrigins: new Set(origins).size
        };
        this.onStatus(result);
        return result;
      }

      const relayResults = await Promise.allSettled(uniqueRelays.map(async url => {
        const socketStart = this.sockets.length;
        let timer;
        try {
          await Promise.race([
            this.connectRelay(url),
            new Promise((_, reject) => {
              timer = setTimeout(() => reject(new Error("SIGNALING_RELAY_TIMEOUT")), 8000);
            })
          ]);
        } catch (error) {
          const socket = this.sockets.slice(socketStart).find(item => item.readyState !== WebSocket.CLOSED);
          if (socket) socket.close();
          throw error;
        } finally {
          if (timer) clearTimeout(timer);
        }
      }));
      const relayCount = this.sockets.filter(socket => socket.readyState === WebSocket.OPEN).length;
      if (relayCount < 2) {
        for (const socket of this.sockets) {
          try { socket.close(); } catch (_) {}
        }
      }
      const result = {
        state: relayCount >= 2 ? "AUTOMATIC_DISCOVERY_ACTIVE" : "BLOCKED_TWO_RELAY_ORIGINS_UNAVAILABLE",
        peerId: this.peerId,
        relayCount,
        requiredDistinctRelayOrigins: 2,
        failedRelays: relayResults.filter(item => item.status === "rejected").length
      };
      this.onStatus(result);
      return result;
    }

    async createLocalConsent() {
      const issuedAt = Date.now();
      const body = {
        schema: "IAOGPT_BROWSER_BASIC_CONSENT_V1",
        peerId: this.peerId,
        protocol: "iaogpt-federation-v1",
        scope: "BASIC",
        capabilities: ["federation.message"],
        deniedCapabilities: [
          "remote.task.execute",
          "storage.contribute",
          "relay.host",
          "federated.memory.sync",
          "device.control",
          "private.data.read"
        ],
        action: "EXPLICIT_NEW_CHAT_ACTION",
        issuedAt,
        expiresAt: issuedAt + 31536000000
      };
      const signature = await this.sign(body);
      const publicKey = b64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      this.localConsent = { body, signature, publicKey, storedAt: issuedAt };
      await new Promise((resolve, reject) => {
        const transaction = this.db.transaction("identity", "readwrite");
        const store = transaction.objectStore("identity");
        store.put(this.localConsent, "basic-consent");
        store.put({
          status: "CONSENT_SIGNED_CANDIDATE",
          peerId: this.peerId,
          acceptedAt: issuedAt,
          scope: "BASIC"
        }, "invitation-state");
        transaction.oncomplete = resolve;
        transaction.onerror = () => reject(transaction.error);
        transaction.onabort = () => reject(transaction.error || new Error("BASIC_CONSENT_PERSIST_FAILED"));
      });
      return this.localConsent;
    }

    async sendHello(peerId, channel) {
      if (!this.localConsent) throw new Error("LOCAL_BASIC_CONSENT_REQUIRED");
      if (this.localChallenges.has(peerId)) return;
      const challenge = crypto.randomUUID();
      this.localChallenges.set(peerId, challenge);
      const body = {
        protocol: "iaogpt-federation-v1",
        peerId: this.peerId,
        challenge,
        issuedAt: Date.now(),
        consent: this.localConsent.body,
        consentSignature: this.localConsent.signature
      };
      const publicKey = b64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      channel.send(JSON.stringify({
        type: "hello",
        body,
        publicKey,
        signature: await this.sign(body)
      }));
    }

    bindChannel(peerId, channel) {
      this.peers.get(peerId)._iaoChannel = channel;
      channel.onopen = () => {
        this.sendHello(peerId, channel).catch(error =>
          this.onStatus({ state: "ADMISSION_HELLO_FAILED", peerId, reason: error.message })
        );
      };
      channel.onmessage = event => {
        const previous = this.receiveQueues.get(peerId) || Promise.resolve();
        const next = previous.then(() => this.receive(peerId, channel, event.data)).catch(error => {
          this.onStatus({ state: "ADMISSION_MESSAGE_REJECTED", peerId, reason: error.message });
        });
        this.receiveQueues.set(peerId, next);
      };
      channel.onclose = () => {
        this.localChallenges.delete(peerId);
        this.remoteHellos.delete(peerId);
        this.authenticatedPeers.delete(peerId);
        this.probeSent.delete(peerId);
        this.receiveQueues.delete(peerId);
        for (const [messageId, pendingPeers] of this.pendingProbes) {
          pendingPeers.delete(peerId);
          if (pendingPeers.size === 0) this.pendingProbes.delete(messageId);
        }
        this.onStatus({ state: "PEER_DISCONNECTED", peerId, queued: true });
        this.scheduleReconnect(peerId);
      };
    }

    async verifyRemoteHello(peerId, message) {
      if (!message || !message.body || typeof message.publicKey !== "string" ||
          typeof message.signature !== "string") throw new Error("SIGNED_HELLO_MALFORMED");
      const body = message.body;
      const consent = body.consent;
      if (body.protocol !== "iaogpt-federation-v1" || body.peerId !== peerId ||
          typeof body.challenge !== "string" || body.challenge.length < 16 ||
          !Number.isFinite(body.issuedAt) || Math.abs(Date.now() - body.issuedAt) > 120000) {
        throw new Error("SIGNED_HELLO_BINDING_INVALID");
      }
      if (await peerIdFromPublicKey(message.publicKey) !== peerId) {
        throw new Error("PEER_ID_PUBLIC_KEY_MISMATCH");
      }
      const key = await crypto.subtle.importKey(
        "raw", unb64(message.publicKey), { name: "Ed25519" }, false, ["verify"]
      );
      if (!consent || consent.schema !== "IAOGPT_BROWSER_BASIC_CONSENT_V1" ||
          consent.peerId !== peerId || consent.protocol !== "iaogpt-federation-v1" ||
          consent.scope !== "BASIC" || consent.action !== "EXPLICIT_NEW_CHAT_ACTION" ||
          !Array.isArray(consent.capabilities) ||
          consent.capabilities.length !== 1 || consent.capabilities[0] !== "federation.message" ||
          !Array.isArray(consent.deniedCapabilities) ||
          !["device.control", "private.data.read", "remote.task.execute", "storage.contribute", "relay.host"].every(
            capability => consent.deniedCapabilities.includes(capability)
          ) ||
          !consent.deniedCapabilities.includes("federated.memory.sync") ||
          !Number.isFinite(consent.issuedAt) || !Number.isFinite(consent.expiresAt) ||
          consent.issuedAt > Date.now() + 120000 || consent.expiresAt <= Date.now() ||
          consent.expiresAt > consent.issuedAt + 366 * 86400000) {
        throw new Error("REMOTE_BASIC_CONSENT_INVALID");
      }
      const consentValid = await crypto.subtle.verify(
        "Ed25519", key, unb64(message.body.consentSignature), encoder.encode(canonical(consent))
      );
      const helloValid = await crypto.subtle.verify(
        "Ed25519", key, unb64(message.signature), encoder.encode(canonical(body))
      );
      if (!consentValid || !helloValid) throw new Error("REMOTE_BASIC_CONSENT_SIGNATURE_INVALID");
      return { key, body, publicKey: message.publicKey, signature: message.signature };
    }

    async sendAdmissionAck(peerId, channel, remoteHello) {
      const localChallenge = this.localChallenges.get(peerId);
      if (!localChallenge) throw new Error("LOCAL_CHALLENGE_MISSING");
      const body = {
        protocol: "iaogpt-federation-v1",
        type: "BASIC_ADMISSION_ACK_V1",
        from: this.peerId,
        to: peerId,
        challengeForRemote: remoteHello.body.challenge,
        challengeForLocal: localChallenge,
        scope: "BASIC",
        issuedAt: Date.now()
      };
      const publicKey = b64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      channel.send(JSON.stringify({
        type: "admission_ack",
        body,
        publicKey,
        signature: await this.sign(body)
      }));
    }

    async persistAdmission(peerId, remoteHello, ack) {
      const record = {
        peerId,
        localPeerId: this.peerId,
        status: "ADMITTED_SCOPED",
        scope: "BASIC",
        transport: "browser-webrtc-datachannel",
        localConsent: this.localConsent,
        remoteConsent: {
          body: remoteHello.body.consent,
          signature: remoteHello.body.consentSignature,
          helloSignature: remoteHello.signature
        },
        admissionAck: ack,
        admittedAt: Date.now()
      };
      await this.storeRequest("admissions", "put", record);
      this.admissionResults.set(peerId, record);
      return record;
    }

    async retransmit(channel) {
      const entry = [...this.peers.entries()].find(([, connection]) => connection._iaoChannel === channel);
      if (!entry) return;
      const peerId = entry[0];
      for (const row of await this.allOutbox()) {
        if (row.targetPeerId !== peerId) continue;
        channel.send(JSON.stringify({
          type: "data",
          body: row.body,
          signature: row.signature,
          publicKey: row.publicKey
        }));
      }
    }

    async sendAdmissionProbe(peerId, channel) {
      if (this.probeSent.has(peerId)) return;
      this.probeSent.add(peerId);
      const body = {
        id: crypto.randomUUID(),
        origin: this.peerId,
        createdAt: Date.now(),
        payload: JSON.stringify({
          kind: "iaogpt.admission.probe",
          scope: "BASIC",
          from: this.peerId,
          to: peerId,
          issuedAt: Date.now()
        })
      };
      const signature = await this.sign(body);
      const publicKey = b64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      await this.putOutbox({
        id: body.id,
        targetPeerId: peerId,
        body,
        signature,
        publicKey,
        state: "PENDING"
      });
      this.pendingProbes.set(body.id, new Set([peerId]));
      if (channel.readyState === "open") {
        channel.send(JSON.stringify({ type: "data", body, signature, publicKey }));
      } else {
        this.onStatus({ state: "ADMISSION_PROBE_QUEUED", peerId, messageId: body.id });
      }
    }

    async receive(peerId, channel, raw) {
      if (typeof raw !== "string" || encoder.encode(raw).length > 65536) {
        throw new Error("P2P_MESSAGE_INVALID_OR_TOO_LARGE");
      }
      let message;
      try { message = JSON.parse(raw); } catch (_) { throw new Error("P2P_MESSAGE_INVALID_JSON"); }

      if (message.type === "hello") {
        const remoteHello = await this.verifyRemoteHello(peerId, message);
        this.remoteHellos.set(peerId, remoteHello);
        await this.sendHello(peerId, channel);
        await this.sendAdmissionAck(peerId, channel, remoteHello);
        this.onStatus({ state: "REMOTE_BASIC_CONSENT_VERIFIED", peerId, scope: "BASIC" });
        return;
      }

      if (message.type === "admission_ack") {
        const remoteHello = this.remoteHellos.get(peerId);
        const localChallenge = this.localChallenges.get(peerId);
        if (!remoteHello || !localChallenge || !message.body ||
            message.body.type !== "BASIC_ADMISSION_ACK_V1" ||
            message.body.protocol !== "iaogpt-federation-v1" ||
            message.body.from !== peerId || message.body.to !== this.peerId ||
            message.body.challengeForRemote !== localChallenge ||
            message.body.challengeForLocal !== remoteHello.body.challenge ||
            message.body.scope !== "BASIC" ||
            !Number.isFinite(message.body.issuedAt) ||
            Math.abs(Date.now() - message.body.issuedAt) > 120000 ||
            message.publicKey !== remoteHello.publicKey) {
          throw new Error("BILATERAL_ADMISSION_ACK_BINDING_INVALID");
        }
        const valid = await crypto.subtle.verify(
          "Ed25519", remoteHello.key, unb64(message.signature),
          encoder.encode(canonical(message.body))
        );
        if (!valid) throw new Error("BILATERAL_ADMISSION_ACK_SIGNATURE_INVALID");
        const record = await this.persistAdmission(peerId, remoteHello, {
          body: message.body, signature: message.signature, publicKey: message.publicKey
        });
        this.authenticatedPeers.add(peerId);
        this.reconnectAttempts.delete(peerId);
        const timer = this.reconnectTimers.get(peerId);
        if (timer) clearTimeout(timer);
        this.reconnectTimers.delete(peerId);
        this.onStatus({
          state: "ADMITTED_SCOPED",
          peerId,
          scope: "BASIC",
          transport: "browser-webrtc-datachannel",
          persistedLocally: true,
          admittedAt: record.admittedAt
        });
        await this.retransmit(channel);
        await this.sendAdmissionProbe(peerId, channel);
        return;
      }

      if (message.type === "ack" && message.body && this.pendingProbes.has(message.body.id) &&
          this.pendingProbes.get(message.body.id).has(peerId)) {
        const remoteHello = this.remoteHellos.get(peerId);
        if (!remoteHello || message.publicKey !== remoteHello.publicKey ||
            message.body.from !== peerId ||
            await peerIdFromPublicKey(message.publicKey) !== peerId) {
          throw new Error("SIGNED_ADMISSION_RECEIPT_IDENTITY_INVALID");
        }
        const valid = await crypto.subtle.verify(
          "Ed25519", remoteHello.key, unb64(message.signature),
          encoder.encode(canonical(message.body))
        );
        if (!valid) throw new Error("SIGNED_ADMISSION_RECEIPT_SIGNATURE_INVALID");
        await super.receive(peerId, channel, raw);
        const pendingPeers = this.pendingProbes.get(message.body.id);
        pendingPeers.delete(peerId);
        if (pendingPeers.size === 0) this.pendingProbes.delete(message.body.id);
        this.onStatus({
          state: "SIGNED_MESSAGE_RECEIPT_VERIFIED",
          peerId,
          messageId: message.body.id,
          receiptAt: message.body.ackedAt
        });
        return;
      }

      if (message.type === "data") {
        if (!this.authenticatedPeers.has(peerId)) throw new Error("PEER_HANDSHAKE_REQUIRED");
        await super.receive(peerId, channel, raw);
        try {
          const payload = JSON.parse(message.body.payload);
          if (payload && payload.kind === "iaogpt.admission.probe") {
            this.onStatus({
              state: "SIGNED_APPLICATION_MESSAGE_RECEIVED",
              peerId,
              messageId: message.body.id
            });
          }
        } catch (_) {}
        return;
      }

      if (message.type === "ack") {
        if (!this.authenticatedPeers.has(peerId)) throw new Error("PEER_HANDSHAKE_REQUIRED");
        await super.receive(peerId, channel, raw);
      }
    }
  }

  window.IAOGPTAutomaticAdmission = IAOGPTAutomaticAdmission;
})();
