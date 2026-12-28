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
  const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  function peerIdFromPublicKey(value) {
    const raw = unb64(value);
    if (raw.length !== 32) throw new Error("INVALID_ED25519_PUBLIC_KEY");
    const protobuf = new Uint8Array([0x08, 0x01, 0x12, 0x20, ...raw]);
    const multihash = new Uint8Array([0x00, protobuf.length, ...protobuf]);
    let number = 0n;
    for (const byte of multihash) number = (number << 8n) | BigInt(byte);
    let encoded = "";
    while (number > 0n) {
      const remainder = Number(number % 58n);
      number /= 58n;
      encoded = BASE58[remainder] + encoded;
    }
    let leadingZeroes = 0;
    while (leadingZeroes < multihash.length && multihash[leadingZeroes] === 0) leadingZeroes++;
    return "1".repeat(leadingZeroes) + encoded;
  }

  const stableCanonical = value => {
    if (Array.isArray(value)) return "[" + value.map(stableCanonical).join(",") + "]";
    if (value && typeof value === "object") {
      return "{" + Object.keys(value).sort().map(key =>
        JSON.stringify(key) + ":" + stableCanonical(value[key])
      ).join(",") + "}";
    }
    return JSON.stringify(value);
  };
  const hex = bytes => [...new Uint8Array(bytes)].map(value => value.toString(16).padStart(2, "0")).join("");
  const unhex = value => Uint8Array.from(value.match(/.{2}/g) || [], item => parseInt(item, 16));

  class IAOGPTAutomaticAdmission extends window.IAOGPTHostlessFederation {
    constructor(options = {}) {
      super(options);
      this.nativeEndpoints = Array.isArray(options.nativeEndpoints) ? [...new Set(options.nativeEndpoints)] : [];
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
      const configuredNativeEndpoints = this.nativeEndpoints.slice();
      // Initialize the local identity without joining any discovery room.
      this.urls = [];
      if (!this.db || !this.identity || !this.peerId) await super.start();
      this.urls = configuredRelays;
      if (!this.localConsent) await this.createLocalConsent();

      // Prefer a directly reachable, operator-consented native IAOGPT node.
      // This path does not require a browser-to-browser signaling relay.
      const nativeResults = await Promise.allSettled(configuredNativeEndpoints.map(
        endpoint => this.connectNativeEndpoint(endpoint)
      ));
      const admittedNative = nativeResults.find(item =>
        item.status === "fulfilled" && item.value && item.value.status === "ADMITTED_SCOPED"
      );
      if (admittedNative) {
        const result = {
          state: "NATIVE_BROWSER_SESSION_ADMITTED",
          peerId: this.peerId,
          nativePeerId: admittedNative.value.peerId,
          nativeEndpoint: admittedNative.value.endpoint,
          scope: "BASIC",
          persistentNativeRegistry: true,
          browserPeerPersistent: false,
          messageReceiptVerified: true
        };
        this.onStatus(result);
        return result;
      }
      if (configuredNativeEndpoints.length) {
        this.onStatus({
          state: "NATIVE_ENDPOINTS_UNAVAILABLE",
          attempted: configuredNativeEndpoints.length,
          failures: nativeResults.filter(item => item.status === "rejected").length
        });
      }

      // Browser-to-browser signaling needs one reachable WSS relay, not two
      // unrelated hostnames. The relay never grants membership or trust.
      for (const socket of this.sockets) {
        try { socket.close(); } catch (_) {}
      }
      this.sockets = [];
      const uniqueRelays = [...new Set(configuredRelays)];
      if (uniqueRelays.some(url => !/^wss:\/\//.test(url))) {
        throw new Error("SIGNALING_RELAY_MUST_USE_WSS");
      }
      if (!uniqueRelays.length) {
        const result = {
          state: "BLOCKED_NO_NATIVE_ENDPOINT_OR_SIGNALING",
          peerId: this.peerId,
          nativeEndpointsConfigured: configuredNativeEndpoints.length,
          signalingRelaysConfigured: 0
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
      const result = {
        state: relayCount >= 1 ? "AUTOMATIC_DISCOVERY_ACTIVE" : "BLOCKED_SIGNALING_RELAYS_UNAVAILABLE",
        peerId: this.peerId,
        relayCount,
        configuredRelays: uniqueRelays.length,
        failedRelays: relayResults.filter(item => item.status === "rejected").length
      };
      this.onStatus(result);
      return result;
    }

    async connectNativeEndpoint(rawEndpoint) {
      const endpoint = String(rawEndpoint || "").replace(/\/+$/, "");
      const parsed = new URL(endpoint);
      if (parsed.protocol !== "https:" &&
          !(parsed.protocol === "http:" && ["localhost", "127.0.0.1"].includes(parsed.hostname))) {
        throw new Error("NATIVE_ENDPOINT_MUST_USE_HTTPS");
      }
      if (parsed.pathname !== "/" || parsed.search || parsed.hash || parsed.username || parsed.password) {
        throw new Error("NATIVE_ENDPOINT_MUST_BE_ORIGIN_ONLY");
      }
      const requestJson = async (path, body) => {
        const response = await fetch(endpoint + path, {
          method: "POST",
          mode: "cors",
          credentials: "omit",
          cache: "no-store",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body)
        });
        const value = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(value.error || "NATIVE_HTTP_" + response.status);
        return value;
      };
      const identityResponse = await fetch(endpoint + "/fed/v1/identity", {
        mode: "cors", credentials: "omit", cache: "no-store"
      });
      if (!identityResponse.ok) throw new Error("NATIVE_IDENTITY_HTTP_" + identityResponse.status);
      const nativeIdentity = await identityResponse.json();
      if (nativeIdentity.protocol !== "iao-federation" ||
          typeof nativeIdentity.node_id !== "string" ||
          typeof nativeIdentity.public_key !== "string") throw new Error("NATIVE_IDENTITY_INVALID");
      const nativePublicRaw = unhex(nativeIdentity.public_key);
      if (nativePublicRaw.length !== 32 ||
          hex((await crypto.subtle.digest("SHA-256", nativePublicRaw))).slice(0, 16) !== nativeIdentity.node_id) {
        throw new Error("NATIVE_IDENTITY_KEY_MISMATCH");
      }
      const nativePublicKey = await crypto.subtle.importKey(
        "raw", nativePublicRaw, { name: "Ed25519" }, false, ["verify"]
      );
      const signNative = async body => b64(await crypto.subtle.sign(
        "Ed25519", this.identity.privateKey, encoder.encode(stableCanonical(body))
      ));
      const verifyNative = async envelope => {
        if (!envelope || typeof envelope.sig !== "string") return false;
        const unsigned = { ...envelope };
        delete unsigned.sig;
        return crypto.subtle.verify(
          "Ed25519", nativePublicKey, unb64(envelope.sig),
          encoder.encode(stableCanonical(unsigned))
        );
      };
      const publicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      const browserPeerId = hex(await crypto.subtle.digest("SHA-256", publicRaw)).slice(0, 16);
      const publicKeyHex = hex(publicRaw);
      const nowMs = Date.now();
      const nowSeconds = nowMs / 1000;
      const consent = {
        schema: "IAOGPT_BROWSER_BASIC_CONSENT_V1",
        peerId: browserPeerId,
        protocol: "iao-federation",
        scope: "BASIC",
        capabilities: ["federation.message"],
        deniedCapabilities: [
          "device.control", "private.data.read", "remote.task.execute",
          "storage.contribute", "relay.host", "federated.memory.sync"
        ],
        action: "EXPLICIT_NEW_CHAT_ACTION",
        issuedAt: nowMs,
        expiresAt: nowMs + 31536000000
      };
      const consentSignature = await signNative(consent);
      const challengeResponse = await requestJson("/fed/v1/browser/challenge", {
        peer_id: browserPeerId
      });
      const challenge = challengeResponse.challenge;
      if (!await verifyNative(challenge) ||
          challenge.protocol !== "iao-federation" ||
          challenge.from !== nativeIdentity.node_id ||
          challenge.to !== browserPeerId ||
          typeof challenge.nonce !== "string" ||
          !/^[0-9a-f]{64}$/.test(challenge.nonce) ||
          !Number.isFinite(challenge.ts) ||
          Math.abs(nowSeconds - challenge.ts) > 120) {
        throw new Error("NATIVE_CHALLENGE_SIGNATURE_OR_BINDING_INVALID");
      }
      const publicationBody = {
        protocol: "iao-federation-publication",
        version: 1,
        node_id: browserPeerId,
        public_key: publicKeyHex,
        endpoint: null, // Browser sessions accept no inbound native HTTP requests.
        capabilities: ["federation.message"],
        consent: true,
        lease_expires_at: nowSeconds + 86400,
        issued_at: nowSeconds,
        browser_consent: consent,
        browser_consent_signature: consentSignature
      };
      const publication = {
        ...publicationBody,
        sig: await signNative(publicationBody)
      };
      const challengeRequest = { ...challenge };
      const challengeResponseBody = {
        v: 1,
        protocol: "iao-federation",
        from: browserPeerId,
        to: nativeIdentity.node_id,
        nonce: challenge.nonce,
        request_ts: challenge.ts,
        ts: Date.now() / 1000
      };
      const signedChallengeResponse = {
        ...challengeResponseBody,
        sig: await signNative(challengeResponseBody)
      };
      const admission = await requestJson("/fed/v1/browser/admission", {
        publication,
        challenge_request: challengeRequest,
        challenge_response: signedChallengeResponse
      });
      const receipt = admission.receipt;
      if (!await verifyNative(receipt) ||
          receipt.protocol !== "iao-browser-native-admission-receipt-v1" ||
          receipt.from !== nativeIdentity.node_id ||
          receipt.to !== browserPeerId ||
          receipt.challenge !== challenge.nonce ||
          receipt.status !== "ADMITTED_SCOPED" ||
          receipt.peer_class !== "BROWSER_SESSION_PEER" ||
          receipt.scope !== "BASIC" ||
          receipt.native_peer_registry_persisted !== true) {
        throw new Error("NATIVE_ADMISSION_RECEIPT_INVALID");
      }

      const messageBody = {
        id: crypto.randomUUID(),
        kind: "iaogpt.admission.probe",
        scope: "BASIC",
        from: browserPeerId,
        to: nativeIdentity.node_id,
        issuedAt: Date.now()
      };
      const messageEnvelopeBody = {
        v: 1,
        from: browserPeerId,
        to: nativeIdentity.node_id,
        ts: Date.now() / 1000,
        nonce: hex(crypto.getRandomValues(new Uint8Array(16))),
        capability: "federation.message",
        body: messageBody
      };
      const messageEnvelope = {
        ...messageEnvelopeBody,
        sig: await signNative(messageEnvelopeBody)
      };
      const messageResponse = await requestJson("/fed/v1/browser/message", messageEnvelope);
      const messageReceipt = messageResponse.receipt;
      if (!await verifyNative(messageReceipt) ||
          messageReceipt.protocol !== "iao-browser-native-message-receipt-v1" ||
          messageReceipt.from !== nativeIdentity.node_id ||
          messageReceipt.to !== browserPeerId ||
          messageReceipt.nonce !== messageEnvelope.nonce ||
          messageReceipt.message_id !== messageBody.id ||
          messageReceipt.status !== "DURABLY_STORED") {
        throw new Error("NATIVE_MESSAGE_RECEIPT_INVALID");
      }
      const record = {
        peerId: nativeIdentity.node_id,
        localPeerId: browserPeerId,
        status: "ADMITTED_SCOPED",
        peerClass: "BROWSER_SESSION_PEER",
        scope: "BASIC",
        transport: "https-native-federation-bridge",
        nativeEndpoint: endpoint,
        nativeConsentReceipt: receipt,
        applicationMessageReceipt: messageReceipt,
        nativeRegistryPersisted: true,
        browserPersistentNode: false,
        admittedAt: Date.now()
      };
      await this.storeRequest("admissions", "put", record);
      this.onStatus({
        state: "NATIVE_BROWSER_SESSION_ADMITTED",
        peerId: browserPeerId,
        nativePeerId: nativeIdentity.node_id,
        endpoint,
        scope: "BASIC",
        persistentNativeRegistry: true,
        browserPeerPersistent: false,
        messageReceiptVerified: true
      });
      return { status: "ADMITTED_SCOPED", peerId: nativeIdentity.node_id, endpoint, record };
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
