/* Multi-relay, ephemeral Nostr signaling for browser WebRTC.
 * Relays carry encrypted SDP/ICE only; they never authenticate IAOGPT peers,
 * grant membership, or carry application chat messages.
 */
(() => {
  "use strict";
  const DEFAULT_RELAYS = [
    "wss://relay.damus.io",
    "wss://relay.primal.net",
    "wss://relay.snort.social",
    "wss://relay.nostr.net"
  ];
  const EVENT_KIND = 20000;
  const ANNOUNCEMENT_SCHEMA = "IAOGPT_NOSTR_SIGNAL_ANNOUNCEMENT_V1";
  const encoder = new TextEncoder();
  const b64 = bytes => {
    let value = "";
    for (const byte of new Uint8Array(bytes)) value += String.fromCharCode(byte);
    return btoa(value).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  };
  const unb64 = value => {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    return Uint8Array.from(atob(normalized + "=".repeat((4 - normalized.length % 4) % 4)), c => c.charCodeAt(0));
  };
  const canonical = value => Array.isArray(value) ? "[" + value.map(canonical).join(",") + "]" :
    value && typeof value === "object" ? "{" + Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + canonical(value[key])).join(",") + "}" :
    JSON.stringify(value);
  const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

  class NostrSignaling {
    constructor({ relays, room, onPeer = () => {}, onSignal = () => {}, onStatus = () => {} } = {}) {
      const configured = Array.isArray(window.IAOGPT_NOSTR_RELAYS) ? window.IAOGPT_NOSTR_RELAYS : (relays || DEFAULT_RELAYS);
      if (!Array.isArray(configured) || configured.some(url => typeof url !== "string" || !/^wss:\/\//.test(url))) {
        throw new Error("NOSTR_RELAY_LIST_INVALID");
      }
      this.relays = [...new Set(configured)].slice(0, 8);
      this.room = typeof room === "string" && room ? room : "iaogpt-global-federation-v1";
      this.onPeer = onPeer;
      this.onSignal = onSignal;
      this.onStatus = onStatus;
      this.identity = null;
      this.peerId = null;
      this.consentRecord = null;
      this.pool = null;
      this.subscription = null;
      this.secretKey = null;
      this.pubkey = null;
      this.tools = null;
      this.peersById = new Map();
      this.seenEvents = new Set();
      this.heartbeat = null;
      this.closed = false;
    }

    async loadTools() {
      const valid = value => Boolean(value &&
        typeof value.SimplePool === "function" &&
        typeof value.generateSecretKey === "function" &&
        typeof value.getPublicKey === "function" &&
        typeof value.finalizeEvent === "function" &&
        typeof value.verifyEvent === "function" &&
        typeof value.nip44?.v2?.encrypt === "function" &&
        typeof value.nip44?.v2?.decrypt === "function" &&
        typeof value.nip44?.v2?.utils?.getConversationKey === "function");
      if (valid(window.IAOGPT_NOSTR_TOOLS)) return window.IAOGPT_NOSTR_TOOLS;
      try { await import("./nostr-tools.bundle.js"); } catch (_) {}
      if (valid(window.IAOGPT_NOSTR_TOOLS)) return window.IAOGPT_NOSTR_TOOLS;
      const [poolModule, pureModule, nip44Module] = await Promise.all([
        import("https://esm.sh/jsr/@nostr/tools@2.27.0/pool"),
        import("https://esm.sh/jsr/@nostr/tools@2.27.0/pure"),
        import("https://esm.sh/jsr/@nostr/tools@2.27.0/nip44")
      ]);
      const nip44 = [nip44Module.nip44, nip44Module.default?.nip44, nip44Module.default, nip44Module]
        .find(value => typeof value?.v2?.encrypt === "function");
      const tools = {
        SimplePool: poolModule.SimplePool,
        generateSecretKey: pureModule.generateSecretKey,
        getPublicKey: pureModule.getPublicKey,
        finalizeEvent: pureModule.finalizeEvent,
        verifyEvent: pureModule.verifyEvent,
        nip44
      };
      if (!valid(tools)) throw new Error("NOSTR_TOOLS_API_UNAVAILABLE");
      return tools;
    }

    async start(identity, peerId, consentRecord) {
      if (!identity?.privateKey || !identity?.publicKey || typeof peerId !== "string" || !consentRecord) {
        throw new Error("NOSTR_LOCAL_IDENTITY_REQUIRED");
      }
      this.identity = identity;
      this.peerId = peerId;
      this.consentRecord = consentRecord;
      this.tools = await this.loadTools();
      this.secretKey = this.tools.generateSecretKey();
      this.pubkey = this.tools.getPublicKey(this.secretKey);
      this.pool = new this.tools.SimplePool({ enablePing: true, enableReconnect: true });
      this.subscription = this.pool.subscribeMany(
        this.relays,
        { kinds: [EVENT_KIND], "#t": [this.room], since: Math.floor(Date.now() / 1000) - 10 },
        {
          onevent: event => this.receiveEvent(event).catch(error =>
            this.onStatus({ state: "NOSTR_SIGNAL_REJECTED", reason: error?.message || String(error) })
          ),
          onclose: reasons => this.onStatus({ state: "NOSTR_SUBSCRIPTION_CLOSED", reasons })
        }
      );
      // Let relay subscriptions become active before announcing this browser.
      await delay(700);
      const accepted = await this.announce();
      this.heartbeat = setInterval(() => {
        this.announce().catch(error =>
          this.onStatus({ state: "NOSTR_ANNOUNCEMENT_FAILED", reason: error?.message || String(error) })
        );
      }, 60000);
      this.onStatus({
        state: "NOSTR_DISCOVERY_ACTIVE",
        peerId: this.peerId,
        relayCount: this.relays.length,
        acceptedRelays: accepted,
        transport: "NIP-44 encrypted signaling; WebRTC data remains peer-to-peer"
      });
      return { relayCount: this.relays.length, acceptedRelays: accepted, pubkey: this.pubkey };
    }

    async sign(body) {
      return b64(await crypto.subtle.sign("Ed25519", this.identity.privateKey, encoder.encode(canonical(body))));
    }

    async verifyConsent(record, peerId, publicKeyB64) {
      const body = record?.body;
      const denied = [
        "remote.task.execute", "storage.contribute", "relay.host",
        "federated.memory.sync", "device.control", "private.data.read"
      ];
      if (!body || !record.signature || record.publicKey !== publicKeyB64 ||
          body.schema !== "IAOGPT_FEDERATION_LOCAL_CONSENT_V1" ||
          body.subjectPeerId !== peerId || body.protocol !== "iaogpt-federation-v1" ||
          body.membershipScope !== "BASIC" ||
          body.consent !== "EXPLICIT_FIRST_SEND_AND_FEDERATION_OPT_IN" ||
          body.trigger !== "FIRST_CHAT_SEND" ||
          !Array.isArray(body.capabilities) || body.capabilities.length !== 1 ||
          body.capabilities[0] !== "federation.message" ||
          !Array.isArray(body.deniedCapabilities) ||
          denied.some(capability => !body.deniedCapabilities.includes(capability))) return false;
      const now = Date.now();
      if (!Number.isSafeInteger(body.issuedAt) || !Number.isSafeInteger(body.expiresAt) ||
          body.issuedAt > now + 60000 || body.expiresAt <= now ||
          body.expiresAt <= body.issuedAt || body.expiresAt - body.issuedAt > 366 * 24 * 60 * 60 * 1000) return false;
      const key = await crypto.subtle.importKey("raw", unb64(publicKeyB64), { name: "Ed25519" }, false, ["verify"]);
      return crypto.subtle.verify("Ed25519", key, unb64(record.signature), encoder.encode(canonical(body)));
    }

    async announce() {
      if (this.closed || !this.pool) return 0;
      const publicKey = b64(await crypto.subtle.exportKey("raw", this.identity.publicKey));
      const issuedAt = Date.now();
      const body = {
        schema: ANNOUNCEMENT_SCHEMA,
        protocol: "iaogpt-federation-v1",
        peerId: this.peerId,
        publicKey,
        nostrPubkey: this.pubkey,
        consentRecord: this.consentRecord,
        issuedAt,
        expiresAt: issuedAt + 120000
      };
      const signature = await this.sign(body);
      const event = this.tools.finalizeEvent({
        kind: EVENT_KIND,
        created_at: Math.floor(Date.now() / 1000),
        tags: [["t", this.room]],
        content: JSON.stringify({ type: "announce", body, signature })
      }, this.secretKey);
      const results = await Promise.allSettled(this.pool.publish(this.relays, event));
      const accepted = results.filter(result => result.status === "fulfilled").length;
      this.onStatus({ state: "NOSTR_ANNOUNCEMENT_PUBLISHED", acceptedRelays: accepted, relayCount: this.relays.length });
      return accepted;
    }

    async receiveEvent(event) {
      if (this.closed || !event || event.kind !== EVENT_KIND ||
          typeof event.id !== "string" || typeof event.content !== "string" ||
          event.content.length > 512 * 1024 ||
          !Number.isSafeInteger(event.created_at) ||
          Math.abs(Date.now() / 1000 - event.created_at) > 120 ||
          this.seenEvents.has(event.id) || !this.tools.verifyEvent(event)) return;
      if (!Array.isArray(event.tags) ||
          !event.tags.some(tag => Array.isArray(tag) && tag[0] === "t" && tag[1] === this.room)) return;
      this.seenEvents.add(event.id);
      if (this.seenEvents.size > 2000) this.seenEvents.delete(this.seenEvents.values().next().value);
      let message;
      try { message = JSON.parse(event.content); } catch { return; }
      if (message?.type === "announce") {
        await this.receiveAnnouncement(event, message);
        return;
      }
      if (message?.type !== "signal") return;
      this.onStatus({ state: "NOSTR_SIGNAL_EVENT_RECEIVED", eventId: event.id, toPeerId: message.to });
      if (typeof message.to !== "string" || message.to !== this.peerId) {
        this.onStatus({ state: "NOSTR_SIGNAL_DROPPED", reason: "recipient_mismatch", eventId: event.id });
        return;
      }
      if (typeof message.content !== "string" || message.content.length > 256 * 1024) {
        this.onStatus({ state: "NOSTR_SIGNAL_DROPPED", reason: "invalid_encrypted_payload", eventId: event.id });
        return;
      }
      if (!event.tags.some(tag => Array.isArray(tag) && tag[0] === "p" && tag[1] === this.pubkey)) {
        this.onStatus({ state: "NOSTR_SIGNAL_DROPPED", reason: "recipient_tag_mismatch", eventId: event.id });
        return;
      }
      const remote = [...this.peersById.values()].find(peer => peer.nostrPubkey === event.pubkey);
      if (!remote || remote.expiresAt <= Date.now()) {
        this.onStatus({ state: "NOSTR_SIGNAL_DROPPED", reason: "sender_not_discovered_or_expired", eventId: event.id });
        return;
      }
      let envelope;
      try {
        const key = this.tools.nip44.v2.utils.getConversationKey(this.secretKey, event.pubkey);
        envelope = JSON.parse(this.tools.nip44.v2.decrypt(message.content, key));
      } catch (error) {
        this.onStatus({ state: "NOSTR_SIGNAL_DROPPED", reason: "nip44_decryption_failed", eventId: event.id, detail: error?.message || String(error) });
        return;
      }
      if (envelope?.type !== "signal" || envelope.room !== this.room ||
          envelope.from !== remote.peerId || envelope.to !== this.peerId ||
          typeof envelope.signalId !== "string" || !envelope.payload) {
        this.onStatus({ state: "NOSTR_SIGNAL_DROPPED", reason: "decrypted_envelope_invalid", eventId: event.id });
        return;
      }
      this.onStatus({ state: "NOSTR_SIGNAL_DECRYPTED", fromPeerId: remote.peerId, signalKind: envelope.payload.kind });
      await this.onSignal(envelope);
      this.onStatus({ state: "NOSTR_SIGNAL_DELIVERED", fromPeerId: remote.peerId, signalKind: envelope.payload.kind });
    }

    async receiveAnnouncement(event, message) {
      const body = message.body;
      const now = Date.now();
      if (!body || body.schema !== ANNOUNCEMENT_SCHEMA ||
          body.protocol !== "iaogpt-federation-v1" ||
          typeof body.peerId !== "string" || body.peerId === this.peerId ||
          typeof body.publicKey !== "string" || body.publicKey.length > 128 ||
          typeof body.nostrPubkey !== "string" || !/^[0-9a-f]{64}$/.test(body.nostrPubkey) ||
          body.nostrPubkey !== event.pubkey || !/^[A-Za-z0-9_-]{20,120}$/.test(body.peerId) ||
          !Number.isSafeInteger(body.issuedAt) || !Number.isSafeInteger(body.expiresAt) ||
          body.issuedAt > now + 60000 || body.expiresAt <= now ||
          body.expiresAt - body.issuedAt > 120000) return;
      if (b64(await crypto.subtle.digest("SHA-256", unb64(body.publicKey))) !== body.peerId) return;
      const key = await crypto.subtle.importKey("raw", unb64(body.publicKey), { name: "Ed25519" }, false, ["verify"]);
      if (!await crypto.subtle.verify("Ed25519", key, unb64(message.signature), encoder.encode(canonical(body)))) return;
      if (!await this.verifyConsent(body.consentRecord, body.peerId, body.publicKey)) return;
      const peer = {
        peerId: body.peerId,
        publicKey: body.publicKey,
        nostrPubkey: body.nostrPubkey,
        expiresAt: body.expiresAt
      };
      this.peersById.set(peer.peerId, peer);
      this.onPeer(peer);
    }

    hasPeer(peerId) {
      const peer = this.peersById.get(peerId);
      return Boolean(peer && peer.expiresAt > Date.now());
    }

    async send(peerId, envelope) {
      const peer = this.peersById.get(peerId);
      if (this.closed || !peer || peer.expiresAt <= Date.now()) return false;
      const conversationKey = this.tools.nip44.v2.utils.getConversationKey(this.secretKey, peer.nostrPubkey);
      const content = this.tools.nip44.v2.encrypt(JSON.stringify(envelope), conversationKey);
      const event = this.tools.finalizeEvent({
        kind: EVENT_KIND,
        created_at: Math.floor(Date.now() / 1000),
        tags: [["t", this.room], ["p", peer.nostrPubkey]],
        content: JSON.stringify({ type: "signal", to: peerId, content })
      }, this.secretKey);
      if (event.content.length > 256 * 1024) throw new Error("NOSTR_SIGNAL_TOO_LARGE");
      const results = await Promise.allSettled(this.pool.publish(this.relays, event));
      const acceptedRelays = results.filter(result => result.status === "fulfilled").length;
      this.onStatus({ state: "NOSTR_SIGNAL_PUBLISHED", toPeerId: peerId, acceptedRelays, relayCount: this.relays.length });
      return acceptedRelays > 0;
    }

    close() {
      this.closed = true;
      if (this.heartbeat) clearInterval(this.heartbeat);
      this.heartbeat = null;
      this.subscription?.close();
      this.subscription = null;
      this.pool?.close(this.relays);
      this.pool = null;
      this.peersById.clear();
      this.seenEvents.clear();
      if (this.secretKey) this.secretKey.fill(0);
      this.secretKey = null;
    }
  }

  window.IAOGPTNostrSignaling = NostrSignaling;
})();