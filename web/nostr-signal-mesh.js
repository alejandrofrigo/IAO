/* IAOGPT browser signaling mesh over independent Nostr relays.
 * NIP-01 kind 20000 events are ephemeral. Relays carry encrypted SDP/ICE only;
 * they do not authenticate, admit, authorize, or store federation messages.
 */
(() => {
  "use strict";
  const DEFAULT_RELAYS = [
    "wss://relay.primal.net",
    "wss://nos.lol",
    "wss://relay.nostr.net",
    "wss://relay.snort.social"
  ];
  const TOPIC = "iaogpt-federation-v1";
  const MAX_EVENT_BYTES = 96 * 1024;
  const MAX_RELAY_CONNECTIONS = 12;
  const MAX_PEER_RELAY_HINTS = 8;
  const validRelay = value => {
    try {
      const url = new URL(value);
      return url.protocol === "wss:" && Boolean(url.hostname) && !url.username && !url.password && value.length <= 512;
    } catch (_) { return false; }
  };
  const encoder = new TextEncoder();
  const hex = bytes => Array.from(bytes, value => value.toString(16).padStart(2, "0")).join("");
  const unhex = value => {
    if (typeof value !== "string" || value.length % 2 || !/^[0-9a-f]+$/i.test(value)) throw new Error("NOSTR_HEX_INVALID");
    return Uint8Array.from(value.match(/.{2}/g), item => parseInt(item, 16));
  };
  const b64 = bytes => {
    let raw = "";
    for (const value of new Uint8Array(bytes)) raw += String.fromCharCode(value);
    return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  };
  const unb64 = value => {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    return Uint8Array.from(atob(normalized + "=".repeat((4 - normalized.length % 4) % 4)), item => item.charCodeAt(0));
  };
  const digest = async bytes => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

  class NostrSignalMesh {
    constructor({ peerId, identityPublicKey, identityPrivateKey, relays = DEFAULT_RELAYS, onPeer = () => {}, onSignal = () => {}, onStatus = () => {} }) {
      if (typeof peerId !== "string" || !peerId || typeof identityPublicKey !== "string") throw new Error("NOSTR_LOCAL_IDENTITY_REQUIRED");
      if (!Array.isArray(relays) || relays.length < 1) throw new Error("NOSTR_RELAY_LIST_REQUIRED");
      this.peerId = peerId;
      this.identityPublicKey = identityPublicKey;
      this.identityPrivateKey = identityPrivateKey;
      if (!identityPrivateKey) throw new Error("NOSTR_ED25519_SIGNING_KEY_REQUIRED");
      this.urls = [...new Set(relays.filter(validRelay))].slice(0, MAX_RELAY_CONNECTIONS);
      if (!this.urls.length) throw new Error("NOSTR_RELAY_LIST_EMPTY");
      this.onPeer = onPeer;
      this.onSignal = onSignal;
      this.onStatus = onStatus;
      this.sockets = new Map();
      this.peers = new Map();
      this.seen = new Set();
      this.pending = new Map();
      this.timers = new Set();
      this.closed = false;
      this.secretKey = null;
      this.nostrPublicKey = null;
      this.ecdhPublicKey = null;
      this.curves = null;
      this.subscriptionId = "iao-" + crypto.randomUUID().replace(/-/g, "").slice(0, 24);
      this.heartbeat = null;
      this.pruneTimer = null;
    }

    async start() {
      if (!crypto?.subtle || !globalThis.WebSocket) throw new Error("NOSTR_BROWSER_CRYPTO_OR_WEBSOCKET_UNAVAILABLE");
      let library;
      try { library = await import("https://esm.sh/@noble/curves@1.8.1/secp256k1?bundle"); }
      catch (_) { library = await import("https://cdn.jsdelivr.net/npm/@noble/curves@1.8.1/secp256k1.js/+esm"); }
      if (!library.schnorr || !library.secp256k1) throw new Error("NOSTR_SCHNORR_LIBRARY_UNAVAILABLE");
      this.curves = library;
      this.secretKey = library.schnorr.utils.randomPrivateKey();
      this.nostrPublicKey = hex(library.schnorr.getPublicKey(this.secretKey));
      this.ecdhSecretKey = library.secp256k1.utils.randomPrivateKey();
      this.ecdhPublicKey = hex(library.secp256k1.getPublicKey(this.ecdhSecretKey, true));
      const results = await Promise.allSettled(this.urls.map(url => this.connect(url)));
      const connected = [...this.sockets.values()].filter(socket => socket.readyState === WebSocket.OPEN).length;
      this.onStatus({
        state: connected ? "NOSTR_SIGNALING_CONNECTED" : "NOSTR_SIGNALING_UNAVAILABLE",
        relayCount: connected,
        relayFailures: results.filter(result => result.status === "rejected").length,
        signalingOnly: true
      });
      const presenceAcceptedRelays = connected ? await this.publishPresence() : 0;
      if (connected) this.ensureMaintenance();
      this.onStatus({ state: presenceAcceptedRelays ? "NOSTR_PRESENCE_ACCEPTED" : "NOSTR_PRESENCE_UNCONFIRMED", presenceAcceptedRelays, connectedRelays: connected, signalingOnly: true });
      return { relayCount: connected, presenceAcceptedRelays, automaticDiscovery: presenceAcceptedRelays > 0, protocol: "NIP-01_KIND_20000_EPHEMERAL", peerId: this.peerId };
    }

    get relayCount() {
      return [...this.sockets.values()].filter(socket => socket.readyState === WebSocket.OPEN).length;
    }

    async connect(url) {
      if (this.closed || this.sockets.has(url)) return;
      const socket = new WebSocket(url);
      this.sockets.set(url, socket);
      socket.addEventListener("close", () => {
        if (this.closed) return;
        if (this.sockets.get(url) === socket) this.sockets.delete(url);
        this.onStatus({ state: "NOSTR_RELAY_DISCONNECTED", relay: url });
        const timer = setTimeout(() => {
          this.timers.delete(timer);
          this.connect(url).then(async () => {
            await this.publishPresence();
            this.ensureMaintenance();
          }).catch(() => {});
        }, 5000);
        this.timers.add(timer);
      }, { once: true });
      await new Promise((resolve, reject) => {
        const timeout = setTimeout(() => { try { socket.close(); } catch (_) {} reject(new Error("NOSTR_RELAY_CONNECT_TIMEOUT")); }, 6500);
        socket.onopen = () => { clearTimeout(timeout); resolve(); };
        socket.onerror = () => { clearTimeout(timeout); reject(new Error("NOSTR_RELAY_CONNECT_FAILED")); };
      });
      socket.onmessage = event => this.receiveRelay(url, event.data).catch(() => {});
      socket.send(JSON.stringify(["REQ", this.subscriptionId, {
        kinds: [20000],
        "#t": [TOPIC],
        since: Math.floor(Date.now() / 1000) - 30,
        limit: 200
      }]));
    }

    async connectPeerRelays(peerId, relayUrls = []) {
      const selected = [...new Set(relayUrls.filter(validRelay))].slice(0, MAX_PEER_RELAY_HINTS);
      const tasks = [];
      for (const url of selected) {
        if (!this.urls.includes(url)) {
          if (this.urls.length >= MAX_RELAY_CONNECTIONS) break;
          this.urls.push(url);
        }
        if (!this.sockets.has(url)) tasks.push(this.connect(url).catch(() => null));
      }
      const results = await Promise.allSettled(tasks);
      const connected = selected.filter(url => this.sockets.get(url)?.readyState === WebSocket.OPEN).length;
      this.onStatus({ state: "PEER_RELAY_HINTS_APPLIED", peerId, connectedPeerRelays: connected, requestedPeerRelays: selected.length });
      return connected;
    }

    ensureMaintenance() {
      if (!this.heartbeat) this.heartbeat = setInterval(() => this.publishPresence().catch(() => {}), 20000);
      if (!this.pruneTimer) this.pruneTimer = setInterval(() => this.prunePeers(), 20000);
    }

    async createEvent(content, tags) {
      const created_at = Math.floor(Date.now() / 1000);
      const event = {
        pubkey: this.nostrPublicKey,
        created_at,
        kind: 20000,
        tags: [["t", TOPIC], ...tags],
        content
      };
      const id = hex(await digest(encoder.encode(JSON.stringify([0, event.pubkey, created_at, event.kind, event.tags, content]))));
      const signature = this.curves.schnorr.sign(unhex(id), this.secretKey);
      return { ...event, id, sig: hex(signature) };
    }

    async publish(event) {
      const open = [...this.sockets.entries()].filter(([, socket]) => socket.readyState === WebSocket.OPEN);
      if (!open.length) return 0;
      return new Promise(resolve => {
        const accepted = new Set();
        const pending = { accepted, expected: open.length, resolve, timer: null };
        pending.timer = setTimeout(() => {
          this.pending.delete(event.id);
          resolve(accepted.size);
        }, 2500);
        this.pending.set(event.id, pending);
        for (const [, socket] of open) {
          try { socket.send(JSON.stringify(["EVENT", event])); }
          catch (_) { pending.expected--; }
        }
        if (pending.expected <= 0) {
          clearTimeout(pending.timer);
          this.pending.delete(event.id);
          resolve(0);
        }
      });
    }

    async receiveRelay(url, raw) {
      if (typeof raw !== "string" || raw.length > MAX_EVENT_BYTES * 2) return;
      let message;
      try { message = JSON.parse(raw); } catch (_) { return; }
      if (!Array.isArray(message) || !message.length) return;
      if (message[0] === "OK" && typeof message[1] === "string") {
        const pending = this.pending.get(message[1]);
        if (pending) {
          if (message[2] === true) pending.accepted.add(url);
          if (pending.accepted.size >= 2 || pending.accepted.size === pending.expected) {
            clearTimeout(pending.timer);
            this.pending.delete(message[1]);
            pending.resolve(pending.accepted.size);
          }
        }
        return;
      }
      if (message[0] !== "EVENT" || message.length !== 3 || !message[2] || typeof message[2] !== "object") return;
      const event = message[2];
      if (event.kind !== 20000 || typeof event.id !== "string" || typeof event.pubkey !== "string" ||
          typeof event.content !== "string" || !Array.isArray(event.tags) ||
          encoder.encode(event.content).length > MAX_EVENT_BYTES || this.seen.has(event.id)) return;
      const serialized = JSON.stringify([0, event.pubkey, event.created_at, event.kind, event.tags, event.content]);
      const expectedId = hex(await digest(encoder.encode(serialized)));
      if (expectedId !== event.id || !this.curves.schnorr.verify(unhex(event.sig), unhex(event.id), unhex(event.pubkey))) return;
      if (!event.tags.some(tag => Array.isArray(tag) && tag[0] === "t" && tag[1] === TOPIC)) return;
      this.seen.add(event.id);
      if (this.seen.size > 4096) this.seen.delete(this.seen.values().next().value);
      let payload;
      try { payload = JSON.parse(event.content); } catch (_) { return; }
      if (payload?.type === "presence") {
        if (payload.peerId === this.peerId || typeof payload.peerId !== "string" ||
            typeof payload.identityPublicKey !== "string" || typeof payload.ecdhPublicKey !== "string" ||
            !Number.isSafeInteger(payload.expiresAt) || payload.expiresAt <= Date.now() ||
            payload.expiresAt > Date.now() + 90000 || !payload.binding || !payload.signature) return;
        if (b64(await digest(unb64(payload.identityPublicKey))) !== payload.peerId) return;
        if (payload.binding.peerId !== payload.peerId ||
            payload.binding.identityPublicKey !== payload.identityPublicKey ||
            payload.binding.ecdhPublicKey !== payload.ecdhPublicKey ||
            !Array.isArray(payload.binding.relayUrls) || payload.binding.relayUrls.length > MAX_PEER_RELAY_HINTS ||
            !payload.binding.relayUrls.every(validRelay) ||
            payload.binding.nostrPublicKey !== event.pubkey ||
            payload.binding.expiresAt !== payload.expiresAt) return;
        try {
          const identityKey = await crypto.subtle.importKey("raw", unb64(payload.identityPublicKey), { name: "Ed25519" }, false, ["verify"]);
          if (!await crypto.subtle.verify("Ed25519", identityKey, unb64(payload.signature), encoder.encode(JSON.stringify(payload.binding)))) return;
          unhex(payload.ecdhPublicKey);
        } catch (_) { return; }
        const existing = this.peers.get(payload.peerId);
        const first = !existing;
        this.peers.set(payload.peerId, {
          nostrPublicKey: event.pubkey,
          ecdhPublicKey: payload.ecdhPublicKey,
          identityPublicKey: payload.identityPublicKey,
          relays: payload.binding.relayUrls,
          expiresAt: payload.expiresAt
        });
        this.connectPeerRelays(payload.peerId, payload.binding.relayUrls).catch(() => {});
        if (first) this.onPeer(payload.peerId);
        return;
      }
      if (payload?.type !== "signal" || payload.to !== this.peerId || typeof payload.from !== "string" ||
          !Number.isSafeInteger(payload.expiresAt) || payload.expiresAt <= Date.now() ||
          !payload.iv || !payload.ciphertext) return;
      const binding = payload.binding;
      if (!binding || !payload.bindingSignature || binding.peerId !== payload.from ||
          !Array.isArray(binding.relayUrls) || binding.relayUrls.length > MAX_PEER_RELAY_HINTS ||
          !binding.relayUrls.every(validRelay) ||
          binding.nostrPublicKey !== event.pubkey || binding.expiresAt <= Date.now() ||
          binding.expiresAt > Date.now() + 90000 ||
          b64(await digest(unb64(binding.identityPublicKey))) !== payload.from) return;
      try {
        const identityKey = await crypto.subtle.importKey("raw", unb64(binding.identityPublicKey), { name: "Ed25519" }, false, ["verify"]);
        if (!await crypto.subtle.verify("Ed25519", identityKey, unb64(payload.bindingSignature), encoder.encode(JSON.stringify(binding)))) return;
        const remote = {
          nostrPublicKey: binding.nostrPublicKey,
          ecdhPublicKey: binding.ecdhPublicKey,
          identityPublicKey: binding.identityPublicKey,
          relays: binding.relayUrls,
          expiresAt: binding.expiresAt
        };
        this.peers.set(payload.from, remote);
        this.connectPeerRelays(payload.from, binding.relayUrls).catch(() => {});
        const plaintext = await this.decrypt(remote.ecdhPublicKey, payload.iv, payload.ciphertext);
        const signal = JSON.parse(new TextDecoder().decode(plaintext));
        await this.onSignal(payload.from, signal, event.id);
      } catch (_) {
        this.onStatus({ state: "NOSTR_SIGNAL_DECRYPT_FAILED", peerId: payload.from });
      }
    }

    async sharedKey(remotePublicKey) {
      const shared = this.curves.secp256k1.getSharedSecret(this.ecdhSecretKey, unhex(remotePublicKey), true);
      const keyBytes = await digest(shared.slice(1));
      return crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    }

    async encrypt(remotePublicKey, value) {
      const key = await this.sharedKey(remotePublicKey);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode(JSON.stringify(value)));
      return { iv: b64(iv), ciphertext: b64(ciphertext) };
    }

    async decrypt(remotePublicKey, iv, ciphertext) {
      const key = await this.sharedKey(remotePublicKey);
      return crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv) }, key, unb64(ciphertext));
    }

    async publishPresence() {
      if (this.closed || !this.relayCount) return 0;
      const expiresAt = Date.now() + 60000;
      const binding = {
        peerId: this.peerId,
        identityPublicKey: this.identityPublicKey,
        ecdhPublicKey: this.ecdhPublicKey,
        nostrPublicKey: this.nostrPublicKey,
        relayUrls: this.urls.slice(0, MAX_PEER_RELAY_HINTS),
        expiresAt
      };
      const signature = b64(await crypto.subtle.sign("Ed25519", this.identityPrivateKey, encoder.encode(JSON.stringify(binding))));
      const content = JSON.stringify({ type: "presence", peerId: this.peerId, identityPublicKey: this.identityPublicKey, ecdhPublicKey: this.ecdhPublicKey, expiresAt, binding, signature });
      return this.publish(await this.createEvent(content, [["t", "iao-presence-v1"]]));
    }

    async sendSignal(peerId, payload) {
      const remote = this.peers.get(peerId);
      if (!remote || remote.expiresAt <= Date.now()) throw new Error("NOSTR_REMOTE_PEER_NOT_DISCOVERED");
      await this.connectPeerRelays(peerId, remote.relays || []);
      const encrypted = await this.encrypt(remote.ecdhPublicKey, payload);
      const binding = {
        peerId: this.peerId,
        identityPublicKey: this.identityPublicKey,
        ecdhPublicKey: this.ecdhPublicKey,
        nostrPublicKey: this.nostrPublicKey,
        relayUrls: this.urls.slice(0, MAX_PEER_RELAY_HINTS),
        expiresAt: Date.now() + 60000
      };
      const bindingSignature = b64(await crypto.subtle.sign("Ed25519", this.identityPrivateKey, encoder.encode(JSON.stringify(binding))));
      const content = JSON.stringify({
        type: "signal",
        from: this.peerId,
        to: peerId,
        iv: encrypted.iv,
        ciphertext: encrypted.ciphertext,
        expiresAt: Date.now() + 30000,
        binding,
        bindingSignature
      });
      const event = await this.createEvent(content, [
        ["t", "iao-signal-v1"],
        ["p", remote.nostrPublicKey],
        ["d", peerId]
      ]);
      const accepted = await this.publish(event);
      if (!accepted) throw new Error("NOSTR_SIGNAL_NOT_ACCEPTED_BY_ANY_RELAY");
      return accepted;
    }

    prunePeers() {
      const now = Date.now();
      for (const [peerId, peer] of this.peers) {
        if (peer.expiresAt <= now) this.peers.delete(peerId);
      }
    }

    close() {
      this.closed = true;
      if (this.heartbeat) clearInterval(this.heartbeat);
      if (this.pruneTimer) clearInterval(this.pruneTimer);
      for (const timer of this.timers) clearTimeout(timer);
      this.timers.clear();
      for (const pending of this.pending.values()) {
        clearTimeout(pending.timer);
        pending.resolve(pending.accepted.size);
      }
      this.pending.clear();
      for (const socket of this.sockets.values()) {
        try { socket.send(JSON.stringify(["CLOSE", this.subscriptionId])); } catch (_) {}
        try { socket.close(); } catch (_) {}
      }
      this.sockets.clear();
    }
  }

  window.IAOGPTNostrSignalMesh = NostrSignalMesh;
})();