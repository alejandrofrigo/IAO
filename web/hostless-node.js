/* Hostless browser participant: durable local outbox + same-origin tab gossip.
 * This is an opportunistic client node, not an always-on compute provider.
 */
(() => {
  "use strict";
  const DB_NAME = "iaogpt-hostless-v1";
  const STORE = "outbox";
  const CHANNEL = "iaogpt-hostless-gossip-v1";
  const MAX_ITEMS = 256;
  const MAX_BYTES = 256 * 1024;
  const statusEl = document.querySelector("#hostless-status");
  const countEl = document.querySelector("#hostless-count");
  const addBtn = document.querySelector("#hostless-add");
  const inputEl = document.querySelector("#hostless-input");
  if (!statusEl || !countEl || !addBtn || !inputEl) return;

  let db;
  let channel;
  const nodeId = (() => {
    const key = "iaogpt-hostless-node-id";
    let value = localStorage.getItem(key);
    if (!value) {
      value = crypto.randomUUID ? crypto.randomUUID() :
        Array.from(crypto.getRandomValues(new Uint8Array(16)), x => x.toString(16).padStart(2, "0")).join("");
      localStorage.setItem(key, value);
    }
    return value;
  })();

  function openDb() {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, 1);
      request.onupgradeneeded = () => {
        const database = request.result;
        if (!database.objectStoreNames.contains(STORE)) {
          const store = database.createObjectStore(STORE, { keyPath: "id" });
          store.createIndex("createdAt", "createdAt");
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error || new Error("INDEXEDDB_OPEN_FAILED"));
    });
  }

  function transact(mode, action) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, mode);
      const store = tx.objectStore(STORE);
      let result;
      try { result = action(store); } catch (error) { reject(error); return; }
      tx.oncomplete = () => resolve(result && result.result !== undefined ? result.result : result);
      tx.onerror = () => reject(tx.error || new Error("INDEXEDDB_TRANSACTION_FAILED"));
      tx.onabort = () => reject(tx.error || new Error("INDEXEDDB_TRANSACTION_ABORTED"));
    });
  }

  async function listItems() {
    return transact("readonly", store => store.getAll());
  }

  async function refresh() {
    const items = await listItems();
    countEl.textContent = String(items.length);
    statusEl.textContent = "Nodo local activo · IndexedDB persistente · " +
      (navigator.onLine ? "conectividad disponible" : "sin conexión");
  }

  async function enqueue(text) {
    const bytes = new TextEncoder().encode(text).length;
    if (bytes > MAX_BYTES) throw new Error("LOCAL_ITEM_TOO_LARGE");
    const items = await listItems();
    if (items.length >= MAX_ITEMS) throw new Error("LOCAL_QUEUE_FULL");
    const item = {
      id: crypto.randomUUID ? crypto.randomUUID() : nodeId + "-" + Date.now(),
      nodeId,
      createdAt: Date.now(),
      payload: text,
      state: "STORED_LOCAL_ONLY"
    };
    await transact("readwrite", store => store.put(item));
    if (channel) channel.postMessage({ type: "IAO_LOCAL_ITEM_ANNOUNCED", item });
    return item;
  }

  async function onGossip(event) {
    const message = event.data;
    if (!message || message.type !== "IAO_LOCAL_ITEM_ANNOUNCED" ||
        !message.item || message.item.nodeId === nodeId ||
        typeof message.item.id !== "string" ||
        typeof message.item.payload !== "string") return;
    const items = await listItems();
    if (items.some(item => item.id === message.item.id) || items.length >= MAX_ITEMS) return;
    const bytes = new TextEncoder().encode(message.item.payload).length;
    if (bytes > MAX_BYTES) return;
    await transact("readwrite", store => store.put({
      id: message.item.id,
      nodeId: message.item.nodeId,
      createdAt: message.item.createdAt,
      payload: message.item.payload,
      state: "RECEIVED_FROM_LOCAL_TAB"
    }));
    await refresh();
  }

  addBtn.addEventListener("click", async () => {
    const value = inputEl.value.trim();
    if (!value) return;
    addBtn.disabled = true;
    try {
      await enqueue(value);
      inputEl.value = "";
      await refresh();
    } catch (error) {
      statusEl.textContent = "No se pudo guardar localmente: " + error.message;
    } finally {
      addBtn.disabled = false;
    }
  });

  window.addEventListener("online", refresh);
  window.addEventListener("offline", refresh);
  openDb().then(async database => {
    db = database;
    if ("BroadcastChannel" in window) {
      channel = new BroadcastChannel(CHANNEL);
      channel.addEventListener("message", event => onGossip(event).catch(() => {}));
    }
    if ("serviceWorker" in navigator && window.isSecureContext) {
      navigator.serviceWorker.register("./iao-sw.js").catch(() => {});
    }
    await refresh();
    window.IAOGPTHostlessNodeCapabilities = {
      nodeId, indexedDb: true, broadcastChannel: Boolean(channel),
      webRtcAvailable: "RTCPeerConnection" in window
    };
    window.dispatchEvent(new CustomEvent("iaogpt-hostless-ready", {
      detail: window.IAOGPTHostlessNodeCapabilities
    }));
  }).catch(error => {
    statusEl.textContent = "Modo local no disponible: " + error.message;
    addBtn.disabled = true;
  });
})();
