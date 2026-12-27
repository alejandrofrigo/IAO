const DB_NAME = "iaogpt-federation-invitation-v1";
const STORE = "identity";
const encoder = new TextEncoder();
const statusEl = document.querySelector("#status");
const acceptButton = document.querySelector("#accept");
const declineButton = document.querySelector("#decline");
const continueChat = document.querySelector("#continue-chat");
const canonical = value => {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object") return "{" + Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + canonical(value[key])).join(",") + "}";
  return JSON.stringify(value);
};
const b64url = bytes => {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
};
function openDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(STORE)) request.result.createObjectStore(STORE);
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}
async function readRecord(key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, "readonly");
    const request = tx.objectStore(STORE).get(key);
    request.onsuccess = () => resolve(request.result || null);
    request.onerror = () => reject(request.error);
    tx.oncomplete = () => db.close();
  });
}
async function writeRecord(key, value) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    tx.objectStore(STORE).put(value, key);
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
    tx.onabort = () => { db.close(); reject(tx.error); };
  });
}
async function invite() {
  if (!window.isSecureContext || !crypto?.subtle || !indexedDB) throw new Error("SECURE_CONTEXT_CRYPTO_OR_INDEXEDDB_REQUIRED");
  let identity = await readRecord("ed25519");
  if (!identity) {
    const pair = await crypto.subtle.generateKey({name:"Ed25519"}, false, ["sign","verify"]);
    const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
    const peerId = b64url(await crypto.subtle.digest("SHA-256", publicKey));
    identity = {privateKey:pair.privateKey, publicKey:pair.publicKey, publicKeyB64:b64url(publicKey), peerId, createdAt:Date.now()};
    await writeRecord("ed25519", identity);
  }
  const body = {
    schema:"IAOGPT_FEDERATION_LOCAL_CONSENT_V1",
    subjectPeerId:identity.peerId,
    protocol:"iaogpt-federation-v1",
    membershipScope:"BASIC",
    capabilities:["federation.message"],
    deniedCapabilities:["remote.task.execute","storage.contribute","relay.host","federated.memory.sync","device.control","private.data.read"],
    issuedAt:Date.now(),
    expiresAt:Date.now()+31536000000,
    consent:"EXPLICIT_LOCAL_ACCEPTANCE"
  };
  const signature = b64url(await crypto.subtle.sign("Ed25519", identity.privateKey, encoder.encode(canonical(body))));
  const record = {body, signature, publicKey:identity.publicKeyB64, storedAt:Date.now()};
  await writeRecord("basic-consent", record);
  await writeRecord("invitation-state", {status:"CONSENT_SIGNED_CANDIDATE", peerId:identity.peerId, acceptedAt:Date.now()});
  return record;
}
acceptButton.addEventListener("click", async () => {
  acceptButton.disabled = true;
  declineButton.disabled = true;
  statusEl.textContent = "Generando identidad y firmando tu autorización local…";
  try {
    const record = await invite();
    statusEl.textContent = "AUTORIZACIÓN LOCAL FIRMADA.\nPeer candidato: " + record.body.subjectPeerId +
      "\nAlcance: BASIC / federation.message\nMembresía federativa: PENDIENTE DE HANDSHAKE BILATERAL\nLa clave privada permanece en IndexedDB y no se exporta.";
    acceptButton.textContent = "Autorización guardada";
    if (continueChat) continueChat.hidden = false;
  } catch (error) {
    statusEl.textContent = "No se pudo registrar la invitación: " + (error?.message || String(error));
    acceptButton.disabled = false;
    declineButton.disabled = false;
  }
});
declineButton.addEventListener("click", async () => {
  await writeRecord("invitation-state", {status:"DECLINED", declinedAt:Date.now()});
  statusEl.textContent = "Invitación rechazada. No se creó una identidad ni se concedieron permisos.";
  acceptButton.disabled = true;
  declineButton.disabled = true;
});
(async () => {
  try {
    const state = await readRecord("invitation-state");
    if (state?.status === "CONSENT_SIGNED_CANDIDATE") {
      statusEl.textContent = "Ya existe una autorización BASIC en este navegador. Peer candidato: " + state.peerId +
        "\nMembresía federativa: pendiente de handshake bilateral.";
      acceptButton.textContent = "Autorización ya guardada";
      acceptButton.disabled = true;
    } else if (state?.status === "DECLINED") {
      statusEl.textContent = "Esta invitación fue rechazada previamente en este navegador.";
      acceptButton.disabled = true;
      declineButton.disabled = true;
    }
  } catch (error) {
    statusEl.textContent = "Estado local no disponible: " + (error?.message || String(error));
  }
})();
