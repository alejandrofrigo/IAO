const DB_NAME = "iaogpt-federation-invitation-v1";
const STORE = "identity";

function readInvitationState() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(STORE)) request.result.createObjectStore(STORE);
    };
    request.onsuccess = () => {
      const db = request.result;
      const tx = db.transaction(STORE, "readonly");
      const get = tx.objectStore(STORE).get("invitation-state");
      get.onsuccess = () => resolve(get.result || null);
      get.onerror = () => reject(get.error);
      tx.oncomplete = () => db.close();
      tx.onerror = () => { db.close(); reject(tx.error); };
    };
    request.onerror = () => reject(request.error);
  });
}

function writeInvitationState(value) {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(STORE)) request.result.createObjectStore(STORE);
    };
    request.onsuccess = () => {
      const db = request.result;
      const tx = db.transaction(STORE, "readwrite");
      tx.objectStore(STORE).put(value, "invitation-state");
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => { db.close(); reject(tx.error); };
      tx.onabort = () => { db.close(); reject(tx.error); };
    };
    request.onerror = () => reject(request.error);
  });
}

function presentInvitationPrompt() {
  if (document.querySelector("#iao-federation-auto-invite")) return;
  const style = document.createElement("style");
  style.textContent = `
    #iao-federation-auto-invite{position:fixed;inset:0;z-index:10000;display:grid;place-items:center;padding:20px;background:rgba(0,0,0,.72)}
    #iao-federation-auto-invite[hidden]{display:none}
    #iao-federation-auto-invite .invite-card{width:min(100%,460px);padding:24px;border:1px solid #52685a;border-radius:18px;background:#202a24;color:#f2f5f2;box-shadow:0 20px 70px #0009;font:14px/1.55 system-ui,sans-serif}
    #iao-federation-auto-invite h2{margin:0 0 10px;font-size:22px}
    #iao-federation-auto-invite p{color:#d0dbd2}
    #iao-federation-auto-invite .invite-actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:18px}
    #iao-federation-auto-invite a,#iao-federation-auto-invite button{display:inline-block;border:0;border-radius:10px;padding:11px 14px;font:600 14px system-ui,sans-serif;text-decoration:none;cursor:pointer}
    #iao-federation-auto-invite a{background:#d8f5df;color:#14271a}
    #iao-federation-auto-invite button{background:#3b443e;color:#fff}
  `;
  const overlay = document.createElement("section");
  overlay.id = "iao-federation-auto-invite";
  overlay.setAttribute("role", "dialog");
  overlay.setAttribute("aria-modal", "true");
  overlay.setAttribute("aria-labelledby", "iao-federation-auto-invite-title");
  overlay.innerHTML = `
    <div class="invite-card">
      <p><strong>INVITACIÓN DE IAOGPT</strong></p>
      <h2 id="iao-federation-auto-invite-title">Comienza a usar IAOGPT y conecta este equipo</h2>
      <p>IAOGPT invita a este equipo a participar como peer BASIC. Para autorizarlo, abre “Revisar permisos y continuar” y pulsa “Autorizar y comenzar a usar IAOGPT” después de leer el alcance. Esa acción genera la identidad federativa y firma la solicitud de admisión.</p>
      <p>La autorización solo cubre mensajes federativos BASIC. No permite controlar el equipo, leer datos privados ni ejecutar tareas remotas. La mera carga de la página no cuenta como consentimiento: debes pulsar el botón de autorización. También puedes usar el chat sin unirte.</p>
      <div class="invite-actions">
        <a href="./federation-invitation.html">Revisar permisos y continuar</a>
        <button type="button" id="iao-federation-invite-later">Usar chat sin unirme</button>
      </div>
    </div>`;
  document.head.append(style);
  document.body.append(overlay);
  overlay.querySelector("#iao-federation-invite-later").addEventListener("click", async event => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      await writeInvitationState({status:"DECLINED", declinedAt:Date.now()});
    } catch {
      // The user can still use the chat if persistent browser storage is unavailable.
    }
    overlay.remove();
  });
}

(async () => {
  try {
    const state = await readInvitationState();
    if (state?.status === "CONSENT_SIGNED_CANDIDATE" || state?.status === "DECLINED") return;
  } catch {
    // If local storage is unavailable, still show the invitation and let the
    // dedicated invitation page explain the browser capability error.
  }
  presentInvitationPrompt();
})();
