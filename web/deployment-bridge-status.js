/* Honest status bridge between the deployed static UI and existing browser modules.
 * It reports local capabilities only; it never invents remote peers or durable replicas.
 */
(() => {
  "use strict";
  const set = (id, value) => {
    const node = document.getElementById(id);
    if (node) node.textContent = value;
  };
  const localStatus = document.getElementById("hostless-status");
  const localCount = document.getElementById("hostless-count");
  set("bridge-local", localStatus ? localStatus.textContent : "Módulo local no disponible.");
  set("bridge-tabs", "Pendiente de confirmar BroadcastChannel.");
  set("bridge-webrtc", "API no comprobada.");
  set("bridge-p2p", window.IAOGPTHostlessFederation
    ? "Módulo cargado; transporte no iniciado (requiere configuración y consentimiento)."
    : "Módulo no disponible.");
  set("bridge-replicas", window.IAOGPTReplicatedStore
    ? "Motor local cargado; sin adaptadores remotos ni recibos verificados."
    : "Motor de replicación no disponible.");
  const apiStatus = window.IAO_BACKEND_STATUS || "BACKEND_NOT_CONFIGURED";
  set("bridge-api", window.IAO_API_BASE
    ? "Origen configurado; disponibilidad operativa no verificada desde esta página."
    : "No conectado (" + apiStatus + ").");
  const applyLocalCapabilities = detail => {
    set("bridge-local", localStatus
      ? localStatus.textContent + (localCount ? " · elementos locales: " + localCount.textContent : "")
      : "Almacenamiento local inicializado.");
    set("bridge-tabs", detail.broadcastChannel
      ? "Disponible en pestañas del mismo origen; no es transporte entre dispositivos."
      : "No disponible en este navegador.");
    set("bridge-webrtc", detail.webRtcAvailable
      ? "Compatible; no hay conexión remota acreditada."
      : "No compatible en este navegador.");
  };
  if (window.IAOGPTHostlessNodeCapabilities) {
    applyLocalCapabilities(window.IAOGPTHostlessNodeCapabilities);
  } else {
    window.addEventListener("iaogpt-hostless-ready", event => {
      applyLocalCapabilities(event.detail || {});
    }, { once: true });
  }
  if (localStatus && "MutationObserver" in window) {
    new MutationObserver(() => {
      set("bridge-local", localStatus.textContent +
        (localCount ? " · elementos locales: " + localCount.textContent : ""));
    }).observe(localStatus, { childList: true, characterData: true, subtree: true });
  }
  if (localCount && "MutationObserver" in window) {
    new MutationObserver(() => {
      if (localStatus) set("bridge-local", localStatus.textContent +
        " · elementos locales: " + localCount.textContent);
    }).observe(localCount, { childList: true, characterData: true, subtree: true });
  }
})();
