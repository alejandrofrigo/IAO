const CHAT_URL = "https://alejandrofrigo.github.io/IAO/local-chat.html";
const INVITATION_URL = "https://alejandrofrigo.github.io/IAO/federation-invitation.html";

function addDistributionControl() {
  const actions = document.querySelector(".top-actions");
  if (!actions || document.querySelector("#iao-share-invitation")) return;
  const button = document.createElement("button");
  button.id = "iao-share-invitation";
  button.type = "button";
  button.textContent = "Difundir invitación";
  button.style.cssText = "border:1px solid #4b6654;background:#24382b;color:#e4f3e8;padding:8px 11px;border-radius:8px;font:13px system-ui;cursor:pointer";
  button.setAttribute("aria-label", "Compartir públicamente el chat nuevo de IAOGPT");
  const status = document.createElement("span");
  status.id = "iao-share-status";
  status.setAttribute("role", "status");
  status.setAttribute("aria-live", "polite");
  status.style.cssText = "position:absolute;right:16px;top:58px;z-index:4;color:#cfe8d5;font:12px system-ui";
  button.addEventListener("click", async () => {
    const payload = {
      title: "IAOGPT · Chat y federación abierta",
      text: "Conoce el chat nuevo de IAOGPT y solicita unirte voluntariamente a su federación.",
      url: CHAT_URL
    };
    try {
      if (navigator.share) {
        await navigator.share(payload);
        status.textContent = "Invitación compartida desde este dispositivo.";
      } else if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(CHAT_URL);
        status.textContent = "Enlace público del chat copiado.";
      } else {
        window.prompt("Copia y comparte este enlace público:", CHAT_URL);
        status.textContent = "Enlace listo para compartir.";
      }
    } catch (error) {
      if (error?.name !== "AbortError") {
        status.textContent = "No se pudo compartir automáticamente. Enlace: " + CHAT_URL;
      }
    }
    window.setTimeout(() => { status.textContent = ""; }, 7000);
  });
  actions.append(button);
  document.querySelector(".main")?.append(status);
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", addDistributionControl, { once: true });
} else {
  addDistributionControl();
}

export { CHAT_URL, INVITATION_URL };
