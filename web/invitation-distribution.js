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
  button.setAttribute("aria-label", "Compartir la invitación pública de IAOGPT");
  const status = document.createElement("span");
  status.id = "iao-share-status";
  status.setAttribute("role", "status");
  status.setAttribute("aria-live", "polite");
  status.style.cssText = "position:absolute;right:16px;top:58px;z-index:4;color:#cfe8d5;font:12px system-ui";
  button.addEventListener("click", async () => {
    const payload = {
      title: "IAOGPT · Chat GPT",
      text: "Abre el chat de IAOGPT. Al elegir «Nuevo chat», puedes autorizar a este equipo a solicitar participación BASIC en la federación.",
      url: CHAT_URL
    };
    try {
      if (navigator.share) {
        await navigator.share(payload);
        status.textContent = "Invitación compartida desde este dispositivo.";
      } else if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(CHAT_URL);
        status.textContent = "Enlace de invitación de IAOGPT copiado.";
      } else {
        window.prompt("Copia y comparte el chat público de IAOGPT:", CHAT_URL);
        status.textContent = "Enlace listo para compartir.";
      }
    } catch (error) {
      if (error?.name !== "AbortError") {
        status.textContent = "No se pudo compartir automáticamente. Invitación: " + INVITATION_URL;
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
