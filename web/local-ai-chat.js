const MODEL_ID = "onnx-community/Qwen2.5-0.5B-Instruct";
const SYSTEM_PROMPT = "Eres IAOGPT, un asistente útil que responde en español salvo que el usuario pida otro idioma. Sé claro, honesto y práctico. No afirmes que tienes acceso a Internet, herramientas, cuentas, archivos o sistemas externos si no los has usado. Distingue hechos de incertidumbre. No inventes resultados ni acciones.";
const statusEl = document.querySelector("#status");
const activateButton = document.querySelector("#activate");
const clearButton = document.querySelector("#clear");
const form = document.querySelector("#composer");
const promptEl = document.querySelector("#prompt");
const sendButton = document.querySelector("#send");
const messagesEl = document.querySelector("#messages");
const welcomeEl = document.querySelector("#welcome");

let generator = null;
let transformersRuntime = null;
let busy = false;
let history = [];

function setStatus(message) {
  statusEl.textContent = message;
}

function addMessage(role, content) {
  const item = document.createElement("div");
  item.className = "message " + role;
  item.textContent = content;
  messagesEl.append(item);
  if (role === "user" && welcomeEl) welcomeEl.hidden = true;
  item.scrollIntoView({ block: "end", behavior: "smooth" });
}

function progressText(info) {
  if (!info || typeof info !== "object") return "Descargando y preparando el modelo…";
  const name = info.file || info.name || info.status || "modelo";
  if (Number.isFinite(info.progress)) {
    return "Preparando " + name + " · " + Math.round(info.progress) + "%";
  }
  return "Preparando " + String(name) + "…";
}

async function getTransformersRuntime() {
  if (!transformersRuntime) {
    setStatus("Cargando el motor de IA local…");
    transformersRuntime = await import(
      "https://cdn.jsdelivr.net/npm/@huggingface/transformers@3.8.1"
    );
  }
  return transformersRuntime;
}

async function createGenerator(device) {
  const { env, pipeline } = await getTransformersRuntime();
  env.allowRemoteModels = true;
  return pipeline("text-generation", MODEL_ID, {
    device,
    dtype: "q4",
    progress_callback: info => setStatus(progressText(info))
  });
}

async function loadModel() {
  if (generator) return generator;
  activateButton.disabled = true;
  try {
    await getTransformersRuntime();
    if (navigator.gpu) {
      setStatus("Inicializando modelo local con aceleración WebGPU…");
      try {
        generator = await createGenerator("webgpu");
      } catch (gpuError) {
        setStatus("WebGPU no pudo inicializarse; probando CPU/WASM…");
        generator = await createGenerator("wasm");
      }
    } else {
      setStatus("Este navegador no anuncia WebGPU; cargando el modelo en CPU/WASM…");
      generator = await createGenerator("wasm");
    }
    setStatus("IA local lista. El modelo se ejecuta en este dispositivo.");
    promptEl.disabled = false;
    sendButton.disabled = false;
    clearButton.disabled = false;
    promptEl.focus();
    return generator;
  } catch (error) {
    generator = null;
    const message = error && error.message ? error.message : String(error);
    setStatus("No se pudo cargar el modelo local: " + message);
    throw error;
  } finally {
    activateButton.disabled = Boolean(generator);
  }
}

async function generateReply() {
  if (!generator || busy) return;
  busy = true;
  sendButton.disabled = true;
  promptEl.disabled = true;
  const messages = [
    { role: "system", content: SYSTEM_PROMPT },
    ...history.slice(-10)
  ];
  try {
    setStatus("IAOGPT está generando una respuesta en este dispositivo…");
    const result = await generator(messages, {
      max_new_tokens: 256,
      do_sample: true,
      temperature: 0.7,
      top_p: 0.9,
      repetition_penalty: 1.08
    });
    const generated = result && result[0] ? result[0].generated_text : null;
    let answer = "";
    if (typeof generated === "string") {
      answer = generated;
    } else if (Array.isArray(generated)) {
      const assistantMessage = [...generated].reverse().find(
        item => item && item.role === "assistant" && typeof item.content === "string"
      );
      answer = assistantMessage ? assistantMessage.content : "";
    }
    answer = String(answer || "").trim();
    if (!answer) throw new Error("EMPTY_MODEL_RESPONSE");
    history.push({ role: "assistant", content: answer });
    addMessage("assistant", answer);
    setStatus("Respuesta generada localmente · no se envió a un servidor de IA.");
  } catch (error) {
    const message = error && error.message ? error.message : String(error);
    addMessage("system", "No se pudo generar la respuesta: " + message);
    setStatus("Error de inferencia local.");
  } finally {
    busy = false;
    sendButton.disabled = false;
    promptEl.disabled = false;
    promptEl.focus();
  }
}

activateButton.addEventListener("click", () => {
  loadModel().catch(() => {});
});

form.addEventListener("submit", async event => {
  event.preventDefault();
  const content = promptEl.value.trim();
  if (!content || !generator || busy) return;
  promptEl.value = "";
  history.push({ role: "user", content });
  addMessage("user", content);
  await generateReply();
});

promptEl.addEventListener("keydown", event => {
  if (event.key === "Enter" && !event.shiftKey) {
    event.preventDefault();
    form.requestSubmit();
  }
});

clearButton.addEventListener("click", () => {
  if (busy) return;
  history = [];
  messagesEl.replaceChildren();
  if (welcomeEl) welcomeEl.hidden = false;
  addMessage("system", "Conversación limpiada. El modelo sigue cargado en memoria.");
  setStatus("IA local lista.");
});

window.addEventListener("error", event => {
  if (event.message) setStatus("Error del navegador: " + event.message);
});
