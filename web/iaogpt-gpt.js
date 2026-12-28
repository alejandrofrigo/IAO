const MODEL="onnx-community/Qwen2.5-0.5B-Instruct",SYSTEM="Eres IAOGPT, un asistente útil. Responde en español salvo que se solicite otro idioma. Sé claro, honesto y práctico. No inventes capacidades, acciones ni fuentes.";
const $=s=>document.querySelector(s),retryModel=$("#retry-model"),prompt=$("#prompt"),messagesEl=$("#messages"),welcome=$("#welcome"),status=$("#status"),send=$("#send"),historyEl=$("#history"),sidebar=$("#sidebar"),backdrop=$("#backdrop");
const CHAT_KEY="iaogpt-gpt-conversations-v1";let model=null,modelLoading=false,busy=false,turns=[],chats=[],active=null;
let automaticAdmissionNode=null,admissionRetryTimer=null,admissionRetryAttempt=0;
const id=()=>Date.now().toString(36)+Math.random().toString(36).slice(2,7);
function save(){if(!turns.length)return;let c=chats.find(x=>x.id===active);if(!c)c={id:active=id(),title:"Nueva conversación",messages:[]};c.messages=turns.slice();c.title=turns.find(x=>x.role==="user")?.content.slice(0,48)||"Nueva conversación";chats=[c,...chats.filter(x=>x.id!==c.id)].slice(0,50);try{localStorage.setItem(CHAT_KEY,JSON.stringify(chats))}catch{status.textContent="No se pudo guardar el historial en este navegador."}renderHistory()}
function renderHistory(){historyEl.replaceChildren();if(!chats.length){const empty=document.createElement("p");empty.className="history-empty";empty.textContent="Tus conversaciones aparecerán aquí.";historyEl.append(empty);return}for(const c of chats){const b=document.createElement("button");b.type="button";b.textContent=c.title;b.className=c.id===active?"active":"";b.onclick=()=>{active=c.id;turns=c.messages.slice();renderMessages();renderHistory();closeMenu()};historyEl.append(b)}}
function add(role,text){const e=document.createElement("div");e.className="message "+role;e.textContent=text;messagesEl.append(e);e.scrollIntoView({block:"end",behavior:"smooth"})}
function renderMessages(){messagesEl.replaceChildren();welcome.hidden=turns.length>0;for(const t of turns)add(t.role,t.content)}
function closeMenu({restoreFocus=false}={}){sidebar.classList.remove("open");backdrop.classList.remove("visible");$("#menu").setAttribute("aria-expanded","false");if(restoreFocus)$("#menu").focus()}
function admissionStatus(event){
  if(!event||typeof event.state!=="string")return;
  if(event.state==="ADMITTED_SCOPED")status.textContent="Peer de navegador admitido con consentimiento bilateral firmado: "+event.peerId+" · BASIC.";
  else if(event.state==="NATIVE_BROWSER_SESSION_ADMITTED")status.textContent="Peer de sesión admitido por nodo nativo IAOGPT: "+event.nativePeerId+" · BASIC · registro nativo persistido y recibo durable verificado. El navegador no es un nodo 24/7.";
  else if(event.state==="NATIVE_ENDPOINTS_UNAVAILABLE")status.textContent="No se pudo alcanzar ningún endpoint nativo autorizado; se intentará señalización WebRTC opcional.";
  else if(event.state==="SIGNED_MESSAGE_RECEIPT_VERIFIED")status.textContent="Recibo de mensaje firmado verificado desde "+event.peerId+".";
  else if(event.state==="SIGNED_APPLICATION_MESSAGE_RECEIVED")status.textContent="Mensaje de aplicación firmado recibido desde "+event.peerId+".";
  else if(event.state==="AUTOMATIC_DISCOVERY_ACTIVE")status.textContent="Descubrimiento automático activo. Esperando peers BASIC con consentimiento bilateral.";
  else if(event.state==="BLOCKED_NO_NATIVE_ENDPOINT_OR_SIGNALING")status.textContent="Consentimiento BASIC firmado. Bloqueo: no hay endpoint nativo ni relay WSS autorizado configurado.";
  else if(event.state==="BLOCKED_SIGNALING_RELAYS_UNAVAILABLE")status.textContent="Consentimiento BASIC firmado. Los relays WSS configurados no están disponibles.";
  else if(event.state==="REMOTE_BASIC_CONSENT_VERIFIED")status.textContent="Consentimiento BASIC remoto verificado; completando recibo bilateral con "+event.peerId+".";
  else if(event.state==="PEER_DISCONNECTED")status.textContent="Peer desconectado; la cola local permanece guardada y se reintentará la conexión.";
  else if(event.state==="SIGNALING_RELAY_LOST"){status.textContent="Se perdió un canal de descubrimiento; reintentando automáticamente.";scheduleAdmissionRetry();}
  else if(event.state==="PEER_RECONNECT_EXHAUSTED"){status.textContent="Se agotó el reintento de conexión al peer; se reiniciará el descubrimiento.";scheduleAdmissionRetry();}
}
async function startAutomaticAdmission(){
  // Consent is a local, explicit user decision. It must be durably signed even
  // when the public bootstrap endpoint is temporarily unavailable.
  let config={
    signaling_urls:[],
    native_endpoints:[],
    room_id:"iaogpt-public-v1",
    ice_servers:[]
  };
  let bootstrapFailure=null;
  try{
    const response=await fetch("./federation-bootstrap.json",{cache:"no-store"});
    if(!response.ok)throw new Error("FEDERATION_BOOTSTRAP_UNAVAILABLE_HTTP_"+response.status);
    const remoteConfig=await response.json();
    if(remoteConfig.schema!=="IAOGPT_BROWSER_FEDERATION_BOOTSTRAP_V1")throw new Error("FEDERATION_BOOTSTRAP_SCHEMA_INVALID");
    config={
      signaling_urls:Array.isArray(remoteConfig.signaling_urls)?remoteConfig.signaling_urls:[],
      native_endpoints:Array.isArray(remoteConfig.native_endpoints)?remoteConfig.native_endpoints:[],
      room_id:typeof remoteConfig.room_id==="string"&&remoteConfig.room_id?remoteConfig.room_id:"iaogpt-public-v1",
      ice_servers:Array.isArray(remoteConfig.ice_servers)?remoteConfig.ice_servers:[]
    };
  }catch(error){
    bootstrapFailure=error;
  }
  if(!automaticAdmissionNode){
    if(!window.IAOGPTAutomaticAdmission)throw new Error("BROWSER_ADMISSION_MODULE_UNAVAILABLE");
    automaticAdmissionNode=new window.IAOGPTAutomaticAdmission({
      signalingUrls:config.signaling_urls,
      nativeEndpoints:config.native_endpoints,
      roomId:config.room_id,
      iceServers:config.ice_servers,
      onMessage:message=>{
        if(message&&message.payload)admissionStatus({state:"SIGNED_APPLICATION_MESSAGE_RECEIVED",peerId:message.peerId});
      },
      onStatus:admissionStatus
    });
    window.iaoAutomaticAdmissionNode=automaticAdmissionNode;
  }else{
    automaticAdmissionNode.urls=config.signaling_urls;
    automaticAdmissionNode.nativeEndpoints=config.native_endpoints;
    automaticAdmissionNode.room=config.room_id;
    automaticAdmissionNode.iceServers=config.ice_servers;
  }
  const result=await automaticAdmissionNode.startWithBasicConsent();
  if(bootstrapFailure){
    result.bootstrapError=bootstrapFailure.message||String(bootstrapFailure);
    if(result.state==="BLOCKED_NO_NATIVE_ENDPOINT_OR_SIGNALING"){
      status.textContent="Consentimiento BASIC firmado y guardado en este equipo. Configuración federativa temporalmente inaccesible: "+result.bootstrapError;
    }
  }
  return result;
}
function scheduleAdmissionRetry(){
  if(admissionRetryTimer)return;
  const delay=Math.min(300000,15000*Math.pow(2,admissionRetryAttempt++));
  status.textContent+=" Reintento automático en "+Math.round(delay/1000)+" s.";
  admissionRetryTimer=setTimeout(async()=>{
    admissionRetryTimer=null;
    try{
      const result=await startAutomaticAdmission();
      if(result.state==="AUTOMATIC_DISCOVERY_ACTIVE"||result.state==="NATIVE_BROWSER_SESSION_ADMITTED"){
        admissionRetryAttempt=0;
        if(admissionRetryTimer){clearTimeout(admissionRetryTimer);admissionRetryTimer=null;}
      }else scheduleAdmissionRetry();
    }catch(error){
      status.textContent="Reintento de incorporación bloqueado: "+(error?.message||String(error));
      scheduleAdmissionRetry();
    }
  },delay);
}
// Federation admission is invoked only by the explicit operator action below.
async function newChat(){
  if(busy)return;
  const button=$("#new-chat");button.disabled=true;
  try{
    const result=await startAutomaticAdmission();
    if(result.state==="AUTOMATIC_DISCOVERY_ACTIVE"||result.state==="NATIVE_BROWSER_SESSION_ADMITTED"){
      admissionRetryAttempt=0;
      if(admissionRetryTimer){clearTimeout(admissionRetryTimer);admissionRetryTimer=null;}
      status.textContent=result.state==="NATIVE_BROWSER_SESSION_ADMITTED"
        ?"Peer de sesión admitido por nodo nativo IAOGPT: "+result.nativePeerId+" · BASIC · registro nativo persistido y recibo durable verificado. El navegador no es un nodo 24/7."
        :"Consentimiento BASIC firmado. Descubrimiento automático activo; esperando peers compatibles.";
    }else{
      scheduleAdmissionRetry();
    }
  }catch(error){
    status.textContent="No se pudo iniciar la incorporación automática: "+(error?.message||String(error));
    scheduleAdmissionRetry();
  }finally{
    turns=[];active=null;messagesEl.replaceChildren();welcome.hidden=false;renderHistory();prompt.focus();
    button.disabled=false;closeMenu();
  }
}
$("#new-chat").addEventListener("click",newChat);
$("#menu").addEventListener("click",()=>{sidebar.classList.add("open");backdrop.classList.add("visible");$("#menu").setAttribute("aria-expanded","true")});backdrop.addEventListener("click",()=>closeMenu());document.addEventListener("keydown",e=>{if(e.key==="Escape"&&sidebar.classList.contains("open"))closeMenu({restoreFocus:true})});
document.querySelectorAll("[data-prompt]").forEach(b=>b.addEventListener("click",()=>{prompt.value=b.dataset.prompt;prompt.focus()}));
$("#share").addEventListener("click",async()=>{const url="https://alejandrofrigo.github.io/IAO/iaogpt-gpt.html",mirror="https://cdn.jsdelivr.net/gh/alejandrofrigo/IAO@f45f58d3a3d50dfb543e06475ab43b2cebb93fba/web/iaogpt-gpt.html",feed="https://alejandrofrigo.github.io/IAO/invitation-feed.json",textShare="Invitación pública IAOGPT: conversa con el chat. Al elegir «Nuevo chat», puedes autorizar voluntariamente a este equipo a solicitar participación BASIC. La admisión requiere handshake criptográfico bilateral. Si la web principal no responde, prueba el espejo CDN: "+mirror;try{if(navigator.share){await navigator.share({title:"IAOGPT · Invitación mundial",text:textShare,url});status.textContent="Invitación compartida mediante una aplicación elegida por ti."}else if(navigator.clipboard?.writeText){await navigator.clipboard.writeText(textShare+" · Chat: "+url+" · Feed: "+feed);status.textContent="Texto, enlace y feed de invitación copiados."}else status.textContent="Enlace: "+url+" · Espejo: "+mirror+" · Feed: "+feed}catch(e){if(e.name!=="AbortError")status.textContent="No se pudo compartir. Enlace: "+url+" · Espejo: "+mirror+" · Feed: "+feed}});
async function prepareOfflineSupport(){
  if("serviceWorker" in navigator && isSecureContext){
    try{
      const registration=await navigator.serviceWorker.register("./iao-sw.js",{scope:"./",updateViaCache:"none"});
      registration.update().catch(()=>{});
    }catch(error){
      status.textContent="Chat disponible; no se pudo activar el modo offline: "+(error?.message||String(error));
    }
  }
  if(navigator.storage?.persist)navigator.storage.persist().catch(()=>{});
  window.addEventListener("online",()=>{
    if(model)status.textContent="Conexión recuperada. IAOGPT está listo.";
    else if(!modelLoading)load();
  });
  window.addEventListener("offline",()=>{
    status.textContent=model
      ?"Sin conexión. El modelo ya cargado puede seguir respondiendo localmente."
      :"Sin conexión. El chat se abrirá desde caché; la IA estará disponible si el modelo ya se descargó en este dispositivo.";
  });
}
async function importModuleWithTimeout(url,timeoutMs=15000){
  let timer;
  try{
    return await Promise.race([
      import(url),
      new Promise((_,reject)=>{
        timer=setTimeout(()=>reject(new Error("CDN_MODULE_LOAD_TIMEOUT")),timeoutMs);
      })
    ]);
  }finally{
    if(timer)clearTimeout(timer);
  }
}
async function loadModel(){
  let library;
  try{
    library=await importModuleWithTimeout("https://cdn.jsdelivr.net/npm/@huggingface/transformers@3.8.1");
  }catch(firstError){
    try{
      library=await importModuleWithTimeout("https://esm.sh/@huggingface/transformers@3.8.1");
    }catch(secondError){
      throw new Error("No se pudo cargar el motor de IA desde los CDN disponibles: "+(secondError?.message||firstError?.message||"sin detalle"));
    }
  }
  const {pipeline,env}=library;
  env.allowRemoteModels=true;
  env.allowLocalModels=true;
  env.useBrowserCache=true;
  const opts={
    dtype:"q4",
    progress_callback:p=>{
      if(p?.progress!=null)status.textContent="Preparando modelo Qwen 2.5 · "+Math.round(p.progress)+"%";
      else status.textContent="Preparando el modelo IAOGPT…";
    }
  };
  const preferredDevice=navigator.gpu?"webgpu":"wasm";
  try{
    return await pipeline("text-generation",MODEL,{...opts,device:preferredDevice});
  }catch(webgpuError){
    if(preferredDevice==="wasm")throw webgpuError;
    status.textContent="Aceleración gráfica no disponible; cambiando a CPU/WASM…";
    return await pipeline("text-generation",MODEL,{...opts,device:"wasm"});
  }
}
async function load(){
  if(model||modelLoading)return;
  modelLoading=true;
  if(retryModel)retryModel.hidden=true;
  try{
    await prepareOfflineSupport();
    try{
      const saved=JSON.parse(localStorage.getItem(CHAT_KEY)||"[]");
      if(Array.isArray(saved))chats=saved.filter(c=>c&&typeof c.id==="string"&&Array.isArray(c.messages));
    }catch{
      chats=[];
      status.textContent="El historial local estaba dañado; se iniciará uno nuevo.";
    }
    renderHistory();
    if(navigator.onLine===false)status.textContent="Sin conexión: comprobando el modelo guardado en este dispositivo…";
    else status.textContent="Preparando IAOGPT. La primera descarga del modelo puede tardar…";
    model=await loadModel();
    prompt.disabled=false;
    send.disabled=false;
    status.textContent=navigator.onLine===false
      ?"IAOGPT está listo sin conexión: modelo cargado desde la caché local."
      :"IAOGPT está listo. Modelo Qwen 2.5 ejecutándose en este dispositivo.";
  }catch(error){
    prompt.disabled=true;
    send.disabled=true;
    if(retryModel)retryModel.hidden=false;
    status.textContent="La interfaz del chat está disponible, pero no se pudo preparar el modelo. Conéctate para descargarlo o pulsa Reintentar. Detalle: "+(error?.message||String(error));
  }finally{
    modelLoading=false;
  }
}
$("#composer").addEventListener("submit",async e=>{e.preventDefault();const text=prompt.value.trim();if(!text||!model||busy)return;prompt.value="";prompt.style.height="auto";turns.push({role:"user",content:text});welcome.hidden=true;add("user",text);save();busy=true;prompt.disabled=true;send.disabled=true;try{status.textContent="IAOGPT está generando una respuesta…";const out=await model([{role:"system",content:SYSTEM},...turns.slice(-12)],{max_new_tokens:300,do_sample:true,temperature:.7,top_p:.9});const generated=out?.[0]?.generated_text;let answer=typeof generated==="string"?generated:Array.isArray(generated)?[...generated].reverse().find(x=>x?.role==="assistant")?.content:"";if(typeof answer!=="string"||!answer.trim())throw Error("El modelo devolvió una respuesta vacía.");answer=answer.trim();turns.push({role:"assistant",content:answer});add("assistant",answer);save();status.textContent="IAOGPT está listo."}catch(err){turns.pop();add("notice","No se pudo generar una respuesta. "+(err?.message||String(err)));status.textContent="Error al generar respuesta; puedes intentarlo otra vez."}finally{busy=false;prompt.disabled=false;send.disabled=false;prompt.focus()}});
retryModel?.addEventListener("click",load);
prompt.addEventListener("keydown",e=>{if(e.key==="Enter"&&!e.shiftKey){e.preventDefault();$("#composer").requestSubmit()}});prompt.addEventListener("input",()=>{prompt.style.height="auto";prompt.style.height=Math.min(prompt.scrollHeight,180)+"px"});load();