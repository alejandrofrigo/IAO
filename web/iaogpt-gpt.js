const SYSTEM="Eres IAOGPT, un asistente útil y preciso. Sigue primero la instrucción concreta del usuario, incluidos los requisitos de formato, idioma, longitud y texto exacto. Si pide responder únicamente con una cadena, devuelve solo esa cadena, sin prefijos, saludos, explicaciones ni comillas. No añadas contenido que no se haya solicitado. Responde en español salvo que se solicite otro idioma. Sé claro y honesto; no inventes capacidades, acciones ni fuentes.";
const $=s=>document.querySelector(s),retryModel=$("#retry-model"),prompt=$("#prompt"),messagesEl=$("#messages"),welcome=$("#welcome"),status=$("#status"),federationStatus=$("#federation-status"),send=$("#send"),historyEl=$("#history"),sidebar=$("#sidebar"),backdrop=$("#backdrop");
const DB="iaogpt-federation-invitation-v1",STORE="identity",CHAT_KEY="iaogpt-gpt-conversations-v1",enc=new TextEncoder();let model=null,modelLoading=false,busy=false,turns=[],chats=[],active=null,basicConsentReady=false,federation=null,federationEvidenceQueue=Promise.resolve();
const id=()=>Date.now().toString(36)+Math.random().toString(36).slice(2,7),b64=b=>{let s="";for(const x of new Uint8Array(b))s+=String.fromCharCode(x);return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"")},unb64=value=>{const normalized=value.replace(/-/g,"+").replace(/_/g,"/");return Uint8Array.from(atob(normalized+"=".repeat((4-normalized.length%4)%4)),c=>c.charCodeAt(0))},canon=o=>Array.isArray(o)?"["+o.map(canon).join(",")+"]":o&&typeof o==="object"?"{"+Object.keys(o).sort().map(k=>JSON.stringify(k)+":"+canon(o[k])).join(",")+"}":JSON.stringify(o);
function db(){return new Promise((ok,no)=>{const r=indexedDB.open(DB,1);r.onupgradeneeded=()=>{if(!r.result.objectStoreNames.contains(STORE))r.result.createObjectStore(STORE)};r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error)})}
async function read(k){const d=await db();return new Promise((ok,no)=>{const t=d.transaction(STORE,"readonly"),r=t.objectStore(STORE).get(k);r.onsuccess=()=>ok(r.result||null);r.onerror=()=>no(r.error);t.oncomplete=()=>d.close()})}
async function write(k,v){const d=await db();return new Promise((ok,no)=>{const t=d.transaction(STORE,"readwrite");t.objectStore(STORE).put(v,k);t.oncomplete=()=>{d.close();ok()};t.onerror=()=>{d.close();no(t.error)};t.onabort=()=>{d.close();no(t.error)}})}
async function verifyNewChatConsent(record,k){const body=record?.body,now=Date.now(),denied=["remote.task.execute","storage.contribute","relay.host","federated.memory.sync","device.control","private.data.read"];if(!body||!record.signature||!record.publicKey||record.publicKey!==k.publicKeyB64||body.schema!=="IAOGPT_FEDERATION_LOCAL_CONSENT_V1"||body.protocol!=="iaogpt-federation-v1"||body.membershipScope!=="BASIC"||body.consent!=="EXPLICIT_NEW_CHAT_AND_FEDERATION_OPT_IN"||body.trigger!=="NEW_CHAT_ACTION"||body.subjectPeerId!==k.peerId||!Array.isArray(body.capabilities)||body.capabilities.length!==1||body.capabilities[0]!=="federation.message"||!Array.isArray(body.deniedCapabilities)||denied.some(capability=>!body.deniedCapabilities.includes(capability))||!Number.isSafeInteger(body.issuedAt)||!Number.isSafeInteger(body.expiresAt)||body.issuedAt>now+60000||body.expiresAt<=now||body.expiresAt<=body.issuedAt||body.expiresAt-body.issuedAt>366*24*60*60*1000)return false;const publicBytes=unb64(record.publicKey);if(window.IAOGPTHostlessFederation.peerIdFromPublicKey(publicBytes)!==k.peerId)return false;const publicKey=await crypto.subtle.importKey("raw",publicBytes,{name:"Ed25519"},false,["verify"]);return crypto.subtle.verify("Ed25519",publicKey,unb64(record.signature),enc.encode(canon(body)))}
async function consent(){if(!isSecureContext||!crypto?.subtle||!indexedDB)throw Error("Se requiere HTTPS, WebCrypto e IndexedDB.");let k=await read("ed25519");if(k){const pub=unb64(k.publicKeyB64);k.peerId=window.IAOGPTHostlessFederation.peerIdFromPublicKey(pub);await write("ed25519",k)}const existing=await read("basic-consent");if(k&&await verifyNewChatConsent(existing,k))return {peerId:k.peerId,identity:k,consentRecord:existing};if(!k){const pair=await crypto.subtle.generateKey({name:"Ed25519"},false,["sign","verify"]),pub=new Uint8Array(await crypto.subtle.exportKey("raw",pair.publicKey));k={privateKey:pair.privateKey,publicKey:pair.publicKey,publicKeyB64:b64(pub),peerId:window.IAOGPTHostlessFederation.peerIdFromPublicKey(pub)};await write("ed25519",k)}const now=Date.now(),body={schema:"IAOGPT_FEDERATION_LOCAL_CONSENT_V1",subjectPeerId:k.peerId,protocol:"iaogpt-federation-v1",membershipScope:"BASIC",capabilities:["federation.message"],deniedCapabilities:["remote.task.execute","storage.contribute","relay.host","federated.memory.sync","device.control","private.data.read"],issuedAt:now,expiresAt:now+31536000000,consent:"EXPLICIT_NEW_CHAT_AND_FEDERATION_OPT_IN",trigger:"NEW_CHAT_ACTION"},signature=b64(await crypto.subtle.sign("Ed25519",k.privateKey,enc.encode(canon(body))));const consentRecord={body,signature,publicKey:k.publicKeyB64,storedAt:now};await write("basic-consent",consentRecord);await write("invitation-state",{status:"CONSENT_SIGNED_CANDIDATE",peerId:k.peerId,trigger:"NEW_CHAT_ACTION",acceptedAt:now});return {peerId:k.peerId,identity:k,consentRecord}}
function queueFederationEvidence(event){federationEvidenceQueue=federationEvidenceQueue.then(async()=>{if(event.state==="PEER_AUTHENTICATED"){const existing=await read("invitation-state")||{},peers=Array.isArray(existing.authenticatedPeers)?existing.authenticatedPeers:[],proof={peerId:event.peerId,authenticatedAt:Date.now(),consentRecord:event.consentRecord,handshake:event.handshake,signature:event.signature,publicKey:event.publicKey,localHandshake:event.localHandshake,connected:true};await write("invitation-state",{...existing,status:"BASIC_PEER_AUTHENTICATED",authenticatedPeers:[...peers.filter(peer=>peer.peerId!==event.peerId),proof],lastAuthenticatedAt:proof.authenticatedAt});federationStatus.textContent="Federación: peer autenticado bilateralmente; evidencia firmada persistida. No acredita replicación."}else if(event.state==="PEER_DISCONNECTED"){const existing=await read("invitation-state")||{},peers=(existing.authenticatedPeers||[]).map(peer=>peer.peerId===event.peerId?{...peer,connected:false,disconnectedAt:Date.now()}:peer);await write("invitation-state",{...existing,status:peers.some(peer=>peer.connected)?"BASIC_PEER_AUTHENTICATED":"BASIC_PEER_DISCONNECTED",authenticatedPeers:peers});federationStatus.textContent="Federación: peer desconectado; evidencia de autenticación conservada."}}).catch(error=>{federationStatus.textContent="Federación: error persistiendo evidencia ("+(error?.message||String(error))+")."})}
async function startFederation(identity,consentRecord){if(federation)return federation;const Transport=window.IAOGPTHostlessFederation;if(typeof Transport!=="function")throw Error("FEDERATION_TRANSPORT_UNAVAILABLE");const instance=new Transport({signalingUrls:[],consentRecord,onStatus:event=>queueFederationEvidence(event),onMessage:message=>{let payload;try{payload=JSON.parse(message.payload)}catch{payload=null}if(payload?.schema==="IAOGPT_CHAT_MESSAGE_V1"&&typeof payload.content==="string"){turns.push({role:"user",content:payload.content});welcome.hidden=true;add("peer",payload.content);save();federationStatus.textContent="Federación: mensaje firmado y verificado recibido de "+message.peerId.slice(0,12)}else{federationStatus.textContent="Federación: mensaje firmado recibido de "+message.peerId.slice(0,12)}}});try{const result=await instance.start(identity,consentRecord);federation=instance;federationStatus.textContent="Federación: identidad activa ("+result.peerId.slice(0,12)+"); esperando peer. No hay relay de descubrimiento configurado.";return federation}catch(error){instance.close();federationStatus.textContent="Federación: transporte no iniciado ("+(error?.message||String(error))+").";throw error}}
async function sendFederatedMessage(content){if(!federation)return null;try{const result=await federation.send({schema:"IAOGPT_CHAT_MESSAGE_V1",conversationId:active,content,createdAt:Date.now()});federationStatus.textContent=result.state==="QUEUED_OFFLINE"?"Federación: mensaje firmado y guardado en cola local; esperando peer.":"Federación: mensaje firmado enviado; esperando acuse.";return result}catch(error){federationStatus.textContent="Federación: no se pudo encolar el mensaje ("+(error?.message||String(error))+").";return null}}
function save(){if(!turns.length)return;let c=chats.find(x=>x.id===active);if(!c)c={id:active=id(),title:"Nueva conversación",messages:[]};c.messages=turns.slice();c.title=turns.find(x=>x.role==="user")?.content.slice(0,48)||"Nueva conversación";chats=[c,...chats.filter(x=>x.id!==c.id)].slice(0,50);try{localStorage.setItem(CHAT_KEY,JSON.stringify(chats))}catch{status.textContent="No se pudo guardar el historial en este navegador."}renderHistory()}
function renderHistory(){historyEl.replaceChildren();if(!chats.length){const empty=document.createElement("p");empty.className="history-empty";empty.textContent="Tus conversaciones aparecerán aquí.";historyEl.append(empty);return}for(const c of chats){const b=document.createElement("button");b.type="button";b.textContent=c.title;b.className=c.id===active?"active":"";b.onclick=()=>{active=c.id;turns=c.messages.slice();renderMessages();renderHistory();closeMenu()};historyEl.append(b)}}
function add(role,text){const e=document.createElement("div");e.className="message "+role;e.textContent=text;messagesEl.append(e);e.scrollIntoView({block:"end",behavior:"smooth"})}
function renderMessages(){messagesEl.replaceChildren();welcome.hidden=turns.length>0;for(const t of turns)add(t.role,t.content)}
function closeMenu({restoreFocus=false}={}){sidebar.classList.remove("open");backdrop.classList.remove("visible");$("#menu").setAttribute("aria-expanded","false");if(restoreFocus)$("#menu").focus()}
const peerInput=$("#peer-input"),peerOutput=$("#peer-output"),peerPairingStatus=$("#peer-pairing-status");
function updatePeerPairingControls(){const ready=basicConsentReady&&Boolean(federation);for(const selector of ["#peer-card","#peer-offer","#peer-accept-offer","#peer-apply-answer"]){const button=$(selector);if(button)button.disabled=!ready}}
async function requirePeerPairing(){if(!basicConsentReady)throw Error("NEW_CHAT_ACTION_AND_BASIC_CONSENT_REQUIRED");if(!federation){const identity=await read("ed25519"),record=await read("basic-consent");if(!identity||!await verifyNewChatConsent(record,identity))throw Error("LOCAL_SIGNED_CONSENT_INVALID");await startFederation(identity,record)}if(!federation)throw Error("FEDERATION_TRANSPORT_UNAVAILABLE");updatePeerPairingControls();return federation}
async function runPeerPairing(action){peerPairingStatus.textContent="Procesando intercambio directo…";try{const node=await requirePeerPairing();let result;if(action==="card")result=await node.createPeerCard();else{let supplied;try{supplied=JSON.parse(peerInput.value)}catch{throw Error("PEER_EXCHANGE_JSON_INVALID")}if(action==="offer")result=await node.createOfflineOffer(supplied);else if(action==="accept")result=await node.acceptOfflineOffer(supplied);else if(action==="answer")result=await node.acceptOfflineAnswer(supplied);else throw Error("UNKNOWN_PEER_PAIRING_ACTION");}if(result&&action!=="answer"){peerOutput.value=JSON.stringify(result);if(action==="card"){try{await navigator.clipboard.writeText(peerOutput.value);peerPairingStatus.textContent="Tarjeta generada y copiada. Compártela con el otro operador."; }catch{peerPairingStatus.textContent="Tarjeta generada. Copia el resultado y compártelo con el otro operador.";}}else peerPairingStatus.textContent="Resultado generado. Compártelo con el otro operador por un canal que ambos controlen.";}else peerPairingStatus.textContent="Respuesta aplicada. Esperando conexión y handshake bilateral firmado.";return result}catch(error){peerPairingStatus.textContent="No se completó el intercambio: "+(error?.message||String(error));return null}}
$("#peer-card").addEventListener("click",()=>runPeerPairing("card"));
$("#peer-offer").addEventListener("click",()=>runPeerPairing("offer"));
$("#peer-accept-offer").addEventListener("click",()=>runPeerPairing("accept"));
$("#peer-apply-answer").addEventListener("click",()=>runPeerPairing("answer"));
async function newChat(){
  if(busy)return;
  turns=[];active=null;messagesEl.replaceChildren();welcome.hidden=false;renderHistory();prompt.focus();closeMenu();
  try{
    const authorization=await consent();
    await startFederation(authorization.identity,authorization.consentRecord);
    basicConsentReady=true;updatePeerPairingControls();
    status.textContent=model
      ?"Nuevo chat iniciado. Este equipo participa en BASIC y usa su modelo local."
      :"Nuevo chat iniciado. Este equipo participa en BASIC; no hay modelo local y BASIC no concede ejecución remota.";
  }catch(error){
    basicConsentReady=false;updatePeerPairingControls();
    status.textContent="No se pudo iniciar la incorporación BASIC: "+(error?.message||String(error));
  }
}
$("#new-chat").addEventListener("click",newChat);
$("#menu").addEventListener("click",()=>{sidebar.classList.add("open");backdrop.classList.add("visible");$("#menu").setAttribute("aria-expanded","true")});backdrop.addEventListener("click",()=>closeMenu());document.addEventListener("keydown",e=>{if(e.key==="Escape"&&sidebar.classList.contains("open"))closeMenu({restoreFocus:true})});
document.querySelectorAll("[data-prompt]").forEach(b=>b.addEventListener("click",()=>{prompt.value=b.dataset.prompt;prompt.focus()}));
$("#share").addEventListener("click",async()=>{
  if(!basicConsentReady){status.textContent="Pulsa «Nuevo chat» antes de compartir la invitación BASIC.";return}
  try{
    const node=await requirePeerPairing();
    const peerCard=await node.createPeerCard();
    const message="Invitación IAOGPT P2P: esta tarjeta identifica criptográficamente un peer. Para el primer contacto, el otro operador debe iniciar «Nuevo chat», pegar la tarjeta en «Conectar otro equipo» y crear una oferta WebRTC. Intercambiad oferta y respuesta por un canal que ambos controléis. No hay URL, directorio ni servidor central en esta invitación.";
    const payload=JSON.stringify({schema:"IAOGPT_PEER_INVITATION_V1",peerCard});
    const text=message+"\n\n"+payload;
    if(navigator.share){
      try{await navigator.share({title:"IAOGPT · Invitación P2P",text});status.textContent="Tarjeta de identidad P2P compartida sin enlace ni directorio central." ;return}
      catch(error){if(error?.name==="AbortError")return}
    }
    if(navigator.clipboard?.writeText){await navigator.clipboard.writeText(text);status.textContent="Tarjeta de identidad P2P copiada. Compártela por un canal que ambos controléis."}
    else{peerOutput.value=payload;peerPairingStatus.textContent="Tarjeta de identidad generada; copia el JSON de salida y compártelo por un canal que ambos controléis."}
  }catch(error){status.textContent="No se pudo crear la invitación P2P: "+(error?.message||String(error))}
});
async function prepareOfflineSupport(){
  if("serviceWorker" in navigator && isSecureContext){
    const refreshKey="iaogpt-sw-refresh-v5";
    navigator.serviceWorker.addEventListener("controllerchange",()=>{
      try{
        if(sessionStorage.getItem(refreshKey)==="1")return;
        sessionStorage.setItem(refreshKey,"1");
        sessionStorage.setItem("iaogpt-sw-pending-draft-v5",prompt.value);
        location.reload();
      }catch{}
    });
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
      :"Sin conexión. El chat se abre desde caché; la IA requiere un modelo local disponible." ;
  });
}
async function localRequest(url,options={},timeoutMs=5000){
  const target=new URL(url);
  if(target.protocol!=="http:"||target.hostname!=="127.0.0.1"||target.port!=="11434")
    throw new Error("LOCAL_MODEL_ENDPOINT_REFUSED");
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),timeoutMs);
  try{return await fetch(url,{...options,signal:controller.signal,mode:"cors"})}
  finally{clearTimeout(timer)}
}
async function loadModel(){
  try{
    const response=await localRequest("http://127.0.0.1:11434/api/tags",{},2500);
    if(!response.ok)return null;
    const data=await response.json(),models=Array.isArray(data.models)?data.models:[];
    const selected=models.find(item=>/qwen|llama|mistral|gemma/i.test(item?.name||""))||models[0];
    if(!selected?.name)return null;
    return {
      modelId:selected.name,
      async chat(messages){
        const result=await localRequest("http://127.0.0.1:11434/api/chat",{
          method:"POST",headers:{"Content-Type":"application/json"},
          body:JSON.stringify({model:selected.name,messages,stream:false})
        },120000);
        if(!result.ok)throw new Error("LOCAL_MODEL_REQUEST_FAILED");
        const output=await result.json(),answer=output?.message?.content;
        if(typeof answer!=="string"||!answer.trim())throw new Error("LOCAL_MODEL_EMPTY_OUTPUT");
        return answer.trim();
      }
    };
  }catch{return null}
}
async function load(){
  if(modelLoading)return;
  modelLoading=true;
  if(retryModel)retryModel.hidden=true;
  try{
    await prepareOfflineSupport();
    try{
      const pendingDraft=sessionStorage.getItem("iaogpt-sw-pending-draft-v5");
      if(pendingDraft!==null){prompt.value=pendingDraft;sessionStorage.removeItem("iaogpt-sw-pending-draft-v5")}
    }catch{}
    try{
      const saved=JSON.parse(localStorage.getItem(CHAT_KEY)||"[]");
      if(Array.isArray(saved))chats=saved.filter(c=>c&&typeof c.id==="string"&&Array.isArray(c.messages));
    }catch{chats=[];status.textContent="El historial local estaba dañado; se iniciará uno nuevo."}
    renderHistory();
    try{
      const invitation=await read("invitation-state"),record=await read("basic-consent"),identity=await read("ed25519");
      basicConsentReady=invitation?.trigger==="NEW_CHAT_ACTION"&&Boolean(identity)&&await verifyNewChatConsent(record,identity);
      if(basicConsentReady){await startFederation(identity,record);updatePeerPairingControls()}
    }catch{basicConsentReady=false;updatePeerPairingControls()}
    model=await loadModel();
    prompt.disabled=false;
    send.disabled=false;
    if(retryModel)retryModel.hidden=Boolean(model);
    status.textContent=model
      ?"IAOGPT está listo con modelo local "+model.modelId+". No se utilizan APIs de modelos alojados."
      :"No hay modelo local Ollama disponible. El chat puede incorporarse a la federación BASIC; esta autorización no permite ejecutar tareas remotas.";
  }catch(error){
    prompt.disabled=false;
    send.disabled=false;
    if(retryModel)retryModel.hidden=false;
    status.textContent="Chat local disponible; no se pudo comprobar el motor local ("+(error?.message||String(error))+").";
  }finally{modelLoading=false}
}
if(retryModel)retryModel.addEventListener("click",load);
$("#composer").addEventListener("submit",async e=>{
  e.preventDefault();
  const text=prompt.value.trim();
  if(!text||busy)return;
  prompt.value="";prompt.style.height="auto";turns.push({role:"user",content:text});welcome.hidden=true;add("user",text);save();
  busy=true;prompt.disabled=true;send.disabled=true;
  try{
    if(!basicConsentReady){
      const authorization=await consent();
      await startFederation(authorization.identity,authorization.consentRecord);
      basicConsentReady=true;updatePeerPairingControls();
    }
    if(model){
      status.textContent="Generando respuesta en el modelo local…";
      const answer=await model.chat([{role:"system",content:SYSTEM},...turns.slice(-12)]);
      turns.push({role:"assistant",content:answer});add("assistant",answer);status.textContent="Respuesta generada localmente por "+model.modelId+".";
    }else{
      add("notice","Este equipo no tiene un modelo local disponible. El mensaje se puede intercambiar con peers BASIC, pero BASIC no autoriza que otros equipos ejecuten tareas de IA.");
      status.textContent="Mensaje preparado para intercambio federativo; no se ha solicitado cómputo remoto.";
    }
    save();
    if(basicConsentReady)await sendFederatedMessage(text);
  }catch(error){
    turns.pop();add("notice","No se pudo completar el envío: "+(error?.message||String(error)));
    status.textContent="No se completó el envío; no se ha usado ningún proveedor central.";
  }finally{
    busy=false;prompt.disabled=false;send.disabled=false;prompt.focus();
  }
});
prompt.addEventListener("keydown",e=>{if(e.key==="Enter"&&!e.shiftKey){e.preventDefault();$("#composer").requestSubmit()}});prompt.addEventListener("input",()=>{prompt.style.height="auto";prompt.style.height=Math.min(prompt.scrollHeight,180)+"px"});load();