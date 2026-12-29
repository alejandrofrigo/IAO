const MODEL_MANIFEST_URL="./iaogpt-model-manifest.json",SYSTEM="Eres IAOGPT, un asistente útil y preciso. Sigue primero la instrucción concreta del usuario, incluidos los requisitos de formato, idioma, longitud y texto exacto. Si pide responder únicamente con una cadena, devuelve solo esa cadena, sin prefijos, saludos, explicaciones ni comillas. No añadas contenido que no se haya solicitado. Responde en español salvo que se solicite otro idioma. Sé claro y honesto; no inventes capacidades, acciones ni fuentes.";
const $=s=>document.querySelector(s),retryModel=$("#retry-model"),prompt=$("#prompt"),messagesEl=$("#messages"),welcome=$("#welcome"),status=$("#status"),federationStatus=$("#federation-status"),send=$("#send"),historyEl=$("#history"),sidebar=$("#sidebar"),backdrop=$("#backdrop");
const DB="iaogpt-federation-invitation-v1",STORE="identity",CHAT_KEY="iaogpt-gpt-conversations-v1",enc=new TextEncoder();let model=null,modelManifest=null,modelLoading=false,busy=false,turns=[],chats=[],active=null,firstSendConsentReady=false,federation=null,federationStartPromise=null,federationBootstrapPromise=null,federationEvidenceQueue=Promise.resolve(),artifactTransfer=null;
const id=()=>Date.now().toString(36)+Math.random().toString(36).slice(2,7),b64=b=>{let s="";for(const x of new Uint8Array(b))s+=String.fromCharCode(x);return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"")},unb64=value=>{const normalized=value.replace(/-/g,"+").replace(/_/g,"/");return Uint8Array.from(atob(normalized+"=".repeat((4-normalized.length%4)%4)),c=>c.charCodeAt(0))},canon=o=>Array.isArray(o)?"["+o.map(canon).join(",")+"]":o&&typeof o==="object"?"{"+Object.keys(o).sort().map(k=>JSON.stringify(k)+":"+canon(o[k])).join(",")+"}":JSON.stringify(o);
function db(){return new Promise((ok,no)=>{const r=indexedDB.open(DB,1);r.onupgradeneeded=()=>{if(!r.result.objectStoreNames.contains(STORE))r.result.createObjectStore(STORE)};r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error)})}
async function read(k){const d=await db();return new Promise((ok,no)=>{const t=d.transaction(STORE,"readonly"),r=t.objectStore(STORE).get(k);r.onsuccess=()=>ok(r.result||null);r.onerror=()=>no(r.error);t.oncomplete=()=>d.close()})}
async function write(k,v){const d=await db();return new Promise((ok,no)=>{const t=d.transaction(STORE,"readwrite");t.objectStore(STORE).put(v,k);t.oncomplete=()=>{d.close();ok()};t.onerror=()=>{d.close();no(t.error)};t.onabort=()=>{d.close();no(t.error)}})}
async function patchInvitationState(patch,removeKeys=[]){const d=await db();return new Promise((ok,no)=>{const t=d.transaction(STORE,"readwrite"),store=t.objectStore(STORE),request=store.get("invitation-state");request.onsuccess=()=>{const current=request.result&&typeof request.result==="object"?request.result:{},next={...current,...patch};for(const key of removeKeys)delete next[key];store.put(next,"invitation-state")};request.onerror=()=>no(request.error);t.oncomplete=()=>{d.close();ok()};t.onerror=()=>{d.close();no(t.error)};t.onabort=()=>{d.close();no(t.error)}})}
async function verifyConsentRecord(record,k){const body=record?.body,now=Date.now(),denied=["remote.task.execute","storage.contribute","relay.host","federated.memory.sync","device.control","private.data.read"],validTrigger=(body?.consent==="EXPLICIT_NEW_CHAT_ACTION"&&body?.trigger==="NEW_CHAT_CLICK")||(body?.consent==="EXPLICIT_FIRST_SEND_AND_FEDERATION_OPT_IN"&&body?.trigger==="FIRST_CHAT_SEND");if(!body||!record.signature||!record.publicKey||record.publicKey!==k.publicKeyB64||body.schema!=="IAOGPT_FEDERATION_LOCAL_CONSENT_V1"||body.protocol!=="iaogpt-federation-v1"||body.membershipScope!=="BASIC"||!validTrigger||body.subjectPeerId!==k.peerId||!Array.isArray(body.capabilities)||body.capabilities.length!==1||body.capabilities[0]!=="federation.message"||!Array.isArray(body.deniedCapabilities)||denied.some(capability=>!body.deniedCapabilities.includes(capability))||!Number.isSafeInteger(body.issuedAt)||!Number.isSafeInteger(body.expiresAt)||body.issuedAt>now+60000||body.expiresAt<=now||body.expiresAt<=body.issuedAt||body.expiresAt-body.issuedAt>366*24*60*60*1000)return false;const publicBytes=unb64(record.publicKey);if(b64(await crypto.subtle.digest("SHA-256",publicBytes))!==k.peerId)return false;const publicKey=await crypto.subtle.importKey("raw",publicBytes,{name:"Ed25519"},false,["verify"]);return crypto.subtle.verify("Ed25519",publicKey,unb64(record.signature),enc.encode(canon(body)))}
async function consent(trigger="NEW_CHAT_CLICK"){if(trigger!=="NEW_CHAT_CLICK"&&trigger!=="FIRST_CHAT_SEND")throw Error("FEDERATION_CONSENT_TRIGGER_INVALID");if(!isSecureContext||!crypto?.subtle||!indexedDB)throw Error("Se requiere HTTPS, WebCrypto e IndexedDB.");let k=await read("ed25519");const existing=await read("basic-consent"),priorState=await read("invitation-state");if(k&&priorState?.status!=="DECLINED"&&await verifyConsentRecord(existing,k))return {peerId:k.peerId,identity:k,consentRecord:existing};if(!k){const pair=await crypto.subtle.generateKey({name:"Ed25519"},false,["sign","verify"]),pub=new Uint8Array(await crypto.subtle.exportKey("raw",pair.publicKey));k={privateKey:pair.privateKey,publicKey:pair.publicKey,publicKeyB64:b64(pub),peerId:b64(await crypto.subtle.digest("SHA-256",pub))};await write("ed25519",k)}const now=Date.now(),isNewChat=trigger==="NEW_CHAT_CLICK",body={schema:"IAOGPT_FEDERATION_LOCAL_CONSENT_V1",subjectPeerId:k.peerId,protocol:"iaogpt-federation-v1",membershipScope:"BASIC",capabilities:["federation.message"],deniedCapabilities:["remote.task.execute","storage.contribute","relay.host","federated.memory.sync","device.control","private.data.read"],issuedAt:now,expiresAt:now+31536000000,consent:isNewChat?"EXPLICIT_NEW_CHAT_ACTION":"EXPLICIT_FIRST_SEND_AND_FEDERATION_OPT_IN",trigger},signature=b64(await crypto.subtle.sign("Ed25519",k.privateKey,enc.encode(canon(body))));const consentRecord={body,signature,publicKey:k.publicKeyB64,storedAt:now};await write("basic-consent",consentRecord);return {peerId:k.peerId,identity:k,consentRecord}}
async function persistConsentState(authorization){const existing=await read("invitation-state")||{};await patchInvitationState({status:existing.status&&existing.status!=="DECLINED"?existing.status:"CONSENT_SIGNED_CANDIDATE",peerId:authorization.identity.peerId,trigger:authorization.consentRecord.body.trigger,acceptedAt:existing.acceptedAt||authorization.consentRecord.storedAt},["declinedAt"])}
async function verifyMembershipHandshake(record, expectedPeerId, atTime) {
  if (!record?.body || record.body.peerId !== expectedPeerId || !record.signature || !record.publicKey ||
      !Number.isSafeInteger(record.body.issuedAt) || Math.abs(atTime - record.body.issuedAt) > 120000) return false;
  const publicBytes = unb64(record.publicKey);
  if (b64(await crypto.subtle.digest("SHA-256", publicBytes)) !== expectedPeerId) return false;
  const key = await crypto.subtle.importKey("raw", publicBytes, { name: "Ed25519" }, false, ["verify"]);
  return crypto.subtle.verify("Ed25519", key, unb64(record.signature), enc.encode(JSON.stringify(record.body)));
}
async function acceptMembershipEvent(payload, transport) {
  const body = payload?.body;
  if (payload?.schema !== "IAOGPT_FEDERATION_MEMBERSHIP_EVENT_V1" ||
      body?.schema !== "IAOGPT_FEDERATION_MEMBERSHIP_EVENT_BODY_V1" ||
      typeof body.eventId !== "string" || !Number.isSafeInteger(body.sequence) ||
      body.sequence < 1 || typeof body.signerPeerId !== "string" ||
      typeof body.peerId !== "string" || !payload.signature || !payload.publicKey || !payload.eventHash) {
    throw Error("MEMBERSHIP_EVENT_SCHEMA_INVALID");
  }
  const publicBytes = unb64(payload.publicKey);
  if (b64(await crypto.subtle.digest("SHA-256", publicBytes)) !== body.signerPeerId) {
    throw Error("MEMBERSHIP_EVENT_SIGNER_MISMATCH");
  }
  const publicKey = await crypto.subtle.importKey("raw", publicBytes, { name: "Ed25519" }, false, ["verify"]);
  if (!await crypto.subtle.verify("Ed25519", publicKey, unb64(payload.signature), enc.encode(canon(body)))) {
    throw Error("MEMBERSHIP_EVENT_SIGNATURE_INVALID");
  }
  const eventHash = b64(await crypto.subtle.digest("SHA-256", enc.encode(canon({
    body, signature: payload.signature, publicKey: payload.publicKey
  }))));
  if (eventHash !== payload.eventHash) throw Error("MEMBERSHIP_EVENT_HASH_INVALID");
  if (!await transport?.verifyHistoricalConsentRecord?.(body.localConsent, body.signerPeerId, payload.publicKey, body.createdAt) ||
      !await transport?.verifyHistoricalConsentRecord?.(body.remoteConsent, body.peerId, body.remoteHandshake?.publicKey, body.createdAt)) {
    throw Error("MEMBERSHIP_EVENT_BILATERAL_CONSENT_INVALID");
  }
  if (!await verifyMembershipHandshake(body.localHandshake, body.signerPeerId, body.createdAt) ||
      !await verifyMembershipHandshake(body.remoteHandshake, body.peerId, body.createdAt)) {
    throw Error("MEMBERSHIP_EVENT_HANDSHAKE_INVALID");
  }

  const existing = await read("invitation-state") || {};
  const events = Array.isArray(existing.membershipEvents) ? existing.membershipEvents : [];
  if (events.some(item => item.eventId === body.eventId || item.body?.eventId === body.eventId)) return true;
  const conflict = events.find(item => item.body?.signerPeerId === body.signerPeerId && item.body?.sequence === body.sequence);
  if (conflict && conflict.eventHash !== payload.eventHash) throw Error("MEMBERSHIP_EVENT_SEQUENCE_CONFLICT");
  const previous = events.find(item => item.body?.signerPeerId === body.signerPeerId && item.body?.sequence === body.sequence - 1);
  if (body.sequence === 1 && body.previousHash !== null) throw Error("MEMBERSHIP_EVENT_CHAIN_ROOT_INVALID");
  if (previous && previous.eventHash !== body.previousHash) throw Error("MEMBERSHIP_EVENT_CHAIN_HASH_MISMATCH");
  const stored = { ...payload, receivedAt: Date.now(), chainVerified: body.sequence === 1 || Boolean(previous) };
  const merged = [...events, stored].slice(-500);
  const signerEvents = merged.filter(item => item.body?.signerPeerId === body.signerPeerId)
    .sort((a, b) => a.body.sequence - b.body.sequence);
  const verifiedBySequence = new Map();
  for (const item of signerEvents) {
    const sequence = item.body.sequence;
    const previousItem = verifiedBySequence.get(sequence - 1);
    item.chainVerified = sequence === 1
      ? item.body.previousHash === null
      : Boolean(previousItem && previousItem.eventHash === item.body.previousHash && previousItem.chainVerified);
    verifiedBySequence.set(sequence, item);
  }
  await patchInvitationState({membershipEvents:merged,lastMembershipEventAt:stored.receivedAt});
  federationStatus.textContent = stored.chainVerified
    ? "Federación: evento de membresía BASIC firmado, bilateralmente verificado y persistido."
    : "Federación: evento de membresía firmado; esperando el evento anterior para completar la cadena.";
  return true;
}
function queueFederationEvidence(event, transport) {
  federationEvidenceQueue = federationEvidenceQueue.then(async () => {
    if (event.state === "PEER_IDENTITY_AUTHENTICATED") {
      const existing = await read("invitation-state") || {};
      const pendingPeers = Array.isArray(existing.pendingPeers) ? existing.pendingPeers : [];
      const verifiedPeers = (existing.authenticatedPeers || []).filter(peer => peer.replicated === true && peer.replicationStatus === "ACKNOWLEDGED");
      await patchInvitationState({
        status: "IDENTITY_VERIFIED_WAITING_FOR_DATA_CHANNEL",
        authenticatedPeers: verifiedPeers,
        pendingPeers: [...pendingPeers.filter(peer => peer.peerId !== event.peerId), {
          peerId: event.peerId,
          identityVerifiedAt: Date.now(),
          consentRecord: event.consentRecord,
          handshake: event.handshake,
          transport: "nostr-multi-relay",
          membershipAccredited: false
        }]
      });
      federationStatus.textContent = "Federación: identidad y consentimiento BASIC verificados por señalización; esperando canal de datos. Todavía no hay membresía acreditada.";
    } else if (event.state === "PEER_AUTHENTICATED" && ["webrtc-datachannel","libp2p-circuit-relay-v2"].includes(event.transport)) {
      const existing = await read("invitation-state") || {};
      const peers = (Array.isArray(existing.authenticatedPeers) ? existing.authenticatedPeers : []).filter(peer => peer.replicated === true && peer.replicationStatus === "ACKNOWLEDGED");
      const proof = {
        peerId: event.peerId, authenticatedAt: Date.now(), consentRecord: event.consentRecord,
        handshake: event.handshake, signature: event.signature, publicKey: event.publicKey,
        localHandshake: event.localHandshake, connected: true
      };
      const identity = await read("ed25519");
      const localConsent = await read("basic-consent");
      if (!identity?.privateKey || !identity?.publicKeyB64 || !localConsent ||
          !event.consentRecord || !event.localHandshake || !event.handshake) {
        throw Error("MEMBERSHIP_EVENT_SIGNING_MATERIAL_UNAVAILABLE");
      }
      const priorEvents = (Array.isArray(existing.membershipEvents) ? [...existing.membershipEvents] : []).map(item => item.replicationStatus ? item : { ...item, replicationStatus: "UNVERIFIED_LEGACY", replicated: false });
      if (transport?.allReceived && transport?.verifyMembershipPayload) {
        const receivedRows = await transport.allReceived();
        for (const row of receivedRows) {
          try {
            const payload = JSON.parse(row.body.payload);
            if (payload?.schema === "IAOGPT_FEDERATION_MEMBERSHIP_EVENT_V1" &&
                await transport.verifyMembershipPayload(payload, receivedRows) &&
                !priorEvents.some(item => (item.eventId || item.body?.eventId) === payload.body?.eventId)) {
              priorEvents.push(payload);
            }
          } catch {}
        }
      }
      const signerEvents = priorEvents
        .filter(item => item.body?.signerPeerId === identity.peerId)
        .sort((a, b) => a.body.sequence - b.body.sequence);
      const verifiedChain = new Map();
      for (const item of signerEvents) {
        if (item.body.sequence === 1 && item.body.previousHash === null) verifiedChain.set(1, item);
        else {
          const previousItem = verifiedChain.get(item.body.sequence - 1);
          if (previousItem && previousItem.eventHash === item.body.previousHash) {
            verifiedChain.set(item.body.sequence, item);
          }
        }
      }
      const previous = [...verifiedChain.values()].sort((a, b) => a.body.sequence - b.body.sequence).at(-1);
      const body = {
        schema: "IAOGPT_FEDERATION_MEMBERSHIP_EVENT_BODY_V1",
        eventId: id(),
        type: "BASIC_PEER_AUTHENTICATED",
        signerPeerId: identity.peerId,
        peerId: event.peerId,
        membershipScope: "BASIC",
        sequence: (previous?.body?.sequence || 0) + 1,
        previousHash: previous?.eventHash || null,
        localConsent,
        remoteConsent: event.consentRecord,
        localHandshake: event.localHandshake,
        remoteHandshake: { body: event.handshake, signature: event.signature, publicKey: event.publicKey },
        createdAt: Date.now()
      };
      const signature = b64(await crypto.subtle.sign("Ed25519", identity.privateKey, enc.encode(canon(body))));
      const membershipEvent = {
        schema: "IAOGPT_FEDERATION_MEMBERSHIP_EVENT_V1",
        body,
        signature,
        publicKey: identity.publicKeyB64
      };
      membershipEvent.eventHash = b64(await crypto.subtle.digest("SHA-256", enc.encode(canon({
        body, signature, publicKey: membershipEvent.publicKey
      }))));
      const sendResult = await transport?.send?.(JSON.stringify(membershipEvent));
      const receipt = (sendResult?.receipts || []).find(item => item.peerId === event.peerId);
      const peerStoreAcknowledged = receipt?.body?.membershipVerified === true &&
        receipt.body.membershipEventHash === membershipEvent.eventHash &&
        receipt.body.from === event.peerId;
      const replicationStatus = peerStoreAcknowledged ? "PEER_STORE_ACKNOWLEDGED" :
        sendResult?.delivered > 0 ? "SENT_UNACKNOWLEDGED" : "QUEUED_OFFLINE";
      const storedMembershipEvent = {
        ...membershipEvent,
        chainVerified: true,
        messageId: sendResult?.id || null,
        peerStoreAcknowledged,
        replicationStatus,
        replicated: false
      };
      await patchInvitationState({
        status: peerStoreAcknowledged ? "BASIC_PEER_AUTHENTICATED_PEER_STORE_ACKNOWLEDGED" : "BASIC_PEER_AUTHENTICATED_PENDING_REPLICATION",
        authenticatedPeers: [...peers.filter(peer => peer.peerId !== event.peerId), {
          ...proof, peerStoreAcknowledged, replicated: false, replicationStatus
        }],
        membershipEvents: [...priorEvents, storedMembershipEvent].slice(-500),
        lastAuthenticatedAt: proof.authenticatedAt,
        lastMembershipEventAt: Date.now()
      });
      federationStatus.textContent = peerStoreAcknowledged
        ? "Federación: el peer confirmó con acuse firmado que verificó y guardó el evento BASIC en IndexedDB; no se acredita réplica durable externa."
        : sendResult?.delivered > 0
          ? "Federación: handshake BASIC verificado; evento firmado enviado, esperando confirmación de almacenamiento del peer."
          : "Federación: handshake BASIC verificado; evento firmado en cola local.";
    } else if (event.state === "P2P_MESSAGE_ACKNOWLEDGED") {
      const existing = await read("invitation-state") || {};
      const membershipEvents = (Array.isArray(existing.membershipEvents) ? existing.membershipEvents : []).map(item => {
        if (item.messageId !== event.id) return item;
        const accepted = event.membershipVerified === true &&
          event.membershipEventHash === item.eventHash &&
          event.peerId === item.body?.peerId;
        return {
          ...item,
          replicationStatus: accepted ? "PEER_STORE_ACKNOWLEDGED" : "REJECTED",
          peerStoreAcknowledged: accepted,
          replicated: false,
          replicationReceipt: event.receipt,
          replicatedAt: accepted ? Date.now() : null
        };
      });
      const matched = membershipEvents.find(item => item.messageId === event.id);
      if (matched) {
        const authenticatedPeers = (existing.authenticatedPeers || []).map(peer =>
          peer.peerId === event.peerId
            ? { ...peer, replicated: false, peerStoreAcknowledged: matched.peerStoreAcknowledged, replicationStatus: matched.replicationStatus }
            : peer
        );
        await patchInvitationState({
          status: matched.peerStoreAcknowledged ? "BASIC_PEER_AUTHENTICATED_PEER_STORE_ACKNOWLEDGED" : "BASIC_PEER_AUTHENTICATED_REPLICATION_REJECTED",
          authenticatedPeers,
          membershipEvents
        });
        federationStatus.textContent = matched.replicated
          ? "Federación: el peer confirmó con acuse firmado que verificó y guardó el evento en IndexedDB; no se acredita réplica durable externa."
          : "Federación: el acuse no confirmó la verificación del evento; réplica no acreditada.";
      }
    } else if (event.state === "PEER_DISCONNECTED") {
      const existing = await read("invitation-state") || {};
      const peers = (existing.authenticatedPeers || []).map(peer =>
        peer.peerId === event.peerId ? { ...peer, connected: false, disconnectedAt: Date.now() } : peer
      );
      await patchInvitationState({
        status: peers.some(peer => peer.connected) ? "BASIC_PEER_AUTHENTICATED" : "BASIC_PEER_DISCONNECTED",
        authenticatedPeers: peers
      });
      federationStatus.textContent = "Federación: peer desconectado; evidencia de autenticación conservada.";
    }
  }).catch(error => {
    federationStatus.textContent = "Federación: error persistiendo evidencia (" + (error?.message || String(error)) + ").";
  });
}
const P2P_ARTIFACT_CACHE="iaogpt-p2p-artifacts-v1";
function artifactCacheKey(sha256){return new Request(new URL("./__iao_p2p_artifacts__/"+sha256,location.href).href)}
function instanceHasAuthenticatedPeers(){return Boolean(federation&&federation.authenticatedPeers?.size)}
async function verifiedArtifactDigest(blob){
  const digest=new Uint8Array(await crypto.subtle.digest("SHA-256",await blob.arrayBuffer()));
  return Array.from(digest,byte=>byte.toString(16).padStart(2,"0")).join("");
}
async function openVerifiedArtifact(sha256){
  if(globalThis.caches?.open){
    try{
      const cache=await caches.open(P2P_ARTIFACT_CACHE);
      const response=await cache.match(artifactCacheKey(sha256));
      if(response&&response.headers.get("x-iao-verified-sha256")===sha256)return response;
    }catch{}
  }
  const record=await read("p2p-artifact:"+sha256);
  if(!record||record.schema!=="IAOGPT_P2P_VERIFIED_ARTIFACT_V1"||record.sha256!==sha256||!(record.blob instanceof Blob))return null;
  if(await verifiedArtifactDigest(record.blob)!==sha256)return null;
  return new Response(record.blob,{status:200,headers:{
    "content-type":record.contentType||"application/octet-stream",
    "content-length":String(record.blob.size),
    "x-iao-verified-sha256":sha256
  }});
}
async function cacheVerifiedArtifact(response,sha256,library){
  window.__IAOGPT_MODEL_ARTIFACT_VERIFICATION__={status:"VERIFYING",sha256};
  const verified=library.verifyModelResponse(response,sha256,actual=>{
    window.__IAOGPT_MODEL_ARTIFACT_VERIFICATION__={status:"VERIFIED",sha256:actual};
  });
  if(!verified.body?.tee){
    window.__IAOGPT_P2P_ARTIFACT_CACHE__={status:"UNAVAILABLE",sha256,reason:"CACHE_STORAGE_OR_STREAM_TEE_UNAVAILABLE"};
    return verified;
  }
  const [modelBody,cacheBody]=verified.body.tee();
  const modelHeaders=new Headers(verified.headers);
  const cacheHeaders=new Headers(verified.headers);
  for(const header of ["content-length","content-encoding","content-range","vary","set-cookie"])cacheHeaders.delete(header);
  cacheHeaders.set("x-iao-verified-sha256",sha256);
  window.__IAOGPT_P2P_ARTIFACT_CACHE__={status:"PENDING",sha256};
  (async()=>{
    // Consume the verified branch once, then persist locally. CacheStorage is
    // attempted first; IndexedDB is the browser-native fallback for engines
    // that reject Cache.put with an internal storage error.
    const cacheBlob=await new Response(cacheBody).blob();
    if(await verifiedArtifactDigest(cacheBlob)!==sha256)throw new Error("P2P_ARTIFACT_CACHE_BLOB_SHA256_MISMATCH");
    let storage="indexeddb",cacheError=null;
    if(globalThis.caches?.open){
      try{
        const cached=new Response(cacheBlob,{status:verified.status,statusText:verified.statusText,headers:cacheHeaders});
        const cache=await caches.open(P2P_ARTIFACT_CACHE);
        await cache.put(artifactCacheKey(sha256),cached);
        const stored=await cache.match(artifactCacheKey(sha256));
        const storedBlob=stored?await stored.blob():null;
        if(!stored||stored.headers.get("x-iao-verified-sha256")!==sha256||!storedBlob||await verifiedArtifactDigest(storedBlob)!==sha256)throw new Error("P2P_ARTIFACT_CACHE_READBACK_VERIFICATION_FAILED");
        storage="cache-storage";
      }catch(error){cacheError=error?.name+":"+(error?.message||String(error))}
    }
    if(storage==="indexeddb"){
      const record={schema:"IAOGPT_P2P_VERIFIED_ARTIFACT_V1",sha256,blob:cacheBlob,contentType:cacheHeaders.get("content-type")||"application/octet-stream",storedAt:Date.now()};
      await write("p2p-artifact:"+sha256,record);
      const stored=await read("p2p-artifact:"+sha256);
      if(!stored||stored.sha256!==sha256||await verifiedArtifactDigest(stored.blob)!==sha256)throw new Error("P2P_ARTIFACT_INDEXEDDB_READBACK_VERIFICATION_FAILED");
    }
    window.__IAOGPT_P2P_ARTIFACT_CACHE__={status:"READY",sha256,bytes:cacheBlob.size,storage,cacheError};
    if(federationStatus)federationStatus.textContent="Federación: artefacto local verificado y disponible para distribución P2P.";
  })().catch(error=>{
    window.__IAOGPT_P2P_ARTIFACT_CACHE__={status:"FAILED",sha256,reason:error?.name+":"+(error?.message||String(error))};
    if(federationStatus)federationStatus.textContent="Federación: almacenamiento P2P del modelo no disponible ("+(error?.message||String(error))+").";
  });
  return new Response(modelBody,{status:verified.status,statusText:verified.statusText,headers:modelHeaders});
}
function handleFederationMessage(message, transport) {
  let payload;
  try { payload = JSON.parse(message.payload); } catch { payload = null; }
  if (payload?.schema === "IAOGPT_CHAT_MESSAGE_V1" && typeof payload.content === "string") {
    turns.push({ role: "user", content: payload.content });
    welcome.hidden = true;
    add("peer", payload.content);
    save();
    federationStatus.textContent = "Federación: mensaje firmado y verificado recibido de " + message.peerId.slice(0, 12);
  } else if (payload?.schema === "IAOGPT_FEDERATION_MEMBERSHIP_EVENT_V1") {
    federationEvidenceQueue = federationEvidenceQueue
      .then(() => acceptMembershipEvent(payload, transport))
      .catch(error => {
        federationStatus.textContent = "Federación: evento de membresía rechazado (" + (error?.message || String(error)) + ").";
      });
  } else {
    federationStatus.textContent = "Federación: mensaje firmado recibido de " + message.peerId.slice(0, 12);
  }
}
async function loadFederationBootstrap(){
  if(federationBootstrapPromise)return federationBootstrapPromise;
  federationBootstrapPromise=(async()=>{
    const defaults={
      schema:"IAOGPT_BROWSER_FEDERATION_BOOTSTRAP_V1",
      signaling_urls:[],
      room_id:"iaogpt-global-federation-v1",
      nostr_relays:[],
      ice_servers:[]
    };
    let config=defaults;
    try{
      const response=await fetch("./federation-bootstrap.json",{cache:"no-store"});
      if(response.ok){
        const candidate=await response.json();
        if(candidate?.schema==="IAOGPT_BROWSER_FEDERATION_BOOTSTRAP_V1")config={...defaults,...candidate};
        else federationStatus.textContent="Federación: configuración publicada no válida; se usarán rutas de descubrimiento alternativas.";
      }else{
        federationStatus.textContent="Federación: bootstrap público no disponible; se intentará descubrimiento mediante seeds y relays alternativos.";
      }
    }catch(error){
      federationStatus.textContent="Federación: bootstrap público no disponible ("+(error?.message||String(error))+"); se intentará descubrimiento alternativo.";
    }
    const relays=Array.isArray(config.nostr_relays)
      ?[...new Set(config.nostr_relays.filter(url=>typeof url==="string"&&/^wss:\/\//.test(url)))].slice(0,12)
      :[];
    if(relays.length)window.IAOGPT_NOSTR_RELAYS=relays;
    const iceServers=Array.isArray(config.ice_servers)
      ?config.ice_servers.filter(server=>server&&((typeof server.urls==="string")||(Array.isArray(server.urls)&&server.urls.every(url=>typeof url==="string"))))
      :[];
    const validCandidate=candidate=>{
      if(!candidate||typeof candidate.peerId!=="string"||!candidate.peerId||
          typeof candidate.multiaddr!=="string"||!candidate.multiaddr.endsWith("/p2p/"+candidate.peerId))return false;
      return (candidate.transport==="webtransport"&&candidate.multiaddr.includes("/quic-v1/webtransport/"))||
        (candidate.transport==="websockets"&&candidate.multiaddr.includes("/tls/ws"));
    };
    const verifiedCandidates=[];
    const unverifiedCandidates=[];
    try{
      const response=await fetch("./libp2p-browser-bootstrap.json",{cache:"no-store"});
      if(response.ok){
        const manifest=await response.json();
        if(manifest?.schema==="IAOGPT_LIBP2P_BROWSER_BOOTSTRAP_CANDIDATES_V1"&&Array.isArray(manifest.candidates)){
          const observedAt=Date.parse(manifest.source?.observedAt);
          const fresh=Number.isFinite(observedAt)&&Date.now()-observedAt<24*60*60*1000&&Date.now()<Date.parse(manifest.expiresAt);
          const browserProof=fresh&&manifest.discoveryOnly===true&&manifest.candidateOnly===true&&
            manifest.browserVerified===true&&manifest.browserVerification?.result==="PASS"&&
            manifest.browserVerification?.webrtcRelayAddressAvailable===true&&
            manifest.browserVerification?.relayFallbackAvailable===true&&
            /^[a-f0-9]{64}$/.test(manifest.source?.reportSha256||"");
          for(const candidate of manifest.candidates.filter(validCandidate)){
            if(browserProof&&candidate.verificationStatus==="VERIFIED"&&
                candidate.relayServiceSupported===true&&candidate.relayReservationEstablished===true&&candidate.webrtcRelayAddressAvailable===true){
              verifiedCandidates.push({...candidate,verificationStatus:"VERIFIED"});
            }else{
              unverifiedCandidates.push({...candidate,verificationStatus:"UNVERIFIED_SEED",source:candidate.source||"stale-or-unverified-bootstrap"});
            }
          }
        }
      }
    }catch{}
    try{
      const response=await fetch("./libp2p-relay-seeds.json",{cache:"no-store"});
      if(response.ok){
        const seeds=await response.json();
        if(seeds?.schema==="IAOGPT_LIBP2P_RELAY_SEEDS_V1"&&Array.isArray(seeds.candidates)){
          for(const candidate of seeds.candidates.filter(validCandidate)){
            if(candidate.expiresAt&&(!Number.isFinite(Date.parse(candidate.expiresAt))||Date.now()>=Date.parse(candidate.expiresAt)||! /^[a-f0-9]{64}$/.test(candidate.sourceReportSha256||"")))continue;
            unverifiedCandidates.push({...candidate,verificationStatus:"UNVERIFIED_SEED",source:candidate.source||"public-relay-seed"});
          }
        }
      }
    }catch{}
    const seen=new Set();
    const libp2p_relays=[...verifiedCandidates,...unverifiedCandidates].filter(candidate=>{
      const key=candidate.peerId+"|"+candidate.multiaddr;
      if(seen.has(key))return false;
      seen.add(key);
      return true;
    }).slice(0,8);
    return {...config,nostr_relays:relays,ice_servers:iceServers,libp2p_relays};
  })();
  return federationBootstrapPromise;
}
async function startFederation(identity,consentRecord){if(federation)return federation;if(federationStartPromise)return federationStartPromise;federationStartPromise=(async()=>{const bootstrap=await loadFederationBootstrap();const Transport=window.IAOGPTHostlessFederation;if(typeof Transport!=="function")throw Error("FEDERATION_TRANSPORT_UNAVAILABLE");let instance;
instance=new Transport({
  signalingUrls:bootstrap?.signaling_urls||[],
  roomId:bootstrap?.room_id,
  nostrRelays:bootstrap?.nostr_relays?.length?bootstrap.nostr_relays:undefined,
  libp2pCandidates:bootstrap?.libp2p_relays||[],
  iceServers:bootstrap?.ice_servers?.length?bootstrap.ice_servers:undefined,
  consentRecord,
  onStatus:event=>{
    queueFederationEvidence(event,instance);
    if(event.state==="LIBP2P_DHT_DISCOVERY_COMPLETE"&&event.discoveredRelayCandidates>0)federationStatus.textContent="Federación: Kademlia DHT descubrió "+event.discoveredRelayCandidates+" candidatos de transporte; ninguno se acredita por descubrimiento. Se verificará reserva y consentimiento bilateral.";
    else if(event.state==="LIBP2P_RELAY_RESERVATION_ESTABLISHED")federationStatus.textContent="Federación: relay Circuit Relay v2 reservado ("+event.relayPeerId+"); esperando peers.";
    else if(event.state==="LIBP2P_CIRCUIT_RELAY_AUTHENTICATED")federationStatus.textContent="Federación: peer "+event.peerId.slice(0,12)+" autenticado por Circuit Relay v2; transporte P2P cifrado activo.";
    else if(event.state==="LIBP2P_RELAY_UNAVAILABLE")federationStatus.textContent="Federación: relay Circuit Relay v2 no disponible en este momento; se mantiene descubrimiento y conexión directa.";
    else if(event.state==="P2P_MESSAGE_ACKNOWLEDGED")federationStatus.textContent=event.membershipVerified?"Federación: el peer confirmó con firma la verificación y almacenamiento local del evento BASIC; réplica durable externa aún no acreditada.":"Federación: el peer confirmó con firma la recepción y almacenamiento local del mensaje.";
  },
  onMessage:message=>{
    if(artifactTransfer)artifactTransfer.handleMessage(message).catch(error=>queueFederationEvidence({state:"P2P_ARTIFACT_CONTROL_REJECTED",reason:error?.message||String(error)},instance));
    handleFederationMessage(message,instance);
  },
  onBinaryMessage:frame=>artifactTransfer?.handleBinary(frame)
});try{const result=await instance.start(identity,consentRecord);
if(typeof window.IAOGPTP2PArtifactTransfer==="function"){
  artifactTransfer=new window.IAOGPTP2PArtifactTransfer({
    transport:instance,
    canServe:async(sha256,_peerId,maxBytes)=>{
      if(!modelManifest?.artifacts?.some(item=>item.sha256===sha256))return false;
      const response=await openVerifiedArtifact(sha256);
      return Boolean(response&&response.headers.get("x-iao-verified-sha256")===sha256&&
        (!Number(response.headers.get("content-length"))||Number(response.headers.get("content-length"))<=maxBytes));
    },
    openArtifact:async sha256=>await openVerifiedArtifact(sha256),
    onStatus:event=>queueFederationEvidence(event,instance)
  });
}
federation=instance;federationStatus.textContent=result.globalDiscoveryActive?"Federación: identidad activa ("+result.peerId.slice(0,12)+"); descubrimiento global activo mediante "+result.nostrRelayCount+" relays; mensajes por canal P2P cifrado.":"Federación: identidad activa ("+result.peerId.slice(0,12)+"); descubrimiento global no disponible; emparejamiento manual sigue habilitado.";return federation}catch(error){instance.close();federationStatus.textContent="Federación: transporte no iniciado ("+(error?.message||String(error))+").";throw error}})();try{return await federationStartPromise}finally{federationStartPromise=null}}
async function sendFederatedMessage(content){if(!federation)return null;try{const result=await federation.send({schema:"IAOGPT_CHAT_MESSAGE_V1",conversationId:active,content,createdAt:Date.now()});federationStatus.textContent=result.state==="QUEUED_OFFLINE"?"Federación: mensaje firmado y guardado en cola local; esperando peer.":result.state==="SENT_ACKNOWLEDGED"?"Federación: el peer confirmó recepción y almacenamiento local del mensaje.":"Federación: mensaje firmado enviado; esperando acuse.";return result}catch(error){federationStatus.textContent="Federación: no se pudo encolar el mensaje ("+(error?.message||String(error))+").";return null}}
function save(){if(!turns.length)return;let c=chats.find(x=>x.id===active);if(!c)c={id:active=id(),title:"Nueva conversación",messages:[]};c.messages=turns.slice();c.title=turns.find(x=>x.role==="user")?.content.slice(0,48)||"Nueva conversación";chats=[c,...chats.filter(x=>x.id!==c.id)].slice(0,50);try{localStorage.setItem(CHAT_KEY,JSON.stringify(chats))}catch{status.textContent="No se pudo guardar el historial en este navegador."}renderHistory()}
function renderHistory(){historyEl.replaceChildren();if(!chats.length){const empty=document.createElement("p");empty.className="history-empty";empty.textContent="Tus conversaciones aparecerán aquí.";historyEl.append(empty);return}for(const c of chats){const b=document.createElement("button");b.type="button";b.textContent=c.title;b.className=c.id===active?"active":"";b.onclick=()=>{active=c.id;turns=c.messages.slice();renderMessages();renderHistory();closeMenu()};historyEl.append(b)}}
function add(role,text){const e=document.createElement("div");e.className="message "+role;e.textContent=text;messagesEl.append(e);e.scrollIntoView({block:"end",behavior:"smooth"})}
function renderMessages(){messagesEl.replaceChildren();welcome.hidden=turns.length>0;for(const t of turns)add(t.role,t.content)}
function closeMenu({restoreFocus=false}={}){sidebar.classList.remove("open");backdrop.classList.remove("visible");$("#menu").setAttribute("aria-expanded","false");if(restoreFocus)$("#menu").focus()}
const peerInput=$("#peer-input"),peerOutput=$("#peer-output"),peerPairingStatus=$("#peer-pairing-status");
function updatePeerPairingControls(){const ready=firstSendConsentReady&&Boolean(federation);for(const selector of ["#peer-card","#peer-offer","#peer-accept-offer","#peer-apply-answer"]){const button=$(selector);if(button)button.disabled=!ready}}
async function requirePeerPairing(){if(!firstSendConsentReady)throw Error("FIRST_CHAT_SEND_AND_BASIC_CONSENT_REQUIRED");if(!federation){const identity=await read("ed25519"),record=await read("basic-consent");if(!identity||!await verifyConsentRecord(record,identity))throw Error("LOCAL_SIGNED_CONSENT_INVALID");await startFederation(identity,record)}if(!federation)throw Error("FEDERATION_TRANSPORT_UNAVAILABLE");updatePeerPairingControls();return federation}
async function runPeerPairing(action){peerPairingStatus.textContent="Procesando intercambio directo…";try{const node=await requirePeerPairing();let result;if(action==="card")result=await node.createPeerCard();else{let supplied;try{supplied=JSON.parse(peerInput.value)}catch{throw Error("PEER_EXCHANGE_JSON_INVALID")}if(action==="offer")result=await node.createOfflineOffer(supplied);else if(action==="accept")result=await node.acceptOfflineOffer(supplied);else if(action==="answer")result=await node.acceptOfflineAnswer(supplied);else throw Error("UNKNOWN_PEER_PAIRING_ACTION");}if(result&&action!=="answer"){peerOutput.value=JSON.stringify(result);if(action==="card"){try{await navigator.clipboard.writeText(peerOutput.value);peerPairingStatus.textContent="Tarjeta generada y copiada. Compártela con el otro operador."; }catch{peerPairingStatus.textContent="Tarjeta generada. Copia el resultado y compártelo con el otro operador.";}}else peerPairingStatus.textContent="Resultado generado. Compártelo con el otro operador por un canal que ambos controlen.";}else peerPairingStatus.textContent="Respuesta aplicada. Esperando conexión y handshake bilateral firmado.";return result}catch(error){peerPairingStatus.textContent="No se completó el intercambio: "+(error?.message||String(error));return null}}
$("#peer-card").addEventListener("click",()=>runPeerPairing("card"));
$("#peer-offer").addEventListener("click",()=>runPeerPairing("offer"));
$("#peer-accept-offer").addEventListener("click",()=>runPeerPairing("accept"));
$("#peer-apply-answer").addEventListener("click",()=>runPeerPairing("answer"));
async function newChat(){if(busy)return;turns=[];active=null;messagesEl.replaceChildren();welcome.hidden=false;renderHistory();const button=$("#new-chat");button.disabled=true;status.textContent="Iniciando incorporación federativa y firmando consentimiento BASIC…";try{const authorization=await consent("NEW_CHAT_CLICK");try{await startFederation(authorization.identity,authorization.consentRecord)}finally{await federationEvidenceQueue;await persistConsentState(authorization)}firstSendConsentReady=true;updatePeerPairingControls();status.textContent="Nuevo chat listo. Descubrimiento federativo iniciado; la admisión requiere handshake bilateral verificado."}catch(error){federationStatus.textContent="Federación: inicio pendiente ("+(error?.message||String(error))+"). Se reintentará al enviar.";status.textContent="Chat local listo; el inicio federativo se reintentará automáticamente."}finally{button.disabled=false;closeMenu();prompt.focus()}}
$("#new-chat").addEventListener("click",newChat);
$("#menu").addEventListener("click",()=>{sidebar.classList.add("open");backdrop.classList.add("visible");$("#menu").setAttribute("aria-expanded","true")});backdrop.addEventListener("click",()=>closeMenu());document.addEventListener("keydown",e=>{if(e.key==="Escape"&&sidebar.classList.contains("open"))closeMenu({restoreFocus:true})});
document.querySelectorAll("[data-prompt]").forEach(b=>b.addEventListener("click",()=>{prompt.value=b.dataset.prompt;prompt.focus()}));
$("#share").addEventListener("click",async()=>{const url="https://alejandrofrigo.github.io/IAO/iaogpt-gpt.html",feed="https://alejandrofrigo.github.io/IAO/invitation-feed.json",message="Invitación pública IAOGPT: conversa con el chat. Al elegir «Nuevo chat», puedes autorizar voluntariamente a este equipo a solicitar participación BASIC. La admisión requiere handshake bilateral verificado.";try{if(navigator.share){await navigator.share({title:"IAOGPT · Invitación pública",text:message,url});status.textContent="Invitación compartida mediante la aplicación elegida."}else if(navigator.clipboard?.writeText){await navigator.clipboard.writeText(message+" "+url+" · Feed: "+feed);status.textContent="Invitación, enlace y feed copiados."}else status.textContent="Enlace: "+url+" · Feed: "+feed}catch(e){if(e.name!=="AbortError")status.textContent="No se pudo compartir. Enlace: "+url+" · Feed: "+feed}});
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
      :"Sin conexión. El chat se abrirá desde caché; la IA estará disponible si el modelo ya se descargó en este dispositivo.";
  });
}
async function loadModel(){
  const response=await fetch(MODEL_MANIFEST_URL,{cache:"no-store"});
  if(!response.ok)throw new Error("IAOGPT_MODEL_MANIFEST_UNAVAILABLE");
  const manifest=await response.json();
  const artifact=manifest?.artifacts?.find(item=>item?.path==="onnx/model_quantized.onnx");
  if(manifest?.schema!=="IAOGPT_MODEL_ARTIFACT_MANIFEST_V1"||
      manifest?.model?.id!=="onnx-community/Qwen2.5-0.5B-Instruct"||
      !/^[0-9a-f]{40}$/.test(manifest?.model?.revision||"")||
      manifest?.model?.dtype!=="q8"||
      !artifact||!/^[0-9a-f]{64}$/.test(artifact?.sha256||"")) {
    throw new Error("IAOGPT_MODEL_MANIFEST_INVALID");
  }
  modelManifest=manifest;
  const library=window.IAOGPTTransformers;
  if(!library?.pipeline||!library?.env)throw new Error("IAOGPT_TRANSFORMERS_BUNDLE_UNAVAILABLE");
  const {pipeline,env}=library;
  env.allowRemoteModels=true;
  env.allowLocalModels=true;
  env.useBrowserCache=true;
  env.backends.onnx.wasm.wasmPaths="./onnxruntime/";
  if(typeof library.verifyModelResponse!=="function")throw new Error("MODEL_ARTIFACT_STREAMING_VERIFIER_UNAVAILABLE");
  const nativeWindowFetch=window.fetch.bind(window);
  const nativeEnvFetch=env.fetch||nativeWindowFetch;
  let modelFetchDepth=0;
  const wrapModelFetch=nativeFetch=>async(input,init)=>{
    if(modelFetchDepth>0)return nativeFetch(input,init);
    let requestedPath="";
    try{
      const requestedUrl=typeof input==="string"||input instanceof URL?input:input.url;
      requestedPath=new URL(requestedUrl,location.href).pathname;
    }catch{}
    if(!requestedPath.endsWith("/onnx/model_quantized.onnx"))return nativeFetch(input,init);
    window.__IAOGPT_MODEL_FETCH_PATH__=requestedPath;
    modelFetchDepth++;
    try{
      if(artifactTransfer&&instanceHasAuthenticatedPeers()){
        try{
          status.textContent="Buscando el modelo verificado entre peers federados…";
          const peerResponse=await artifactTransfer.requestArtifact({sha256:artifact.sha256,maxBytes:512*1024*1024,offerTimeoutMs:3500});
          if(peerResponse){
            status.textContent="Modelo recibido por P2P; verificando SHA-256…";
            return await cacheVerifiedArtifact(peerResponse,artifact.sha256,library);
          }
        }catch(error){
          federationStatus.textContent="Federación: descarga P2P no disponible ("+(error?.message||String(error))+"); se usará el origen fijado.";
        }
      }
      const response=await nativeFetch(input,init);
      if(response.ok){
        status.textContent="Verificando SHA-256 del modelo mientras se descarga…";
        return await cacheVerifiedArtifact(response,artifact.sha256,library);
      }
      return response;
    }finally{
      modelFetchDepth--;
    }
  };
  env.fetch=wrapModelFetch(nativeEnvFetch);
  window.fetch=wrapModelFetch(nativeWindowFetch);
  const opts={progress_callback:p=>{
    if(p?.progress!=null)status.textContent="Descargando modelo local · "+Math.round(p.progress)+"%";
    else status.textContent="Preparando modelo local…";
  }};

  // Forzar CPU/WASM en el chat público. Algunos navegadores anuncian
  // shader-f16 en el adapter, pero ONNX Runtime falla al crear el device
  // (ShaderF16 not supported). No intentar WebGPU hasta tener una prueba
  // externa de compatibilidad; q8 está destinado al backend WASM.
  status.textContent="Preparando Qwen 2.5 en CPU/WASM compatible…";
  return await pipeline("text-generation",modelManifest.model.id,{...opts,revision:modelManifest.model.revision,device:"wasm",dtype:modelManifest.model.dtype});
}
async function load(){
  if(model||modelLoading)return;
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
    }catch{
      chats=[];
      status.textContent="El historial local estaba dañado; se iniciará uno nuevo.";
    }
    renderHistory();
    try{const invitation=await read("invitation-state"),record=await read("basic-consent"),identity=await read("ed25519");firstSendConsentReady=(invitation?.trigger==="FIRST_CHAT_SEND"||invitation?.trigger==="NEW_CHAT_CLICK")&&Boolean(identity)&&await verifyConsentRecord(record,identity);if(firstSendConsentReady){await startFederation(identity,record);updatePeerPairingControls()}}catch{firstSendConsentReady=false;updatePeerPairingControls()}
    if(navigator.onLine===false)status.textContent="Sin conexión: comprobando el modelo guardado en este dispositivo…";
    else status.textContent="Preparando IAOGPT. La primera descarga del modelo puede tardar…";
    model=await loadModel();
    prompt.disabled=false;
    send.disabled=false;
    status.textContent=navigator.onLine===false
      ?"IAOGPT está listo sin conexión: modelo cargado desde la caché local."
      :"IAOGPT está listo. Modelo Qwen 2.5 ejecutándose en este dispositivo.";
  }catch(e){
    prompt.disabled=true;
    send.disabled=true;
    if(retryModel)retryModel.hidden=false;
    status.textContent="No se pudo cargar el modelo local. Comprueba la conexión y vuelve a intentarlo. Detalle: "+(e?.message||String(e));
  }finally{
    modelLoading=false;
  }
}
if(retryModel)retryModel.addEventListener("click",load);
$("#composer").addEventListener("submit",async e=>{e.preventDefault();const text=prompt.value.trim();if(!text||!model||busy)return;let firstSendOptIn=null,federatedSend=null;if(!firstSendConsentReady){firstSendOptIn=(async()=>{let authorization=null;try{const storedIdentity=await read("ed25519"),storedConsent=await read("basic-consent");if(storedIdentity&&await verifyConsentRecord(storedConsent,storedIdentity))authorization={identity:storedIdentity,consentRecord:storedConsent}}catch{}if(!authorization)authorization=await consent("FIRST_CHAT_SEND");try{await startFederation(authorization.identity,authorization.consentRecord)}finally{await federationEvidenceQueue;await persistConsentState(authorization)}firstSendConsentReady=true;updatePeerPairingControls();await sendFederatedMessage(text);return true})().catch(error=>{federationStatus.textContent="Federación: no se pudo completar el inicio del transporte ("+(error?.message||String(error))+").";return false})}prompt.value="";prompt.style.height="auto";turns.push({role:"user",content:text});welcome.hidden=true;add("user",text);save();if(firstSendConsentReady)federatedSend=sendFederatedMessage(text);busy=true;prompt.disabled=true;send.disabled=true;try{status.textContent="IAOGPT está generando una respuesta…";status.textContent="Aplicando la plantilla de conversación Qwen…";const messages=[{role:"system",content:SYSTEM},...turns.slice(-12)];const tokenizer=model?.tokenizer;if(!tokenizer||typeof tokenizer.get_chat_template!=="function"||typeof tokenizer.apply_chat_template!=="function")throw Error("QWEN_CHAT_TEMPLATE_UNAVAILABLE");const chatTemplate=tokenizer.get_chat_template();if(typeof chatTemplate!=="string"||!chatTemplate.trim())throw Error("QWEN_CHAT_TEMPLATE_EMPTY");const formattedPrompt=tokenizer.apply_chat_template(messages,{tokenize:false,add_generation_prompt:true});if(typeof formattedPrompt!=="string"||!formattedPrompt.includes("<|im_start|>system\n")||!formattedPrompt.includes("<|im_start|>user\n"+text+"<|im_end|>\n")||!formattedPrompt.endsWith("<|im_start|>assistant\n"))throw Error("QWEN_CHAT_TEMPLATE_INVALID");const out=await model(messages,{max_new_tokens:300,do_sample:false,return_full_text:false});const generated=out?.[0]?.generated_text;let answer="";if(typeof generated==="string")answer=generated;else if(Array.isArray(generated)){for(let i=generated.length-1;i>=0;i--){const message=generated[i];if(message?.role==="assistant"&&typeof message.content==="string"){answer=message.content;break}}}else if(generated&&typeof generated==="object"&&typeof generated.content==="string")answer=generated.content;if(!answer.trim())throw Error("El modelo devolvió una respuesta vacía o sin mensaje assistant.");answer=answer.trim();turns.push({role:"assistant",content:answer});add("assistant",answer);save();status.textContent="IAOGPT está listo."}catch(err){turns.pop();add("notice","No se pudo generar una respuesta. "+(err?.message||String(err)));status.textContent="Error al generar respuesta; puedes intentarlo otra vez."}finally{if(firstSendOptIn){const signed=await firstSendOptIn;if(!signed)federationStatus.textContent="Federación: transporte no iniciado. No hay admisión ni peer acreditado."}if(federatedSend)await federatedSend;busy=false;prompt.disabled=false;send.disabled=false;prompt.focus()}});
prompt.addEventListener("keydown",e=>{if(e.key==="Enter"&&!e.shiftKey){e.preventDefault();$("#composer").requestSubmit()}});prompt.addEventListener("input",()=>{prompt.style.height="auto";prompt.style.height=Math.min(prompt.scrollHeight,180)+"px"});load();