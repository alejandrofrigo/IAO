// Browser-side verifier. Unsupported WebCrypto Ed25519 fails closed.
const decode = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const canonical = obj => { if (Array.isArray(obj)) return "["+obj.map(canonical).join(",")+"]"; if (obj && typeof obj==="object") return "{"+Object.keys(obj).sort().map(k=>JSON.stringify(k)+":"+canonical(obj[k])).join(",")+"}"; return JSON.stringify(obj); };
export async function verifyEnvelope(envelope) {
  if (!crypto?.subtle || !envelope?.body) throw new Error("BROWSER_CRYPTO_OR_ENVELOPE_UNAVAILABLE");
  const key=await crypto.subtle.importKey("raw",decode(envelope.publicKey),{name:"Ed25519"},false,["verify"]);
  if (!await crypto.subtle.verify({name:"Ed25519"},key,decode(envelope.signature),new TextEncoder().encode(canonical(envelope.body)))) throw new Error("INVALID_ED25519_SIGNATURE");
  return envelope.body;
}
export async function verifyLeaseAndConsent({lease,consent,expectedPeerId,capability,revocationEpoch,minimumFencingToken=0,now=Date.now()}) {
  const l=await verifyEnvelope(lease),c=await verifyEnvelope(consent);
  if(l.kind!=="lease"||l.holderPeerId!==expectedPeerId||l.capability!==capability) throw new Error("LEASE_BINDING_REJECTED");
  if(!Number.isSafeInteger(l.fencingToken)||l.fencingToken<minimumFencingToken) throw new Error("STALE_FENCING_TOKEN");
  if(l.expiresAt<=now||c.expiresAt<=now||c.revocationEpoch!==revocationEpoch) throw new Error("LEASE_OR_CONSENT_EXPIRED_OR_REVOKED");
  if(c.subjectPeerId!==expectedPeerId||!c.capabilities.includes(capability)||c.policyDigest!==l.policyDigest) throw new Error("CONSENT_BINDING_REJECTED");
  const consentDigest=[...new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(canonical(consent.body))))].map(x=>x.toString(16).padStart(2,"0")).join("");
  if(l.consentDigest!=="sha256:"+consentDigest && l.consentDigest!==consentDigest) throw new Error("LEASE_CONSENT_BINDING_MISMATCH");
  return {lease:l,consent:c};
}
export async function verifyCheckpointDigest(bytes,expectedHex) {
 const digest=[...new Uint8Array(await crypto.subtle.digest("SHA-256",bytes))].map(x=>x.toString(16).padStart(2,"0")).join("");
 if(digest!==expectedHex) throw new Error("CHECKPOINT_CONTENT_ADDRESS_MISMATCH"); return "sha256:"+digest;
}
