import { sha256 } from "@noble/hashes/sha2.js";

const toHex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");

export function verifyModelResponse(response, expectedSha256, onVerified = null) {
  if (!response || !response.ok) return response;
  if (!/^[0-9a-f]{64}$/.test(expectedSha256 || "")) {
    throw new Error("MODEL_ARTIFACT_SHA256_EXPECTED_INVALID");
  }
  if (!response.body || typeof TransformStream !== "function") {
    throw new Error("MODEL_ARTIFACT_STREAMING_VERIFICATION_UNAVAILABLE");
  }

  const hasher = sha256.create();
  const verifiedBody = response.body.pipeThrough(new TransformStream({
    transform(chunk, controller) {
      hasher.update(chunk);
      controller.enqueue(chunk);
    },
    flush() {
      const actual = toHex(hasher.digest());
      if (actual !== expectedSha256) {
        throw new Error("MODEL_ARTIFACT_SHA256_MISMATCH");
      }
      if (typeof onVerified === "function") onVerified(actual);
    }
  }));

  return new Response(verifiedBody, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers
  });
}
