import assert from "node:assert/strict";
import { sha256 } from "@noble/hashes/sha2.js";
import { verifyModelResponse } from "../web/iao-model-integrity.mjs";

const toHex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
const encoder = new TextEncoder();
const chunks = [encoder.encode("IAOGPT "), encoder.encode("streaming "), encoder.encode("model integrity")];
const expected = toHex(sha256(Uint8Array.from(chunks.flatMap(chunk => [...chunk]))));
const responseFor = parts => new Response(new ReadableStream({
  start(controller) {
    for (const part of parts) controller.enqueue(part);
    controller.close();
  }
}), { status: 200, headers: { "content-type": "application/octet-stream" } });

const verified = verifyModelResponse(responseFor(chunks), expected);
assert.equal(await verified.text(), "IAOGPT streaming model integrity");

const corrupted = verifyModelResponse(responseFor(chunks), "00".repeat(32));
await assert.rejects(() => corrupted.text(), /MODEL_ARTIFACT_SHA256_MISMATCH/);

console.log("IAOGPT_STREAMING_MODEL_INTEGRITY_PASS");
