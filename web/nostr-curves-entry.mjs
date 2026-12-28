import { schnorr, secp256k1 } from "@noble/curves/secp256k1";

// Bundle cryptography with IAOGPT; do not fetch executable crypto from a CDN.
globalThis.IAOGPTNobleCurves = Object.freeze({ schnorr, secp256k1 });
