import { SimplePool } from "@nostr/tools/pool";
import {
  finalizeEvent,
  generateSecretKey,
  getPublicKey,
  verifyEvent
} from "@nostr/tools/pure";
import * as nip44Module from "@nostr/tools/nip44";

const nip44 = [
  nip44Module.nip44,
  nip44Module.default?.nip44,
  nip44Module.default,
  nip44Module
].find(value => typeof value?.v2?.encrypt === "function");

if (typeof SimplePool !== "function" ||
    typeof generateSecretKey !== "function" ||
    typeof getPublicKey !== "function" ||
    typeof finalizeEvent !== "function" ||
    typeof verifyEvent !== "function" ||
    typeof nip44?.v2?.encrypt !== "function" ||
    typeof nip44?.v2?.decrypt !== "function" ||
    typeof nip44?.v2?.utils?.getConversationKey !== "function") {
  throw new Error("IAOGPT_NOSTR_VENDOR_API_INVALID");
}

window.IAOGPT_NOSTR_TOOLS = {
  SimplePool,
  generateSecretKey,
  getPublicKey,
  finalizeEvent,
  verifyEvent,
  nip44
};