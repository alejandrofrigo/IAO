"""Independent Python libp2p GPT provider for the Android emulator UI test."""

import hashlib
import json
import os

import torch
import trio
from transformers import AutoModelForCausalLM, AutoTokenizer
from multiaddr import Multiaddr
from libp2p import new_host
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.libp2p_federation import (
    make_local_gpt_reasoning_handler,
    register_protocol,
)


class AndroidUiTestProvider:
    model_id = "distilgpt2"

    def __init__(self):
        torch.set_num_threads(2)
        self.tokenizer = AutoTokenizer.from_pretrained(self.model_id)
        self.model = AutoModelForCausalLM.from_pretrained(self.model_id)
        self.model.eval()
        print(
            "IAOGPT_ANDROID_LIVE_GPT_MODEL_LOADED",
            self.model_id,
            "revision=" + str(getattr(self.model.config, "_commit_hash", "unknown")),
            flush=True,
        )

    def chat(self, messages):
        expected = [{
            "role": "user",
            "content": "IAOGPT Android UI end-to-end verification",
        }]
        if messages != expected:
            raise ValueError("ANDROID_UI_GPT_PROMPT_MISMATCH")
        inputs = self.tokenizer(
            messages[0]["content"], return_tensors="pt", truncation=True, max_length=256
        )
        with torch.inference_mode():
            generated = self.model.generate(
                **inputs, max_new_tokens=24, do_sample=False,
                pad_token_id=self.tokenizer.eos_token_id,
            )
        output = self.tokenizer.decode(
            generated[0][inputs["input_ids"].shape[1]:],
            skip_special_tokens=True,
        ).strip()
        if not output:
            raise RuntimeError("ANDROID_LIVE_GPT_EMPTY_OUTPUT")
        digest = hashlib.sha256(output.encode("utf-8")).hexdigest()
        print(
            "IAOGPT_ANDROID_LIVE_GPT_INFERENCE_EXECUTED",
            "model=" + self.model_id,
            "output_chars=" + str(len(output)),
            "output_sha256=" + digest,
            flush=True,
        )
        return "IAOGPT_ANDROID_UI_GPT_RESPONSE_VERIFIED " + output


async def serve():
    host = new_host()
    signing_key = Ed25519PrivateKey.generate()
    async with host.run(listen_addrs=[Multiaddr("/ip4/0.0.0.0/tcp/0")]):
        register_protocol(
            host,
            signing_key,
            ["llm.reasoning"],
            consent=True,
            local_compute_opt_in=True,
            reasoning_handler=make_local_gpt_reasoning_handler(AndroidUiTestProvider()),
        )
        addresses = host.get_addrs()
        if not addresses:
            raise RuntimeError("ANDROID_UI_PROVIDER_LISTEN_ADDRESS_MISSING")
        raw = str(addresses[0])
        try:
            port = raw.split("/tcp/", 1)[1].split("/", 1)[0]
        except IndexError as exc:
            raise RuntimeError(f"ANDROID_UI_PROVIDER_INVALID_LISTEN_ADDRESS: {raw}") from exc
        peer_id = str(host.get_id())
        # Android Emulator reaches the host runner through this documented bridge address.
        multiaddr = f"/ip4/10.0.2.2/tcp/{port}/p2p/{peer_id}"
        ready_path = os.environ["IAO_ANDROID_GPT_PROVIDER_READY_FILE"]
        with open(ready_path, "w", encoding="utf-8") as ready:
            json.dump({"multiaddr": multiaddr, "peer_id": peer_id}, ready)
        print(f"ANDROID_UI_GPT_PROVIDER_READY peer_id={peer_id} multiaddr={multiaddr}", flush=True)
        await trio.sleep_forever()


if __name__ == "__main__":
    trio.run(serve)
