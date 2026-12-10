"""Independent Python libp2p GPT provider for the Android emulator UI test."""

import json
import os

import trio
from multiaddr import Multiaddr
from libp2p import new_host
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.libp2p_federation import (
    make_local_gpt_reasoning_handler,
    register_protocol,
)


class AndroidUiTestProvider:
    model_id = "IAOGPT-ANDROID-UI-CI-PROVIDER"

    def chat(self, messages):
        expected = [{
            "role": "user",
            "content": "IAOGPT Android UI end-to-end verification",
        }]
        if messages != expected:
            raise ValueError("ANDROID_UI_GPT_PROMPT_MISMATCH")
        return "IAOGPT_ANDROID_UI_GPT_RESPONSE_VERIFIED"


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
