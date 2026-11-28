"""Perform a real, bounded OpenAI Responses API check using runtime environment secrets.

Prints provider/model metadata only; never prints the API key or model response.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from omega.env_loader import load_env_files

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    root = ROOT
    load_env_files((root / ".env", Path.home() / ".iao-runtime.env"))
    provider = os.environ.get("MODEL_ADAPTER", "").strip().lower()
    if provider != "openai":
        print(json.dumps({"status": "blocked", "reason": "MODEL_ADAPTER_MUST_BE_OPENAI"}))
        return 2
    if not os.environ.get("MODEL_API_KEY", "").strip():
        print(json.dumps({"status": "blocked", "reason": "MODEL_API_KEY_MISSING"}))
        return 2
    model_id = os.environ.get("MODEL_ID", "").strip()
    try:
        from omega.adapters.model import adapter_from_env

        adapter = adapter_from_env(dict(os.environ))
        if adapter is None or getattr(adapter, "provider", None) != "openai":
            raise RuntimeError("OPENAI_ADAPTER_NOT_INITIALIZED")
        reply = adapter.chat([{
            "role": "user",
            "content": "Return exactly this token and nothing else: IAO_OPENAI_RUNTIME_OK",
        }])
        if not isinstance(reply, str) or not reply.strip():
            raise RuntimeError("EMPTY_PROVIDER_REPLY")
        if "IAO_OPENAI_RUNTIME_OK" not in reply:
            raise RuntimeError("OPENAI_RESPONSE_VALIDATION_FAILED")
        print(json.dumps({
            "status": "ok",
            "provider": "openai",
            "model_id": model_id,
            "response_received": True,
            "response_verified": True,
            "response_content_logged": False,
        }, sort_keys=True))
        return 0
    except Exception as exc:
        code = getattr(exc, "code", "OPENAI_RUNTIME_CHECK_FAILED")
        print(json.dumps({
            "status": "failed",
            "provider": "openai",
            "model_id": model_id,
            "error_code": str(code)[:96],
            "secret_exposed": False,
        }, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
