"""Fail-closed compatibility shim for retired legacy replica services.

The old hub exposed unauthenticated node registration and chat delegation. It
is not the production IAO API and must not be presented as a trusted federation
node. Keep liveness for deployment diagnostics; disable all legacy operations.
"""
from fastapi import FastAPI, HTTPException

app = FastAPI(title="IAO legacy hub (retired)", version="12.0.0")


@app.get("/health/live")
def live() -> dict[str, str]:
    return {"status": "live", "role": "retired_legacy_hub"}


@app.get("/v1/federation/manifest")
def retired_manifest():
    raise HTTPException(
        status_code=410,
        detail="LEGACY_HUB_RETIRED_USE_VERIFIED_IAO_FEDERATION_API",
    )


@app.post("/v1/federation/register")
def retired_registration():
    raise HTTPException(
        status_code=410,
        detail="UNAUTHENTICATED_LEGACY_REGISTRATION_DISABLED",
    )


@app.get("/v1/federation/nodes")
def retired_nodes():
    raise HTTPException(
        status_code=410,
        detail="LEGACY_NODE_INVENTORY_NOT_AUTHORITATIVE",
    )


@app.post("/v1/chat")
def retired_chat():
    raise HTTPException(
        status_code=410,
        detail="LEGACY_CHAT_DISABLED_USE_VERIFIED_IAO_API",
    )
