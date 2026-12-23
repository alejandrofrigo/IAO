"""Standalone ASGI entry point for an opt-in persistent IAOGPT replica peer."""
from fastapi import FastAPI

from omega.replica_server import create_replica_router

app = FastAPI(title="IAOGPT Replica Peer", version="1.0.0")
app.include_router(create_replica_router())
