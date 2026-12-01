"""FastAPI adapter for the persistent IAO service.

The API delegates public sessions, conversations, chat, tasks and audit reads to
OmegaService. Production state and audit keys must be supplied by the runtime;
this module never silently creates a replacement audit identity.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse


def _runtime_token_key() -> str:
    """Use a dedicated signing secret in production; keep the dev key dev-only."""
    app_env = os.environ.get("APP_ENV", "development").strip().lower()
    if app_env == "production":
        # Sessions are issued only after OIDC identity plus root/device proof.
        key = os.environ.get("IAO_SESSION_SIGNING_KEY", "")
        if len(key) < 32:
            raise RuntimeError("PRODUCTION_SESSION_SIGNING_KEY_NOT_CONFIGURED")
        return key
    return os.environ.get("OMEGA_DEV_TOKEN_KEY", "")


@asynccontextmanager
async def _runtime_lifespan(_app):
    # Liveness-only qualification may omit secrets; in that case the API remains
    # live but readiness and service routes stay fail-closed.
    global _runtime_startup_status
    try:
        token_key = _runtime_token_key()
    except RuntimeError as exc:
        _runtime_startup_status = {"status": "blocked", "reason": str(exc)}
        if str(exc) == "PRODUCTION_SESSION_SIGNING_KEY_NOT_CONFIGURED":
            # Keep the public, read-only federation plane independently reachable.
            # This does not create an operator session or unlock private API routes.
            try:
                _ensure_federation(None)
            except Exception as federation_error:
                _runtime_startup_status = {
                    "status": "blocked",
                    "reason": "PRODUCTION_SESSION_SIGNING_KEY_NOT_CONFIGURED",
                    "federation": type(federation_error).__name__,
                }
            try:
                yield
            finally:
                for module_name, stop_name in (
                    ("omega.federation_autojoin", "stop_federation_autojoin"),
                    ("omega.federation_discovery", "stop_federation_discovery"),
                    ("omega.external_network", "stop_external_network"),
                ):
                    try:
                        module = __import__(module_name, fromlist=[stop_name])
                        getattr(module, stop_name)(timeout=10)
                    except Exception:
                        pass
                _federation_worker_status.update({
                    "autojoin": False, "discovery": False, "external_network": False,
                })
            return
        yield
        return
    if (len(token_key) >= 32
            and len(os.environ.get("AUDIT_HMAC_KEY", "")) >= 32):
        try:
            service = _get_service()
            _ensure_autonomous_core()
            _start_cognitive_worker(service)
            _start_construction_planner(service)
            _runtime_startup_status = {"status": "started", "reason": None}
        except Exception as exc:
            # Keep liveness available, but make startup failure observable without
            # leaking exception text, credentials, paths, or task data.
            _runtime_startup_status = {
                "status": "degraded",
                "reason": type(exc).__name__,
            }
    else:
        _runtime_startup_status = {
            "status": "blocked",
            "reason": "PERSISTENT_KEYS_NOT_CONFIGURED",
        }
    try:
        yield
    finally:
        # Stop managed workers before the API process exits.
        _stop_construction_planner(timeout=5)
        _stop_cognitive_worker(timeout=5)
        if _autonomous_core is not None:
            try:
                _autonomous_core.stop_worker(timeout=5)
            except Exception:
                pass
        # Stop every federation worker, not only the external inventory worker.
        for module_name, stop_name in (
            ("omega.federation_autojoin", "stop_federation_autojoin"),
            ("omega.federation_discovery", "stop_federation_discovery"),
            ("omega.external_network", "stop_external_network"),
        ):
            try:
                module = __import__(module_name, fromlist=[stop_name])
                getattr(module, stop_name)(timeout=10)
            except Exception:
                # Keep shutdown bounded and continue stopping the remaining workers.
                pass
        _federation_worker_status.update({
            "autojoin": False, "discovery": False, "external_network": False,
        })


app = FastAPI(title="IAO API", version="11.2.0", lifespan=_runtime_lifespan)

from apps.api.oidc_routes import router as oidc_router
app.include_router(oidc_router)
_service = None
_device_authority = None
_federation_node = None
_autonomous_core = None
_autonomous_core_status = {"enabled": False, "running": False, "recovered_tasks": 0}
_runtime_startup_status = {"status": "not_started", "reason": None}
_autonomous_core_lock = threading.Lock()
_federation_lock = threading.Lock()
_federation_worker_status = {"autojoin": False, "discovery": False, "external_network": False}
_service_lock = threading.Lock()
_cognitive_worker_lock = threading.Lock()
_cognitive_worker_stop = threading.Event()
_cognitive_worker_thread = None
_cognitive_worker_status = {
    "enabled": False, "running": False, "provider": "not_configured",
    "last_heartbeat_epoch": None,
}
_construction_planner_lock = threading.Lock()
_construction_planner_stop = threading.Event()
_construction_planner_thread = None
_construction_planner_status = {
    "enabled": False, "running": False, "last_submission": None,
    "last_error": None, "authority": "PROPOSAL_ONLY",
}

def _start_cognitive_worker(service):
    """Start one worker guardian; it restarts a dead worker thread within a bounded budget."""
    global _cognitive_worker_thread, _cognitive_worker_status
    enabled = os.environ.get("IAO_COGNITIVE_WORKER_ENABLED", "true").strip().lower()
    if enabled not in {"1", "true", "yes", "on"}:
        _cognitive_worker_status = {
            "enabled": False, "running": False, "provider": "disabled",
        }
        return False
    model = getattr(service, "model", None)
    if model is None or not callable(getattr(model, "chat", None)):
        _cognitive_worker_status = {
            "enabled": True, "running": False, "provider": "not_configured",
            "guardian_running": False, "worker_running": False,
        }
        try:
            service.store.audit(
                "system", "COGNITIVE_WORKER_NOT_STARTED", "cognitive_queue",
                reason="MODEL_ADAPTER_UNAVAILABLE",
            )
        except Exception:
            pass
        return False
    with _cognitive_worker_lock:
        if _cognitive_worker_thread is not None and _cognitive_worker_thread.is_alive():
            _cognitive_worker_stop.clear()
            _cognitive_worker_status.update({
                "enabled": True, "running": True, "guardian_running": True,
                "provider": getattr(model, "provider", "configured_adapter"),
            })
            return True

        from omega.cognitive_runtime import CognitiveQueue, CognitiveWorker
        try:
            lease_seconds = int(os.environ.get("IAO_COGNITIVE_LEASE_SECONDS", "90"))
        except ValueError:
            lease_seconds = 90
        lease_seconds = max(10, min(600, lease_seconds))
        try:
            poll_seconds = float(os.environ.get("IAO_COGNITIVE_POLL_SECONDS", "2"))
        except ValueError:
            poll_seconds = 2.0
        poll_seconds = max(1.0, min(30.0, poll_seconds))
        try:
            restart_limit = int(os.environ.get("IAO_COGNITIVE_GUARDIAN_MAX_RESTARTS", "3"))
        except ValueError:
            restart_limit = 3
        restart_limit = max(0, min(10, restart_limit))
        try:
            restart_window = float(os.environ.get("IAO_COGNITIVE_GUARDIAN_WINDOW_SECONDS", "300"))
        except ValueError:
            restart_window = 300.0
        restart_window = max(30.0, min(3600.0, restart_window))
        queue = CognitiveQueue(service.store)

        def report_heartbeat(_timestamp=None):
            _cognitive_worker_status["last_heartbeat_epoch"] = time.time()

        worker = CognitiveWorker(
            queue, model, worker_id="cognitive-api-" + str(os.getpid()),
            lease_seconds=lease_seconds, heartbeat_callback=report_heartbeat,
        )
        _cognitive_worker_stop.clear()

        def run_worker() -> None:
            while not _cognitive_worker_stop.is_set():
                report_heartbeat()
                if not worker.run_once():
                    _cognitive_worker_stop.wait(poll_seconds)

        def supervise_worker() -> None:
            restarts = []
            restart_count = 0
            while not _cognitive_worker_stop.is_set():
                child = threading.Thread(
                    target=run_worker, name="iao-cognitive-worker-child", daemon=True,
                )
                _cognitive_worker_status.update({
                    "worker_running": True,
                    "guardian_running": True,
                    "restart_count": restart_count,
                })
                child.start()
                while child.is_alive() and not _cognitive_worker_stop.wait(0.5):
                    pass
                if _cognitive_worker_stop.is_set():
                    # Do not orphan a live child and start a duplicate on the next
                    # lifespan. The outer guardian remains joinable until it exits.
                    child.join()
                    break
                now = time.monotonic()
                restarts = [stamp for stamp in restarts if now - stamp < restart_window]
                restarts.append(now)
                restart_count += 1
                try:
                    service.store.audit(
                        "cognitive-guardian", "COGNITIVE_WORKER_THREAD_EXITED",
                        "cognitive_queue", decision="RESTART",
                        restart_count=restart_count,
                    )
                except Exception:
                    pass
                _cognitive_worker_status.update({
                    "worker_running": False,
                    "last_worker_exit_epoch": time.time(),
                    "restart_count": restart_count,
                })
                if len(restarts) > restart_limit:
                    _cognitive_worker_status.update({
                        "guardian_state": "HALTED_RESTART_BUDGET",
                        "running": False,
                    })
                    try:
                        service.store.audit(
                            "cognitive-guardian", "COGNITIVE_WORKER_RESTART_BUDGET_EXHAUSTED",
                            "cognitive_queue", decision="HALT",
                            restarts_in_window=len(restarts),
                        )
                    except Exception:
                        pass
                    return
                delay = min(30.0, 1.0 * (2 ** max(0, len(restarts) - 1)))
                _cognitive_worker_status["guardian_state"] = "RESTART_BACKOFF"
                if _cognitive_worker_stop.wait(delay):
                    break
            _cognitive_worker_status.update({
                "worker_running": False, "guardian_running": False,
            })

        _cognitive_worker_status = {
            "enabled": True, "running": False,
            "guardian_running": False, "worker_running": False,
            "provider": getattr(model, "provider", "configured_adapter"),
            "last_heartbeat_epoch": time.time(),
            "restart_count": 0, "guardian_state": "STARTING",
        }
        _cognitive_worker_thread = threading.Thread(
            target=supervise_worker, name="iao-cognitive-guardian", daemon=True,
        )
        _cognitive_worker_thread.start()
        _cognitive_worker_status.update({
            "running": _cognitive_worker_thread.is_alive(),
            "guardian_running": _cognitive_worker_thread.is_alive(),
        })
        service.store.audit(
            "system", "COGNITIVE_WORKER_GUARDIAN_STARTED", "cognitive_queue",
            worker_id="cognitive-api-" + str(os.getpid()),
            provider=_cognitive_worker_status["provider"],
            restart_limit=restart_limit,
            restart_window_seconds=restart_window,
            lifecycle="fastapi_lifespan",
        )
        return _cognitive_worker_status["running"]



def _start_construction_planner(service):
    """Bridge read-only repository diagnostics into the durable proposal queue."""
    global _construction_planner_thread, _construction_planner_status
    enabled = os.environ.get("IAO_CONSTRUCTION_PLANNER_ENABLED", "true").strip().lower()
    model = getattr(service, "model", None)
    if enabled not in {"1", "true", "yes", "on"}:
        _construction_planner_status = {
            "enabled": False, "running": False, "authority": "PROPOSAL_ONLY",
            "reason": "DISABLED",
        }
        return False
    if model is None or not callable(getattr(model, "chat", None)):
        _construction_planner_status = {
            "enabled": True, "running": False, "authority": "PROPOSAL_ONLY",
            "reason": "MODEL_ADAPTER_UNAVAILABLE",
        }
        return False
    core = _ensure_autonomous_core()
    if core is None:
        _construction_planner_status = {
            "enabled": True, "running": False, "authority": "PROPOSAL_ONLY",
            "reason": "AUTONOMOUS_CORE_UNAVAILABLE",
        }
        return False
    with _construction_planner_lock:
        if _construction_planner_thread is not None and _construction_planner_thread.is_alive():
            _construction_planner_stop.clear()
            _construction_planner_status.update({"running": True})
            return True
        from omega.cognitive_runtime import CognitiveQueue
        from omega.construction_runtime import ConstructionPlanner

        planner = ConstructionPlanner(core, CognitiveQueue(service.store))
        try:
            interval = float(os.environ.get("IAO_CONSTRUCTION_PLANNER_INTERVAL_SECONDS", "86400"))
        except ValueError:
            interval = 3600.0
        interval = max(300.0, min(86400.0, interval))
        _construction_planner_stop.clear()

        def serve():
            while not _construction_planner_stop.is_set():
                try:
                    result = planner.run_once()
                    _construction_planner_status.update({
                        "last_submission": result,
                        "last_error": None,
                    })
                    try:
                        service.store.audit(
                            "construction-planner", "CONSTRUCTION_PROPOSAL_QUEUED",
                            result["task_id"], authority="PROPOSAL_ONLY",
                            source_report=result["source_report"],
                        )
                    except Exception:
                        pass
                except Exception as exc:
                    _construction_planner_status.update({
                        "last_error": type(exc).__name__,
                    })
                    try:
                        service.store.audit(
                            "construction-planner", "CONSTRUCTION_PLANNER_CYCLE_FAILED",
                            "daily-plan", decision="DEGRADED",
                            error_type=type(exc).__name__,
                        )
                    except Exception:
                        pass
                _construction_planner_stop.wait(interval)

        _construction_planner_status = {
            "enabled": True, "running": False, "last_submission": None,
            "last_error": None, "authority": "PROPOSAL_ONLY",
            "interval_seconds": interval,
        }
        _construction_planner_thread = threading.Thread(
            target=serve, name="iao-autonomous-construction-planner", daemon=True,
        )
        _construction_planner_thread.start()
        _construction_planner_status["running"] = _construction_planner_thread.is_alive()
        return _construction_planner_status["running"]


def _stop_construction_planner(timeout: float = 5.0):
    global _construction_planner_thread, _construction_planner_status
    with _construction_planner_lock:
        thread = _construction_planner_thread
        _construction_planner_stop.set()
    if thread is not None:
        thread.join(timeout=max(0.0, timeout))
    with _construction_planner_lock:
        running = bool(thread is not None and thread.is_alive())
        if not running:
            _construction_planner_thread = None
        _construction_planner_status = {
            **_construction_planner_status, "running": running,
        }
    return not running



def _construction_worker_process_health():
    """Read the dedicated process heartbeat from the shared persistent volume."""
    path = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao")) / (
        "autonomous-core/worker-status.json"
    )
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 32768:
            raise ValueError("STATUS_FILE_UNAVAILABLE")
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or payload.get("schema") != "iao-autonomous-worker/1":
            raise ValueError("STATUS_SCHEMA_INVALID")
        heartbeat = payload.get("heartbeat_epoch")
        if isinstance(heartbeat, bool) or not isinstance(heartbeat, (int, float)):
            raise ValueError("HEARTBEAT_INVALID")
        age = max(0.0, time.time() - heartbeat)
        running = payload.get("running") is True and age <= 90
        return {
            "status": "running" if running else "stale_or_stopped",
            "process_running": running,
            "heartbeat_age_seconds": round(age, 3),
            "model_provider": payload.get("model_provider", "not_configured"),
            "cognitive_worker_enabled": payload.get("cognitive_worker_enabled") is True,
            "construction_planner_enabled": payload.get("construction_planner_enabled") is True,
            "queue": payload.get("queue", {}),
            "authority": "PROPOSAL_ONLY",
            "source_code_writes": False,
            "tool_execution": False,
            "deployment": False,
        }
    except Exception as exc:
        return {
            "status": "unavailable",
            "process_running": False,
            "reason": type(exc).__name__,
            "authority": "PROPOSAL_ONLY",
        }


def _construction_planner_health():
    thread = _construction_planner_thread
    running = bool(thread is not None and thread.is_alive())
    return {
        **_construction_planner_status,
        "running": running,
        "authority": "PROPOSAL_ONLY",
        "source_code_writes": False,
        "tool_execution": False,
        "deployment": False,
    }


def _stop_cognitive_worker(timeout: float = 5.0):
    global _cognitive_worker_thread, _cognitive_worker_status
    with _cognitive_worker_lock:
        thread = _cognitive_worker_thread
        _cognitive_worker_stop.set()
    if thread is not None:
        thread.join(timeout=max(0.0, timeout))
    with _cognitive_worker_lock:
        running = bool(thread is not None and thread.is_alive())
        if not running:
            _cognitive_worker_thread = None
        _cognitive_worker_status = {
            **_cognitive_worker_status, "running": running,
        }
    return not running


_allowed_origins = [
    item.strip().rstrip("/")
    for item in os.environ.get(
        "IAO_CORS_ORIGINS",
        "",
    ).split(",")
    if item.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-IAO-Device-Proof"],
)


def _ensure_autonomous_core():
    """Start the persistent, read-only autonomous task worker when enabled."""
    global _autonomous_core, _autonomous_core_status
    enabled = os.environ.get("IAO_AUTONOMY_WORKER_ENABLED", "true").strip().lower()
    if enabled not in {"1", "true", "yes", "on"}:
        _autonomous_core_status = {
            "enabled": False, "running": False, "recovered_tasks": 0,
        }
        return None
    with _autonomous_core_lock:
        interval = max(10, min(
            3600, int(os.environ.get("IAO_AUTONOMY_INTERVAL_SECONDS", "30"))
        ))
        if _autonomous_core is not None:
            # A FastAPI lifespan restart may stop the worker while preserving
            # this in-process core object. Always reconcile the actual worker,
            # rather than trusting the cached object or its previous status.
            _autonomous_core.start_worker(interval=interval)
            _autonomous_core_status = {
                "enabled": True,
                "running": bool(_autonomous_core.worker and _autonomous_core.worker.is_alive()),
                "recovered_tasks": _autonomous_core_status.get("recovered_tasks", 0),
            }
            return _autonomous_core
        from omega.autonomous_core import AutonomousCore

        state_dir = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao"))
        core = AutonomousCore(state_dir / "autonomous-core")
        recovered = core.recover_interrupted_tasks()
        core.start_worker(interval=interval)
        _autonomous_core = core
        _autonomous_core_status = {
            "enabled": True, "running": bool(core.worker and core.worker.is_alive()),
            "recovered_tasks": len(recovered),
        }
        return core


def _get_device_authority():
    global _device_authority
    if _device_authority is not None:
        return _device_authority
    with _service_lock:
        if _device_authority is None:
            from omega.device_authority import DeviceAuthority

            state_dir = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao"))
            _device_authority = DeviceAuthority(
                state_dir / "device-authority.sqlite3",
                os.environ.get("IAO_DEVICE_ENROLLMENT_CODE", ""),
            )
    return _device_authority


async def _device_json(request: Request):
    try:
        payload = await request.json()
    except Exception:
        return None
    return payload if isinstance(payload, dict) else None


def _ensure_federation(service=None):
    """Create the public read-only federation plane independently of chat auth."""
    global _federation_node
    with _federation_lock:
        state_dir = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao"))
        node = _federation_node
        if node is None:
            from omega.federation import Node
            from omega.federation_identity import load_or_create_key
            from omega.federation_ledger import FederationLedger

            if service is not None:
                federation_store = service.store
                federation_registry = service.registry
            else:
                audit_key = os.environ.get("AUDIT_HMAC_KEY", "")
                if len(audit_key) < 32:
                    raise RuntimeError("FEDERATION_AUDIT_KEY_NOT_CONFIGURED")
                from omega.store import Store
                from omega.tools.knowledge_search import KnowledgeCorpus
                from omega.tools.registry import ToolRegistry, ToolSpec

                corpus_dir = Path(os.environ.get("IAO_CORPUS_DIR", "/app/knowledge"))
                corpus = KnowledgeCorpus(corpus_dir)
                federation_store = Store(
                    state_dir / "omega.db", audit_key=audit_key.encode("utf-8")
                )
                federation_registry = ToolRegistry()
                federation_registry.register(ToolSpec(
                    "knowledge.search", "1.0.0", "knowledge.search", "READ_ONLY", 5.0,
                    corpus.validate_input, corpus.run, corpus.verify,
                ))

            key = load_or_create_key(state_dir / "federation-node-ed25519.key")
            ledger = FederationLedger(
                state_dir / "federation-audit.jsonl",
                state_dir / "federation-audit.key",
            )
            node = Node(
                federation_store,
                federation_registry,
                key=key,
                peer_store_path=state_dir / "federation-peers.json",
                audit_fn=ledger.append,
            )
            ledger.append(
                "system", "FEDERATION_NODE_READY", node.node_id,
                capabilities=sorted(node.served),
            )
            _federation_node = node

        starters = (
            ("autojoin", "omega.federation_autojoin", "start_federation_autojoin"),
            ("discovery", "omega.federation_discovery", "start_federation_discovery"),
            ("external_network", "omega.external_network", "start_external_network"),
        )
        for status_key, module_name, function_name in starters:
            try:
                module = __import__(module_name, fromlist=[function_name])
                starter = getattr(module, function_name)
                if status_key == "external_network":
                    started = starter(state_dir / "external-network", fed_node=node)
                elif status_key == "autojoin":
                    started = starter(node, state_dir)
                else:
                    started = starter(state_dir)
                _federation_worker_status[status_key] = started is not False
            except Exception as exc:
                _federation_worker_status[status_key] = False
                try:
                    if service is not None:
                        service.store.audit(
                            "system", "FEDERATION_WORKER_START_FAILED",
                            status_key, error_type=type(exc).__name__,
                        )
                except Exception:
                    pass
        return node


def _get_federation_node():
    return _ensure_federation(None)


def _get_service():
    """Create the persistent service and activate federation discovery in this API process."""
    global _service
    if _service is None:
        with _service_lock:
            if _service is None:
                token_key = _runtime_token_key()
                audit_key = os.environ.get("AUDIT_HMAC_KEY", "")
                if len(token_key) < 32 or len(audit_key) < 32:
                    raise RuntimeError("PERSISTENT_AUTH_AND_AUDIT_KEYS_REQUIRED")
                from omega.server import build_service

                state_dir = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao"))
                corpus_dir = Path(os.environ.get("IAO_CORPUS_DIR", "/app/knowledge"))
                _service = build_service(state_dir, token_key, corpus_dir)
    service = _service
    try:
        _ensure_federation(service)
    except Exception as exc:
        # Federation degradation must not take down local sessions or chat.
        try:
            service.store.audit(
                "system", "FEDERATION_INITIALIZATION_FAILED",
                "local", error_type=type(exc).__name__,
            )
        except Exception:
            pass
    return service



def _federation_json(status: int, payload: dict):
    return JSONResponse(
        status_code=status,
        content=payload,
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


async def _federation_body(request: Request):
    if request.headers.get("transfer-encoding"):
        return None, _federation_json(400, {"error": "INVALID_TRANSFER_ENCODING"})
    raw_length = request.headers.get("content-length")
    try:
        length = int(raw_length) if raw_length is not None else -1
    except ValueError:
        length = -1
    from omega.federation import MAX_MSG
    if length < 0:
        return None, _federation_json(411, {"error": "CONTENT_LENGTH_REQUIRED"})
    if length > MAX_MSG:
        return None, _federation_json(413, {"error": "PAYLOAD_TOO_LARGE"})
    body = await request.body()
    if len(body) != length:
        return None, _federation_json(400, {"error": "INCOMPLETE_BODY"})
    return body, None


@app.get("/fed/v1/contract")
def federation_contract():
    try:
        node = _get_federation_node()
        return _federation_json(200, node.contract_for_self(sorted(node.served)))
    except Exception:
        return _federation_json(503, {"error": "FEDERATION_UNAVAILABLE"})


def _federation_public_origin() -> str:
    """Resolve an explicitly configured origin or the Tor-published v3 hostname."""
    origin = os.environ.get("IAO_FEDERATION_PUBLIC_ORIGIN", "").strip().rstrip("/")
    if origin:
        return origin
    hostname_file = os.environ.get("IAO_TOR_HIDDEN_SERVICE_HOSTNAME_FILE", "").strip()
    if not hostname_file:
        return ""
    path = Path(hostname_file)
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 100:
            return ""
        hostname = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        return ""
    if (len(hostname) != 62 or not hostname.endswith(".onion")
            or any(char not in "abcdefghijklmnopqrstuvwxyz234567"
                   for char in hostname[:-6])):
        return ""
    try:
        decoded = base64.b32decode(hostname[:-6].upper())
    except Exception:
        return ""
    if len(decoded) != 35 or decoded[34] != 3:
        return ""
    checksum = hashlib.sha3_256(
        b".onion checksum" + decoded[:32] + bytes([3])
    ).digest()[:2]
    if decoded[32:34] != checksum:
        return ""
    return "http://" + hostname


@app.get("/.well-known/iao-federation.json")
@app.get("/fed/v1/publication")
def federation_publication():
    try:
        node = _get_federation_node()
        origin = _federation_public_origin()
        if os.environ.get("IAO_FEDERATION_PUBLIC_PEERING", "").lower() != "true" or not origin:
            return _federation_json(404, {"error": "PUBLIC_PEERING_NOT_OFFERED"})
        from omega.federation_transport import validate_public_federation_origin
        validate_public_federation_origin(origin)
        publication = node.identity_publication(
            origin + "/fed/v1/message",
            capabilities=sorted(node.served),
            consent=True,
        )
        return _federation_json(200, publication)
    except Exception:
        return _federation_json(503, {"error": "FEDERATION_UNAVAILABLE"})


@app.get("/fed/v1/identity")
def federation_identity():
    try:
        return _federation_json(200, _get_federation_node().identity_document())
    except Exception:
        return _federation_json(503, {"error": "FEDERATION_UNAVAILABLE"})


@app.get("/fed/v1/status")
def federation_status():
    """Expose aggregate P2P health without peer addresses, secrets or trust grants."""
    try:
        node = _get_federation_node()
        from omega.external_network import network_status
        state_dir = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao"))
        discovery = network_status(state_dir / "external-network")
        workers = _federation_worker_health()
        verified_onion_peers = int(discovery.get("verified_onion_peer_count", 0))
        return _federation_json(200, {
            "protocol": "iao-federation-status",
            "version": 1,
            "node_id": node.node_id,
            "status": (
                "ONION_IDENTITY_VERIFIED_UNENROLLED"
                if verified_onion_peers else "DISCOVERING_OR_UNVERIFIED"
            ),
            "onion_service_published": (
                os.environ.get("IAO_FEDERATION_PUBLIC_PEERING", "").lower() == "true"
                and bool(_federation_public_origin())
            ),
            "candidate_count": int(discovery.get("candidate_count", 0)),
            "p2p_peer_count": int(discovery.get("p2p_peer_count", 0)),
            "protocol_peer_count": int(discovery.get("protocol_peer_count", 0)),
            "verified_onion_peer_count": verified_onion_peers,
            "external_connectivity_confirmed": (
                discovery.get("external_connectivity_confirmed") is True
            ),
            "peer_trust_confirmed": False,
            "auto_enrollment_enabled": False,
            "remote_code_execution": False,
            "private_data_access": False,
            "workers": {
                key: bool(value.get("worker_running"))
                for key, value in workers.get("workers", {}).items()
            },
            "private_chat_authentication": (
                "BLOCKED_UNTIL_OIDC_ACCEPTED"
                if os.environ.get("APP_ENV", "").strip().lower() == "production"
                else "NON_PRODUCTION"
            ),
        })
    except Exception:
        return _federation_json(503, {"error": "FEDERATION_STATUS_UNAVAILABLE"})


@app.post("/fed/v1/handshake")
async def federation_handshake(request: Request):
    try:
        node = _get_federation_node()
        body, error = await _federation_body(request)
        if error is not None:
            return error
        status, payload = node.answer_challenge(body)
        return _federation_json(status, payload)
    except Exception:
        return _federation_json(503, {"error": "FEDERATION_UNAVAILABLE"})


@app.post("/fed/v1/message")
async def federation_message(request: Request):
    try:
        node = _get_federation_node()
        body, error = await _federation_body(request)
        if error is not None:
            return error
        status, payload = node.handle(body)
        return _federation_json(status, payload)
    except Exception:
        return _federation_json(503, {"error": "FEDERATION_UNAVAILABLE"})


@app.get("/health/live")
def live() -> dict[str, str]:
    return {"status": "live"}


def _autonomous_core_health():
    """Report live worker and bounded queue metadata without exposing task payloads."""
    core = _autonomous_core
    if core is None:
        return {
            "status": "disabled_or_unavailable",
            "worker_running": False,
            "task_count": 0,
            "task_states": {},
            "recovered_tasks": _autonomous_core_status.get("recovered_tasks", 0),
        }
    try:
        snapshot = core.status()
        running = bool(snapshot.get("worker_running"))
        return {
            "status": "running_read_only" if running else "worker_stopped",
            "worker_running": running,
            "task_count": snapshot.get("task_count", 0),
            "task_states": snapshot.get("task_states", {}),
            "recovered_tasks": _autonomous_core_status.get("recovered_tasks", 0),
        }
    except Exception as exc:
        return {
            "status": "unavailable",
            "worker_running": False,
            "error_type": type(exc).__name__,
            "recovered_tasks": _autonomous_core_status.get("recovered_tasks", 0),
        }



def _federation_worker_health():
    """Report actual thread liveness; startup flags are not proof of a live worker."""
    workers = {}
    modules = (
        ("autojoin", "omega.federation_autojoin"),
        ("discovery", "omega.federation_discovery"),
        ("external_network", "omega.external_network"),
    )
    for key, module_name in modules:
        try:
            module = __import__(module_name, fromlist=["_THREAD"])
            thread = getattr(module, "_THREAD", None)
            running = bool(thread is not None and thread.is_alive())
        except Exception:
            running = False
        workers[key] = {
            "start_requested": bool(_federation_worker_status.get(key, False)),
            "worker_running": running,
        }
    verified_onion_peers = 0
    peer_connectivity_confirmed = False
    try:
        from omega.external_network import network_status
        state_dir = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao"))
        discovery = network_status(state_dir / "external-network")
        verified_onion_peers = int(discovery.get("verified_onion_peer_count", 0))
        peer_connectivity_confirmed = (
            discovery.get("external_connectivity_confirmed") is True
        )
    except Exception:
        pass
    return {
        "status": (
            "onion_identity_verified_unenrolled"
            if peer_connectivity_confirmed else
            "running_unverified" if any(
                item["worker_running"] for item in workers.values()
            ) else "not_running"
        ),
        "workers": workers,
        "verified_onion_peer_count": verified_onion_peers,
        "peer_connectivity_confirmed": peer_connectivity_confirmed,
        # Identity verification over Tor is not operator-approved federation trust.
        "peer_trust_confirmed": False,
    }

def _cognitive_worker_health():
    thread = _cognitive_worker_thread
    last = _cognitive_worker_status.get("last_heartbeat_epoch")
    age = max(0.0, time.time() - last) if isinstance(last, (int, float)) else None
    running = bool(thread is not None and thread.is_alive())
    queue_health = {
        "available": False,
        "reason": "SERVICE_NOT_INITIALIZED",
    }
    service = _service
    if service is not None:
        try:
            from omega.cognitive_runtime import CognitiveQueue
            queue_health = {
                "available": True,
                **CognitiveQueue(service.store).stats(),
            }
        except Exception as exc:
            queue_health = {
                "available": False,
                "reason": type(exc).__name__,
            }
    guardian_running = bool(
        running and _cognitive_worker_status.get("guardian_running", running)
    )
    worker_running = bool(_cognitive_worker_status.get("worker_running", False))
    heartbeat_healthy = bool(
        guardian_running and worker_running and age is not None and age <= 60
    )
    queue_healthy = bool(
        queue_health.get("available")
        and queue_health.get("expired_leases", 0) == 0
    )
    return {
        **_cognitive_worker_status,
        "running": guardian_running,
        "guardian_running": guardian_running,
        "worker_running": worker_running,
        "heartbeat_age_seconds": round(age, 3) if age is not None else None,
        "heartbeat_healthy": heartbeat_healthy,
        "queue": queue_health,
        "queue_healthy": queue_healthy,
        "operational_status": (
            "healthy" if heartbeat_healthy and queue_healthy
            else "degraded"
        ),
    }


def _network_discovery_health():
    state_dir = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao"))
    try:
        from omega.external_network import network_status
        return network_status(state_dir / "external-network")
    except Exception as exc:
        return {
            "status": "degraded",
            "reason": type(exc).__name__,
            "external_connectivity_confirmed": False,
            "cryptographic_trust_confirmed": False,
        }


@app.get("/health/ready")
def ready():
    try:
        status, payload = _get_service().handle("GET", "/health/ready", {}, b"")
    except Exception:
        return JSONResponse(
            status_code=503,
            content={
                "status": "not_ready",
                "reason": "PERSISTENT_RUNTIME_UNAVAILABLE",
                "runtime_startup": dict(_runtime_startup_status),
                "construction_worker_process": _construction_worker_process_health(),
            },
        )
    if status != 200 or payload.get("status") == "not_ready":
        payload["status"] = "not_ready"
        payload["runtime_startup"] = dict(_runtime_startup_status)
        return JSONResponse(status_code=503, content=payload)
    # Infrastructure readiness is not equivalent to production readiness:
    # device-bound command authority and independent federation are still
    # explicit acceptance gates, even when the database and audit chain work.
    payload["status"] = "degraded"
    payload["runtime_startup"] = dict(_runtime_startup_status)
    payload["production_gates"] = {
        "device_identity_verification": "integrated_read_only",
        "operator_session_association": "api_available_read_only",
        "operator_root_bootstrap": "out_of_band_configurable_not_verified",
        "privileged_device_commands": "disabled",
        "identity_provider": (
            "oidc_flow_configured_live_provider_and_operator_login_unverified"
            if all(os.environ.get(name, "").strip() for name in (
                "IAO_OIDC_ISSUER", "IAO_OIDC_CLIENT_ID", "IAO_OIDC_REDIRECT_URI",
                "IAO_OIDC_RETURN_URI", "IAO_SESSION_SIGNING_KEY",
            )) else "oidc_provider_or_session_signing_key_not_configured"
        ),
        "independent_federation": _federation_worker_health(),
        "model_provider": (
            "configured_unverified"
            if _get_service().model is not None
            else "not_configured"
        ),
        "cognitive_worker": _cognitive_worker_health(),
        "construction_planner": _construction_planner_health(),
        "construction_worker_process": _construction_worker_process_health(),
        "autonomous_core": _autonomous_core_health(),
        "network_discovery": _network_discovery_health(),
    }
    return JSONResponse(status_code=200, content=payload)


@app.post("/v1/device/enroll")
async def device_enroll(request: Request):
    return await _device_service_route(request, "/v1/device/enroll")


@app.post("/v1/device/challenge")
async def device_challenge(request: Request):
    return await _device_service_route(request, "/v1/device/challenge")


@app.post("/v1/device/command")
async def device_command(request: Request):
    return await _device_service_route(request, "/v1/device/command")


async def _device_service_route(request: Request, path: str):
    """Keep device endpoints behind the same authenticated service boundary."""
    try:
        service = _get_service()
        body = await request.body()
        headers = {key.lower(): value for key, value in request.headers.items()}
        status, payload = service.handle("POST", path, headers, body)
        return JSONResponse(status_code=status, content=payload)
    except RuntimeError:
        return JSONResponse(
            status_code=503, content={"error": "PERSISTENT_RUNTIME_UNAVAILABLE"}
        )


@app.api_route(
    "/v1/{path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
)
async def api_v1(path: str, request: Request):
    """Pass the complete v1 API through the audited persistent service."""
    try:
        service = _get_service()
        body = await request.body()
        headers = {key.lower(): value for key, value in request.headers.items()}
        # Use the socket peer only for the public-session rate limiter. Never
        # accept a caller-supplied forwarding header as device identity.
        if request.client is not None:
            headers["x-omega-client-ip"] = request.client.host
        target = request.url.path
        if request.url.query:
            target += "?" + request.url.query
        status, payload = service.handle(
            request.method,
            target,
            headers,
            body,
        )
        return JSONResponse(status_code=status, content=payload)
    except RuntimeError:
        return JSONResponse(
            status_code=503,
            content={"error": "PERSISTENT_RUNTIME_UNAVAILABLE"},
        )
    except Exception:
        return JSONResponse(
            status_code=503,
            content={"error": "IAO_SERVICE_UNAVAILABLE"},
        )
