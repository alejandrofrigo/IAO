"""Validate and atomically stage signed peer releases received over libp2p."""
from __future__ import annotations

import ast
import base64
import hashlib
import json
import math
import os
import re
import shutil
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from omega.federation_identity import load_or_create_key
from omega.peer_install_authorization import PeerInstallGrantStore

PROMOTION_DOMAIN = b"IAOGPT_PEER_RELEASE_ATTESTATION_V1\x00"
RELEASE_SCHEMA = "IAOGPT_PEER_PROMOTED_RELEASE_V1"
MANIFEST_SCHEMA = "IAOGPT_PEER_RELEASE_MANIFEST_V1"
MAX_FILES = 6
MAX_FILE_BYTES = 16_000
MAX_TOTAL_BYTES = 24_000
MAX_BUNDLE_BYTES = 768_000
MAX_ATTESTATION_AGE = 30 * 24 * 60 * 60


class PeerReleaseRejected(ValueError):
    pass


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _trusted_keys(state: Path) -> dict[str, bytes]:
    local_key = load_or_create_key(state / "federation-node-ed25519.key")
    local_raw = local_key.public_key().public_bytes_raw()
    trusted = {hashlib.sha256(local_raw).hexdigest()[:16]: local_raw}
    path = Path(os.environ.get(
        "IAO_TRUSTED_PEERS_FILE",
        str(state / "federation" / "trusted-peer-keys.json"),
    )).expanduser()
    if path.is_symlink():
        raise PeerReleaseRejected("RELEASE_TRUST_STORE_SYMLINK")
    if path.is_file():
        document = json.loads(path.read_text(encoding="utf-8"))
        if document.get("schema") != "IAOGPT_TRUSTED_PEERS_V1" or not isinstance(document.get("peers"), list):
            raise PeerReleaseRejected("RELEASE_TRUST_STORE_INVALID")
        for item in document["peers"]:
            if not isinstance(item, dict) or item.get("enabled") is not True:
                continue
            peer_id, encoded = item.get("node_id"), item.get("public_key")
            if not isinstance(peer_id, str) or not isinstance(encoded, str):
                continue
            try:
                raw = bytes.fromhex(encoded)
            except ValueError:
                continue
            if len(raw) == 32 and hashlib.sha256(raw).hexdigest()[:16] == peer_id:
                trusted[peer_id] = raw
    return trusted


def _verify_attestations(manifest_digest: str, attestations: Any, trusted: dict[str, bytes]) -> list[str]:
    if not isinstance(attestations, list) or len(attestations) < 2 or len(attestations) > 20:
        raise PeerReleaseRejected("RELEASE_ATTESTATION_QUORUM_MISSING")
    accepted: set[str] = set()
    for item in attestations:
        if not isinstance(item, dict):
            raise PeerReleaseRejected("RELEASE_ATTESTATION_INVALID")
        body = {k: v for k, v in item.items() if k != "signature"}
        peer_id = body.get("node_id")
        public_hex = body.get("public_key")
        if (not isinstance(peer_id, str) or peer_id not in trusted
                or public_hex != trusted[peer_id].hex()
                or body.get("schema") != "IAOGPT_PEER_RELEASE_ATTESTATION_V1"
                or body.get("manifest_digest") != manifest_digest
                or body.get("decision") != "APPROVE"
                or body.get("qualification") != "ISOLATED_TESTS_PASSED"
                or not isinstance(body.get("issued_at"), (int, float))
                or isinstance(body.get("issued_at"), bool)
                or not time.time() - MAX_ATTESTATION_AGE <= float(body["issued_at"]) <= time.time() + 180
                or not isinstance(body.get("nonce"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", body["nonce"])
                or not isinstance(body.get("test_suite"), str)
                or not body["test_suite"]
                or not isinstance(body.get("test_result_digest"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", body["test_result_digest"])):
            raise PeerReleaseRejected("RELEASE_ATTESTATION_BINDING_INVALID")
        receipt = body.get("test_receipt")
        if not isinstance(receipt, dict):
            raise PeerReleaseRejected("RELEASE_TEST_RECEIPT_MISSING")
        receipt_body = {k: v for k, v in receipt.items() if k != "receipt_signature"}
        required = {
            "schema": "IAOGPT_ISOLATED_TEST_RESULT_V1",
            "manifest_digest": manifest_digest,
            "node_id": peer_id,
            "public_key": public_hex,
            "container_network": "none",
            "root_filesystem": "read_only",
            "capabilities": "dropped_all",
            "exit_code": 0,
        }
        if any(receipt_body.get(k) != v for k, v in required.items()):
            raise PeerReleaseRejected("RELEASE_TEST_RECEIPT_BINDING_INVALID")
        result_digest = receipt_body.get("result_digest")
        evidence = {k: v for k, v in receipt_body.items()
                    if k not in {"result_digest", "node_id", "public_key"}}
        completed_at = receipt_body.get("completed_at")
        timeout_seconds = receipt_body.get("timeout_seconds")
        output = receipt_body.get("output")
        if (not isinstance(result_digest, str) or _sha(_canonical(evidence)) != result_digest
                or result_digest != body["test_result_digest"]
                or receipt_body.get("suite") != body["test_suite"]
                or isinstance(completed_at, bool) or not isinstance(completed_at, (int, float))
                or not math.isfinite(float(completed_at))
                or float(completed_at) > time.time() + 180
                or isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int)
                or not 1 <= timeout_seconds <= 1800
                or not isinstance(output, str) or len(output.encode("utf-8")) > 64_000):
            raise PeerReleaseRejected("RELEASE_TEST_RESULT_DIGEST_INVALID")
        try:
            receipt_signature = base64.b64decode(receipt["receipt_signature"], validate=True)
            Ed25519PublicKey.from_public_bytes(trusted[peer_id]).verify(
                receipt_signature,
                b"IAOGPT_ISOLATED_TEST_RECEIPT_V1\x00" + _canonical(receipt_body),
            )
            signature = base64.b64decode(item["signature"], validate=True)
            Ed25519PublicKey.from_public_bytes(trusted[peer_id]).verify(
                signature, PROMOTION_DOMAIN + _canonical(body),
            )
        except Exception as exc:
            raise PeerReleaseRejected("RELEASE_ATTESTATION_SIGNATURE_INVALID") from exc
        if peer_id in accepted:
            raise PeerReleaseRejected("RELEASE_ATTESTATION_DUPLICATE_PEER")
        accepted.add(peer_id)
    if len(accepted) < 2:
        raise PeerReleaseRejected("RELEASE_ATTESTATION_QUORUM_NOT_MET")
    return sorted(accepted)


def receive_release_bundle(
    state_dir: str | Path,
    remote: dict[str, Any],
    bundle: Any,
    grant_store: PeerInstallGrantStore,
) -> dict[str, Any]:
    """Validate permission, publisher, quorum, and file digests before atomic staging."""
    state = Path(state_dir).resolve()
    if not isinstance(bundle, dict) or len(_canonical(bundle)) > MAX_BUNDLE_BYTES:
        raise PeerReleaseRejected("RELEASE_BUNDLE_SIZE_OR_SHAPE_INVALID")
    grant = bundle.get("grant")
    authorization = grant_store.verify_for_remote(grant, remote, required_capability="release.install")
    if len(_canonical(bundle)) > authorization["max_artifact_bytes"]:
        raise PeerReleaseRejected("RELEASE_BUNDLE_EXCEEDS_GRANTED_SIZE")
    for capability in ("release.activate", "release.restart"):
        grant_store.verify_for_remote(grant, remote, required_capability=capability)
    promotion = bundle.get("promotion")
    files = bundle.get("files")
    if not isinstance(promotion, dict) or not isinstance(files, list):
        raise PeerReleaseRejected("RELEASE_BUNDLE_COMPONENTS_INVALID")
    envelope = dict(promotion)
    try:
        signature = base64.b64decode(envelope.pop("signature"), validate=True)
    except Exception as exc:
        raise PeerReleaseRejected("RELEASE_SIGNATURE_MISSING") from exc
    manifest = envelope.get("manifest")
    if (envelope.get("schema") != RELEASE_SCHEMA or not isinstance(manifest, dict)
            or manifest.get("schema") != MANIFEST_SCHEMA):
        raise PeerReleaseRejected("RELEASE_MANIFEST_SCHEMA_INVALID")
    manifest_body = {k: v for k, v in manifest.items() if k != "manifest_digest"}
    digest = _sha(_canonical(manifest_body))
    if manifest.get("manifest_digest") != digest:
        raise PeerReleaseRejected("RELEASE_MANIFEST_DIGEST_INVALID")
    trusted = _trusted_keys(state)
    signer_id = envelope.get("promoted_by")
    signer = trusted.get(signer_id)
    if signer is None:
        raise PeerReleaseRejected("RELEASE_SIGNER_NOT_TRUSTED")
    try:
        Ed25519PublicKey.from_public_bytes(signer).verify(signature, PROMOTION_DOMAIN + _canonical(envelope))
    except Exception as exc:
        raise PeerReleaseRejected("RELEASE_PROMOTION_SIGNATURE_INVALID") from exc
    attesting = _verify_attestations(digest, envelope.get("attestations"), trusted)
    if sorted(set(envelope.get("attesting_peers", []))) != attesting:
        raise PeerReleaseRejected("RELEASE_ATTESTING_PEER_LIST_MISMATCH")

    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        raise PeerReleaseRejected("RELEASE_FILE_COUNT_INVALID")
    expected = {item.get("path"): item for item in manifest.get("files", []) if isinstance(item, dict)}
    if len(expected) != len(manifest.get("files", [])) or len(expected) != len(files):
        raise PeerReleaseRejected("RELEASE_FILE_SET_MISMATCH")
    from omega.peer_promotion import _safe_path
    contents: dict[str, bytes] = {}
    total = 0
    for item in files:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            raise PeerReleaseRejected("RELEASE_FILE_ENTRY_INVALID")
        path_text = _safe_path(item["path"])
        relative = PurePosixPath(path_text)
        if path_text in contents or path_text not in expected:
            raise PeerReleaseRejected("RELEASE_FILE_DUPLICATE_OR_UNEXPECTED")
        try:
            raw = base64.b64decode(item.get("content_b64", ""), validate=True)
        except Exception as exc:
            raise PeerReleaseRejected("RELEASE_FILE_ENCODING_INVALID") from exc
        total += len(raw)
        if (len(raw) > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES
                or len(raw) != expected[path_text].get("bytes")
                or _sha(raw) != expected[path_text].get("sha256")):
            raise PeerReleaseRejected("RELEASE_FILE_DIGEST_OR_SIZE_INVALID")
        try:
            ast.parse(raw.decode("utf-8"), filename=path_text)
        except (UnicodeDecodeError, SyntaxError) as exc:
            raise PeerReleaseRejected("RELEASE_FILE_SYNTAX_INVALID") from exc
        contents[path_text] = raw
    releases = state / "releases"
    if releases.is_symlink():
        raise PeerReleaseRejected("RELEASE_STORE_SYMLINK")
    releases.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not releases.resolve(strict=True).is_relative_to(state):
        raise PeerReleaseRejected("RELEASE_STORE_ESCAPES_STATE")
    destination = releases / digest
    if destination.is_symlink():
        raise PeerReleaseRejected("RELEASE_DESTINATION_SYMLINK")
    if destination.exists():
        if not destination.is_dir():
            raise PeerReleaseRejected("RELEASE_DESTINATION_NOT_DIRECTORY")
        existing_metadata = destination / "promotion.json"
        if existing_metadata.is_symlink() or not existing_metadata.is_file():
            raise PeerReleaseRejected("RELEASE_EXISTING_METADATA_INVALID")
        existing_promotion = json.loads(existing_metadata.read_text(encoding="utf-8"))
        if existing_promotion != promotion:
            raise PeerReleaseRejected("RELEASE_DIGEST_COLLISION")
        from omega.release_activation import ReleaseActivationSupervisor
        ReleaseActivationSupervisor(state)._release(destination)
        return {
            "status": "ALREADY_STAGED_FOR_LOCAL_SUPERVISOR",
            "manifest_digest": digest,
            "release_path": str(destination),
            "authorization": authorization,
            "activation": "PENDING_OR_ALREADY_HANDLED_BY_NODE_LOCAL_SUPERVISOR",
            "attesting_peers": attesting,
        }
    temporary = Path(tempfile.mkdtemp(prefix=".incoming-", dir=releases))
    try:
        for path_text, raw in contents.items():
            target = temporary / path_text
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(target, 0o500)
        metadata = temporary / "promotion.json"
        with metadata.open("x", encoding="utf-8") as handle:
            handle.write(json.dumps(promotion, sort_keys=True, separators=(",", ":")))
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(metadata, 0o400)
        os.replace(temporary, destination)
        directory_fd = os.open(releases, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    return {
        "status": "STAGED_FOR_LOCAL_SUPERVISOR",
        "manifest_digest": digest,
        "release_path": str(destination),
        "authorization": authorization,
        "activation": "PENDING_NODE_LOCAL_SUPERVISOR",
        "attesting_peers": attesting,
    }


def build_release_bundle(release_path: str | Path, grant: dict[str, Any]) -> dict[str, Any]:
    release = Path(release_path).resolve(strict=True)
    if (release.is_symlink() or not release.is_dir()
            or release.parent.name != "releases"
            or not re.fullmatch(r"[0-9a-f]{64}", release.name)):
        raise PeerReleaseRejected("RELEASE_SOURCE_PATH_INVALID")
    promotion_path = release / "promotion.json"
    if promotion_path.is_symlink() or not promotion_path.is_file():
        raise PeerReleaseRejected("RELEASE_PROMOTION_METADATA_MISSING")
    promotion = json.loads(promotion_path.read_text(encoding="utf-8"))
    manifest = promotion.get("manifest", {})
    files = []
    if (manifest.get("manifest_digest") != release.name
            or not isinstance(manifest.get("files"), list)
            or not 1 <= len(manifest["files"]) <= MAX_FILES):
        raise PeerReleaseRejected("RELEASE_SOURCE_MANIFEST_INVALID")
    from omega.peer_promotion import _safe_path
    for item in manifest["files"]:
        path_text = _safe_path(item.get("path"))
        relative = PurePosixPath(path_text)
        target = release.joinpath(*relative.parts)
        if target.is_symlink() or not target.is_file() or not target.resolve().is_relative_to(release):
            raise PeerReleaseRejected("RELEASE_SOURCE_FILE_MISSING_OR_ESCAPES")
        raw = target.read_bytes()
        if (len(raw) > MAX_FILE_BYTES or len(raw) != item.get("bytes")
                or _sha(raw) != item.get("sha256")):
            raise PeerReleaseRejected("RELEASE_SOURCE_FILE_DIGEST_INVALID")
        files.append({"path": relative.as_posix(), "content_b64": base64.b64encode(raw).decode("ascii")})
    bundle = {"grant": grant, "promotion": promotion, "files": files}
    if len(_canonical(bundle)) > MAX_BUNDLE_BYTES:
        raise PeerReleaseRejected("RELEASE_BUNDLE_TOO_LARGE")
    return bundle
