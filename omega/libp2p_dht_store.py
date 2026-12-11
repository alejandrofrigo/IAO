from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from types import MethodType
from typing import Any


MAX_PROVIDER_RECORDS = 256
MAX_VALUE_RECORDS = 1000
MAX_VALUE_STORE_BYTES = 64 * 1024 * 1024
MAX_VALUE_RECORD_BYTES = 1024 * 1024


def _atomic_json_write(path_value: str | Path | None, payload: dict[str, Any]) -> None:
    """Durably replace a JSON store without exposing a partially written file."""
    if not path_value:
        return
    path = Path(path_value)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = -1
    temporary = ""
    try:
        os.chmod(path.parent, 0o700)
        descriptor, temporary = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent),
        )
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            descriptor = -1
            json.dump(payload, handle, sort_keys=True, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        try:
            directory_fd = os.open(
                str(path.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
            )
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            # Some filesystems do not support directory fsync; the file itself
            # has already been flushed and atomically replaced.
            pass
    except OSError as exc:
        raise RuntimeError("IAOGPT_DHT_PERSISTENCE_FAILED") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary and os.path.exists(temporary):
            os.unlink(temporary)


def _save_provider_store(store: Any) -> None:
    path = getattr(store, "_persist_path", None)
    if not path:
        return
    data: dict[str, Any] = {}
    for key, providers in store.providers.items():
        key_hex = key.hex()
        data[key_hex] = {}
        for peer_id, record in providers.items():
            data[key_hex][peer_id] = {
                "peer_id": record.peer_id.to_base58(),
                "addresses": [str(address) for address in record.addresses],
                "timestamp": record.timestamp,
            }
    data["_providing_keys"] = [key.hex() for key in store.providing_keys]
    _atomic_json_write(path, data)


def _save_value_store(store: Any) -> None:
    path = getattr(store, "_persist_path", None)
    if not path:
        return
    data: dict[str, Any] = {}
    for key, (record, validity) in store.store.items():
        data[key.hex()] = {
            "key": record.key.hex(),
            "value": record.value.hex(),
            "timeReceived": record.timeReceived,
            "validity": validity,
            "author": record.author.hex() if record.author else None,
            "signature": record.signature.hex() if record.signature else None,
        }
    data["_local_keys"] = [key.hex() for key in store.local_keys]
    _atomic_json_write(path, data)


def _evict_oldest_provider(store: Any) -> bool:
    oldest: tuple[float, bytes, str] | None = None
    for key, providers in store.providers.items():
        for peer_id, record in providers.items():
            candidate = (float(record.timestamp), key, peer_id)
            if oldest is None or candidate[0] < oldest[0]:
                oldest = candidate
    if oldest is None:
        return False
    _, key, peer_id = oldest
    del store.providers[key][peer_id]
    if not store.providers[key]:
        del store.providers[key]
    return True


def _value_store_bytes(store: Any) -> int:
    return sum(len(record.value) for record, _validity in store.store.values())


def _evict_oldest_value(store: Any, *, exclude: bytes | None = None) -> bool:
    candidates = [
        (str(record.timeReceived or ""), key)
        for key, (record, _validity) in store.store.items()
        if key != exclude
    ]
    if not candidates:
        return False
    _, oldest_key = min(candidates)
    del store.store[oldest_key]
    store.local_keys.discard(oldest_key)
    return True


def install_durable_dht_stores(
    dht: Any,
    *,
    max_provider_records: int = MAX_PROVIDER_RECORDS,
    max_value_records: int = MAX_VALUE_RECORDS,
    max_value_store_bytes: int = MAX_VALUE_STORE_BYTES,
    max_value_record_bytes: int = MAX_VALUE_RECORD_BYTES,
) -> dict[str, int]:
    """Harden py-libp2p DHT stores with atomic persistence and bounded records.

    py-libp2p supplies persistent ValueStore and ProviderStore implementations
    through KadDHT(persist_dir=...). This adapter preserves those protocol
    implementations while making writes crash-safe, enforcing local storage
    budgets, pruning expired records at startup, and retaining republish state.
    """
    if not 1 <= max_provider_records <= 4096:
        raise ValueError("IAOGPT_DHT_PROVIDER_RECORD_LIMIT_INVALID")
    if not 1 <= max_value_records <= 10000:
        raise ValueError("IAOGPT_DHT_VALUE_RECORD_LIMIT_INVALID")
    if not 1 <= max_value_record_bytes <= max_value_store_bytes <= (1 << 30):
        raise ValueError("IAOGPT_DHT_VALUE_BYTE_LIMIT_INVALID")

    provider = dht.provider_store
    values = dht.value_store

    # Replace upstream direct-write callbacks with fsync + atomic rename.
    provider._save = MethodType(_save_provider_store, provider)
    values._save = MethodType(_save_value_store, values)

    original_add_provider = provider.add_provider

    def bounded_add_provider(self: Any, key: bytes, peer_info: Any) -> None:
        self.cleanup_expired()
        if not isinstance(key, bytes) or not 1 <= len(key) <= 128:
            raise ValueError("IAOGPT_DHT_PROVIDER_KEY_INVALID")
        addresses = list(getattr(peer_info, "addrs", []))
        if len(addresses) > 8 or any(len(str(address)) > 512 for address in addresses):
            raise ValueError("IAOGPT_DHT_PROVIDER_ADDRESSES_INVALID")
        peer_id = str(getattr(peer_info, "peer_id", ""))
        if not peer_id:
            raise ValueError("IAOGPT_DHT_PROVIDER_PEER_ID_INVALID")
        existing = peer_id in self.providers.get(key, {})
        evicted = False
        while not existing and self.size() >= max_provider_records:
            if not _evict_oldest_provider(self):
                break
            evicted = True
        original_add_provider(key, peer_info)
        if evicted:
            self._save()

    provider.add_provider = MethodType(bounded_add_provider, provider)

    # ValueStore already signs records and validates their DHT envelopes.
    # Add strict per-record, total-byte and record-count budgets around writes.
    original_put = values.put
    original_put_record = values.put_record

    def reserve_value_capacity(self: Any, key: bytes, value: bytes) -> None:
        if not isinstance(key, bytes) or not 1 <= len(key) <= 128:
            raise ValueError("IAOGPT_DHT_VALUE_KEY_INVALID")
        if not isinstance(value, bytes) or len(value) > max_value_record_bytes:
            raise ValueError("IAOGPT_DHT_VALUE_RECORD_TOO_LARGE")
        existing_size = (
            len(self.store[key][0].value) if key in self.store else 0
        )
        while (
            (key not in self.store and len(self.store) >= max_value_records)
            or _value_store_bytes(self) - existing_size + len(value)
            > max_value_store_bytes
        ):
            if not _evict_oldest_value(self, exclude=key):
                raise ValueError("IAOGPT_DHT_VALUE_STORE_CAPACITY_EXCEEDED")

    def bounded_put(
        self: Any, key: bytes, value: bytes, validity: float = 0.0,
    ) -> None:
        self.cleanup_expired()
        reserve_value_capacity(self, key, value)
        original_put(key, value, validity)

    def bounded_put_record(self: Any, key: bytes, record: Any) -> None:
        self.cleanup_expired()
        value = getattr(record, "value", None)
        reserve_value_capacity(self, key, value)
        original_put_record(key, record)

    values.put = MethodType(bounded_put, values)
    values.put_record = MethodType(bounded_put_record, values)

    # Persist value expiry cleanup, including after restart.
    original_value_cleanup = values.cleanup_expired

    def durable_value_cleanup(self: Any) -> int:
        removed = original_value_cleanup()
        if removed:
            self._save()
        return removed

    values.cleanup_expired = MethodType(durable_value_cleanup, values)

    # Restore, expire and cap loaded state before the DHT serves requests.
    provider.cleanup_expired()
    evicted_providers = False
    while provider.size() > max_provider_records:
        if not _evict_oldest_provider(provider):
            break
        evicted_providers = True
    if evicted_providers:
        provider._save()

    values.cleanup_expired()
    evicted_values = False
    while (
        len(values.store) > max_value_records
        or _value_store_bytes(values) > max_value_store_bytes
    ):
        if not _evict_oldest_value(values):
            break
        evicted_values = True
    if evicted_values:
        values._save()

    # Rewrite both stores after pruning so recovery leaves a complete,
    # permission-restricted snapshot even if the previous process was cut off.
    provider._save()
    values._save()

    return {
        "provider_records": provider.size(),
        "value_records": values.size(),
        "value_bytes": _value_store_bytes(values),
    }
