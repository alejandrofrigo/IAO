"""Adaptador iao-federation (protocolo propio de omega.federation)."""
from __future__ import annotations
import base64, json, os, ssl, urllib.request
from urllib.parse import urlsplit
from omega.federation_transport import fetch_public_json
from . import ProtocolAdapter, register

class NativeAdapter(ProtocolAdapter):
    name = "iao-federation"

    @staticmethod
    def _ssl_context():
        """Contexto TLS desde IAO_TLS_CA_FILE si está definido.

        En producción no se define: se usa el almacén del sistema.
        En tests con CA propia, se confía explícitamente en esa CA.
        Sin esto, un certificado autofirmado haría fallar el probe aunque
        el servidor TLS sea correcto.
        """
        ca_file = os.environ.get("IAO_TLS_CA_FILE")
        if not ca_file:
            return None
        ctx = ssl.create_default_context(cafile=ca_file)
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    def probe(self, addr: str, timeout: float = 5.0):
        url = addr.rstrip("/") + "/fed/v1/identity"
        try:
            if url.startswith("https://"):
                # Public peers must use pinned DNS, hostname-verified TLS,
                # bounded JSON and redirect refusal. The shared transport
                # also loads the configured client certificate when mTLS is enabled.
                doc = fetch_public_json(url, timeout=timeout, max_bytes=4096)
            else:
                # Plain HTTP is retained only for literal loopback integration.
                parsed = urlsplit(url)
                import ipaddress
                try:
                    is_loopback = ipaddress.ip_address(parsed.hostname or "").is_loopback
                except ValueError:
                    is_loopback = False
                if parsed.scheme != "http" or not is_loopback:
                    return None
                req = urllib.request.Request(url, headers={"Accept": "application/json"})
                ctx = self._ssl_context()
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                    doc = json.loads(r.read(4096))
            if (doc.get("protocol") == "iao-federation" and doc.get("version") == 1
                    and isinstance(doc.get("node_id"), str)
                    and isinstance(doc.get("public_key"), str)):
                return {"endpoint": addr.rstrip("/"), "identity_doc": doc, "protocol": "iao-federation"}
        except Exception:
            pass
        return None
    def to_participation_contract(self, candidate: dict) -> dict | None:
        doc = candidate["identity_doc"]
        try: raw = bytes.fromhex(doc["public_key"])
        except ValueError: return None
        return {"peer_id": doc["node_id"], "pubkey": base64.b64encode(raw).decode(),
                "capabilities": ["knowledge.search"], "lease_expires_at": 0.0,
                "rate_limit_per_min": 30,
                "endpoint": candidate["endpoint"].rstrip("/") + "/fed/v1/message"}
register(NativeAdapter())
