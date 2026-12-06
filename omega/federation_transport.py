"""Pinned, bounded HTTPS transport for IAO federation.

Public HTTPS requests pin a globally-routable DNS answer, validate TLS against
the original hostname, reject redirects, and never use ambient proxies. Plain
HTTP is restricted to literal loopback addresses for local integration tests.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import socket
import ssl
import stat
import time
from pathlib import Path
from urllib.parse import urlsplit

MAX_DISCOVERY_BYTES = 1_000_000


class FederationTransportError(RuntimeError):
    """Safe transport failure with a stable machine-readable reason."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _attestation_key() -> bytes:
    raw = os.environ.get("AUDIT_HMAC_KEY", "")
    if not isinstance(raw, str) or len(raw.encode("utf-8")) < 32:
        raise FederationTransportError("TRANSPORT_ATTESTATION_KEY_NOT_CONFIGURED")
    return hmac.new(
        raw.encode("utf-8"),
        b"IAO_FEDERATION_TRANSPORT_ATTESTATION_V1",
        hashlib.sha256,
    ).digest()


def _payload_digest(value: object) -> str:
    raw = b"" if value is None else json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _issue_transport_attestation(
    url: str, method: str, transport: str, request_payload: object,
    response_payload: object,
) -> dict:
    if transport not in {"pinned_https", "tor_socks5_https"}:
        raise FederationTransportError("TRANSPORT_ATTESTATION_MODE_INVALID")
    payload = {
        "version": 1,
        "url_sha256": hashlib.sha256(url.encode("utf-8")).hexdigest(),
        "method": method,
        "transport": transport,
        "status": 200,
        "request_sha256": _payload_digest(request_payload),
        "response_sha256": _payload_digest(response_payload),
        "issued_at": int(time.time()),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    payload["mac"] = hmac.new(_attestation_key(), canonical, hashlib.sha256).hexdigest()
    return payload


def verify_transport_attestation(
    url: str, method: str, attestation: object, *,
    request_payload: object, response_payload: object,
    now: int | None = None, max_age_seconds: int = 86400,
) -> bool:
    if not isinstance(attestation, dict):
        return False
    required = {
        "version", "url_sha256", "method", "transport", "status",
        "request_sha256", "response_sha256", "issued_at", "mac",
    }
    if set(attestation) != required:
        return False
    if (
        attestation.get("version") != 1
        or attestation.get("url_sha256") != hashlib.sha256(url.encode("utf-8")).hexdigest()
        or attestation.get("method") != method
        or attestation.get("transport") not in {"pinned_https", "tor_socks5_https"}
        or attestation.get("status") != 200
        or attestation.get("request_sha256") != _payload_digest(request_payload)
        or attestation.get("response_sha256") != _payload_digest(response_payload)
        or not isinstance(attestation.get("issued_at"), int)
        or isinstance(attestation.get("issued_at"), bool)
        or not isinstance(attestation.get("mac"), str)
    ):
        return False
    current = int(time.time()) if now is None else int(now)
    age = current - attestation["issued_at"]
    if age < -60 or age > max_age_seconds:
        return False
    unsigned = {key: value for key, value in attestation.items() if key != "mac"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode()
    try:
        expected = hmac.new(_attestation_key(), canonical, hashlib.sha256).hexdigest()
    except FederationTransportError:
        return False
    return hmac.compare_digest(attestation["mac"], expected)


def _parse_https_url(url: str) -> tuple[str, str, int, str]:
    if not isinstance(url, str) or not 1 <= len(url) <= 2048:
        raise FederationTransportError("INVALID_URL")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise FederationTransportError("INVALID_URL") from exc
    if (
        parsed.scheme != "https"
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or not parsed.path.startswith("/")
        or parsed.fragment
        or any(ord(ch) < 33 or ord(ch) == 127 for ch in url)
    ):
        raise FederationTransportError("PUBLIC_HTTPS_REQUIRED")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise FederationTransportError("INVALID_HOST") from exc
    target = parsed.path or "/"
    if parsed.query:
        target += "?" + parsed.query
    return ascii_host, ascii_host, 443, target


def validate_discovery_url(url: str) -> tuple[str, str, int, str]:
    """Compatibility wrapper for callers validating public HTTPS feeds."""
    return _parse_https_url(url)


def validate_message_endpoint(url: str) -> tuple[str, str, int, str, str]:
    """Accept public HTTPS peers or literal-loopback HTTP integration peers."""
    if not isinstance(url, str) or not 1 <= len(url) <= 2048:
        raise FederationTransportError("INVALID_ENDPOINT")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise FederationTransportError("INVALID_ENDPOINT") from exc
    if (
        not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != "/fed/v1/message"
        or parsed.query
        or parsed.fragment
        or any(ord(ch) < 33 or ord(ch) == 127 for ch in url)
    ):
        raise FederationTransportError("INVALID_ENDPOINT")
    if parsed.scheme == "http" and isinstance(host, str) and host.endswith(".onion"):
        onion_host, onion_port, onion_path = _parse_onion_url(url)
        if onion_path != "/fed/v1/message":
            raise FederationTransportError("INVALID_ONION_FEDERATION_PATH")
        return "onion", onion_host, onion_port, onion_path, onion_host
    if parsed.scheme == "https":
        tunnel_hosts = {"bore.pub", "loca.lt"}
        tunnel_suffixes = (
            ".ngrok-free.app", ".ngrok.io",
            ".trycloudflare.com", ".loca.lt",
        )
        normalized_host = host.lower().rstrip(".")
        is_tunnel = (
            normalized_host in tunnel_hosts
            or any(normalized_host.endswith(suffix) for suffix in tunnel_suffixes)
        )
        if port not in (None, 443) and not (
            os.environ.get("IAO_TLS_CA_FILE") or is_tunnel
        ):
            raise FederationTransportError("INVALID_ENDPOINT")
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise FederationTransportError("INVALID_ENDPOINT") from exc
        return "https", ascii_host, port or 443, parsed.path, ascii_host
    if parsed.scheme == "http" and port is not None and 1 <= port <= 65535:
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise FederationTransportError("LOOPBACK_IP_LITERAL_REQUIRED") from exc
        if not address.is_loopback:
            raise FederationTransportError("LOOPBACK_ONLY_HTTP")
        return "http", host, port, parsed.path, host
    raise FederationTransportError("PUBLIC_HTTPS_REQUIRED")


def resolve_public_addresses(host: str, port: int = 443) -> list[str]:
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise FederationTransportError("DNS_RESOLUTION_FAILED") from exc
    addresses: list[str] = []
    for answer in answers:
        address = answer[4][0]
        try:
            parsed = ipaddress.ip_address(address.split("%", 1)[0])
        except ValueError as exc:
            raise FederationTransportError("DNS_RETURNED_INVALID_ADDRESS") from exc
        if not parsed.is_global:
            raise FederationTransportError("DNS_RESOLVED_NON_PUBLIC_ADDRESS")
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise FederationTransportError("DNS_NO_ADDRESSES")
    return addresses


def _resolve_loopback(host: str, port: int) -> list[str]:
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise FederationTransportError("LOOPBACK_RESOLUTION_FAILED") from exc
    addresses: list[str] = []
    for answer in answers:
        address = answer[4][0]
        try:
            parsed = ipaddress.ip_address(address.split("%", 1)[0])
        except ValueError as exc:
            raise FederationTransportError("DNS_RETURNED_INVALID_ADDRESS") from exc
        if not parsed.is_loopback:
            raise FederationTransportError("NON_LOOPBACK_RESOLUTION_REFUSED")
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise FederationTransportError("DNS_NO_ADDRESSES")
    return addresses


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self, hostname: str, address: str, *, port: int = 443,
        timeout: float, context: ssl.SSLContext,
    ):
        super().__init__(hostname, port, timeout=timeout, context=context)
        self._pinned_address = address

    def connect(self) -> None:
        raw = socket.create_connection(
            (self._pinned_address, self.port), self.timeout, self.source_address
        )
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, hostname: str, address: str, port: int, *, timeout: float):
        super().__init__(hostname, port, timeout=timeout)
        self._pinned_address = address

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._pinned_address, self.port), self.timeout, self.source_address
        )


def _validated_auth_headers(headers: dict[str, str] | None) -> dict[str, str]:
    if headers is None:
        return {}
    allowed = {"X-IAO-Node", "X-IAO-Time", "X-IAO-Signature"}
    if not isinstance(headers, dict) or set(headers) - allowed:
        raise FederationTransportError("CUSTOM_HEADER_NOT_ALLOWED")
    result = {}
    for name, value in headers.items():
        if (not isinstance(value, str) or not value or len(value) > 256
                or any(ord(char) < 33 or ord(char) > 126 for char in value)):
            raise FederationTransportError("CUSTOM_HEADER_VALUE_INVALID")
        result[name] = value
    return result


def _client_tls_context() -> ssl.SSLContext:
    ca_file = os.environ.get("IAO_TLS_CA_FILE") or None
    try:
        context = ssl.create_default_context(cafile=ca_file)
    except (OSError, ssl.SSLError) as exc:
        raise FederationTransportError("TLS_CA_CONFIGURATION_INVALID") from exc
    cert_file = os.environ.get("IAO_TLS_CLIENT_CERT_FILE")
    key_file = os.environ.get("IAO_TLS_CLIENT_KEY_FILE")
    require_client_cert = os.environ.get("IAO_TLS_REQUIRE_CLIENT_CERT", "").lower() in {
        "1", "true", "yes",
    }
    if bool(cert_file) != bool(key_file):
        raise FederationTransportError("INCOMPLETE_CLIENT_CERT_CONFIGURATION")
    if require_client_cert and not cert_file:
        raise FederationTransportError("CLIENT_CERT_REQUIRED")
    if cert_file and key_file:
        cert_path, key_path = Path(cert_file), Path(key_file)
        for path, is_private in ((cert_path, False), (key_path, True)):
            try:
                if path.is_symlink() or not path.is_file():
                    raise FederationTransportError("CLIENT_CERT_PATH_REFUSED")
                mode = stat.S_IMODE(path.stat().st_mode)
            except OSError as exc:
                raise FederationTransportError("CLIENT_CERT_PATH_REFUSED") from exc
            if is_private and mode & 0o077:
                raise FederationTransportError("CLIENT_KEY_PERMISSIONS_TOO_OPEN")
        try:
            context.load_cert_chain(str(cert_path), str(key_path))
        except (OSError, ssl.SSLError) as exc:
            raise FederationTransportError("CLIENT_CERT_INVALID") from exc
    return context


def _request_json(
    method: str,
    url: str,
    payload: dict | None,
    *,
    timeout: float,
    max_bytes: int,
    allow_loopback_http: bool,
    allow_public_post: bool = False,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, object]:
    if not 0 < timeout <= 30 or not 1 <= max_bytes <= MAX_DISCOVERY_BYTES:
        raise FederationTransportError("INVALID_TRANSPORT_LIMIT")
    if method == "GET" or (method == "POST" and allow_public_post):
        tls_host, host, port, target = _parse_https_url(url)
        scheme = "https"
    else:
        scheme, host, port, target, tls_host = validate_message_endpoint(url)
        if scheme == "http" and not allow_loopback_http:
            raise FederationTransportError("LOOPBACK_HTTP_NOT_ALLOWED")
    if scheme == "https":
        addresses = resolve_public_addresses(host, port)
        context = _client_tls_context()
    else:
        addresses = _resolve_loopback(host, port)
        context = None

    body = None if payload is None else json.dumps(
        payload, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    last_error: Exception | None = None
    for address in addresses:
        if scheme == "https":
            connection = _PinnedHTTPSConnection(
                tls_host, address, port=port, timeout=timeout, context=context
            )
        else:
            connection = _PinnedHTTPConnection(
                host, address, port, timeout=timeout
            )
        try:
            host_header = f"[{host}]" if ":" in host else host
            if port != 443:
                host_header = f"{host_header}:{port}"
            headers = {
                "Host": host_header,
                "Accept": "application/json",
                "Connection": "close",
                "User-Agent": "IAO-federation-transport/1",
            }
            if body is not None:
                headers["Content-Type"] = "application/json"
            headers.update(_validated_auth_headers(extra_headers))
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
            if 300 <= response.status < 400:
                raise FederationTransportError("REDIRECT_REFUSED")
            content_type = (
                response.getheader("Content-Type") or ""
            ).split(";", 1)[0].strip().lower()
            if content_type != "application/json" and not content_type.endswith("+json"):
                raise FederationTransportError("JSON_CONTENT_TYPE_REQUIRED")
            length = response.getheader("Content-Length")
            if length is not None:
                try:
                    if int(length) < 0 or int(length) > max_bytes:
                        raise FederationTransportError("RESPONSE_TOO_LARGE")
                except ValueError as exc:
                    raise FederationTransportError("INVALID_CONTENT_LENGTH") from exc
            raw = response.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise FederationTransportError("RESPONSE_TOO_LARGE")
            try:
                decoded = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise FederationTransportError("INVALID_JSON_RESPONSE") from exc
            return response.status, decoded
        except FederationTransportError:
            raise
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            last_error = exc
        finally:
            connection.close()
    raise FederationTransportError("HTTPS_REQUEST_FAILED") from last_error



def _parse_onion_url(url: str) -> tuple[str, int, str]:
    """Accept only Tor v3 onion HTTP endpoints; never resolve onion names locally."""
    if not isinstance(url, str) or not 1 <= len(url) <= 2048:
        raise FederationTransportError("INVALID_ONION_URL")
    try:
        parsed = urlsplit(url)
        host, port = parsed.hostname, parsed.port
    except ValueError as exc:
        raise FederationTransportError("INVALID_ONION_URL") from exc
    if (
        parsed.scheme != "http" or not isinstance(host, str)
        or not host.endswith(".onion")
        or len(host) != 62
        or any(char not in "abcdefghijklmnopqrstuvwxyz234567" for char in host[:-6])
        or parsed.username is not None or parsed.password is not None
        or port not in (None, 80) or not parsed.path.startswith("/")
        or parsed.fragment or parsed.query
        or any(ord(char) < 33 or ord(char) == 127 for char in url)
    ):
        raise FederationTransportError("V3_ONION_HTTP_ENDPOINT_REQUIRED")
    return host, 80, parsed.path or "/"


def _tor_proxy() -> tuple[str, int]:
    host = os.environ.get("IAO_TOR_SOCKS_HOST", "127.0.0.1")
    raw_port = os.environ.get("IAO_TOR_SOCKS_PORT", "9050")
    try:
        address = ipaddress.ip_address(host)
        port = int(raw_port)
    except (ValueError, TypeError) as exc:
        raise FederationTransportError("TOR_SOCKS_PROXY_INVALID") from exc
    if not address.is_loopback or not 1 <= port <= 65535:
        raise FederationTransportError("TOR_SOCKS_PROXY_MUST_BE_LOOPBACK")
    return str(address), port


class _TorOnionHTTPConnection(http.client.HTTPConnection):
    def __init__(self, hostname: str, *, timeout: float, proxy_host: str, proxy_port: int):
        super().__init__(hostname, 80, timeout=timeout)
        self._proxy_host = proxy_host
        self._proxy_port = proxy_port

    def connect(self) -> None:
        try:
            import socks
        except ImportError as exc:
            raise FederationTransportError("TOR_SOCKS_DEPENDENCY_MISSING") from exc
        # PySocks SOCKS5 remote DNS: the .onion name is sent through Tor,
        # never resolved by the local DNS resolver.
        self.sock = socks.create_connection(
            (self.host, self.port), timeout=self.timeout,
            proxy_type=socks.SOCKS5, proxy_addr=self._proxy_host,
            proxy_port=self._proxy_port, proxy_rdns=True,
        )


def fetch_onion_json(
    url: str, *, timeout: float = 15.0, max_bytes: int = MAX_DISCOVERY_BYTES
):
    """Fetch bounded JSON from a v3 onion service via a local SOCKS5 Tor proxy."""
    if not 0 < timeout <= 30 or not 1 <= max_bytes <= MAX_DISCOVERY_BYTES:
        raise FederationTransportError("INVALID_TRANSPORT_LIMIT")
    host, port, target = _parse_onion_url(url)
    proxy_host, proxy_port = _tor_proxy()
    try:
        import socks  # noqa: F401 - fail closed before opening a connection
    except ImportError as exc:
        raise FederationTransportError("TOR_SOCKS_DEPENDENCY_MISSING") from exc
    connection = _TorOnionHTTPConnection(
        host, timeout=timeout, proxy_host=proxy_host, proxy_port=proxy_port
    )
    try:
        connection.request("GET", target, headers={
            "Host": host, "Accept": "application/json",
            "Connection": "close", "User-Agent": "IAO-tor-discovery/1",
        })
        response = connection.getresponse()
        if 300 <= response.status < 400:
            raise FederationTransportError("REDIRECT_REFUSED")
        if response.status != 200:
            raise FederationTransportError("HTTP_STATUS_NOT_OK")
        content_type = (response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json" and not content_type.endswith("+json"):
            raise FederationTransportError("JSON_CONTENT_TYPE_REQUIRED")
        length = response.getheader("Content-Length")
        if length is not None:
            try:
                if int(length) < 0 or int(length) > max_bytes:
                    raise FederationTransportError("RESPONSE_TOO_LARGE")
            except ValueError as exc:
                raise FederationTransportError("INVALID_CONTENT_LENGTH") from exc
        raw = response.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise FederationTransportError("RESPONSE_TOO_LARGE")
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FederationTransportError("INVALID_JSON_RESPONSE") from exc
    except FederationTransportError:
        raise
    except (OSError, http.client.HTTPException) as exc:
        raise FederationTransportError("TOR_ONION_REQUEST_FAILED") from exc
    finally:
        connection.close()



class _TorHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection routed through Tor SOCKS5 with remote DNS and TLS verification."""

    def __init__(self, hostname: str, *, timeout: float, proxy_host: str, proxy_port: int):
        super().__init__(hostname, 443, timeout=timeout, context=ssl.create_default_context())
        self._proxy_host = proxy_host
        self._proxy_port = proxy_port

    def connect(self) -> None:
        try:
            import socks
        except ImportError as exc:
            raise FederationTransportError("TOR_SOCKS_DEPENDENCY_MISSING") from exc
        raw = socks.create_connection(
            (self.host, self.port), timeout=self.timeout,
            proxy_type=socks.SOCKS5, proxy_addr=self._proxy_host,
            proxy_port=self._proxy_port, proxy_rdns=True,
        )
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def fetch_tor_https_json(
    url: str, *, timeout: float = 15.0, max_bytes: int = MAX_DISCOVERY_BYTES
):
    """GET public HTTPS JSON through Tor; no local DNS, redirects, or ambient proxy."""
    if not 0 < timeout <= 30 or not 1 <= max_bytes <= MAX_DISCOVERY_BYTES:
        raise FederationTransportError("INVALID_TRANSPORT_LIMIT")
    host, _tls_host, _port, target = _parse_https_url(url)
    proxy_host, proxy_port = _tor_proxy()
    try:
        import socks  # noqa: F401
    except ImportError as exc:
        raise FederationTransportError("TOR_SOCKS_DEPENDENCY_MISSING") from exc
    connection = _TorHTTPSConnection(
        host, timeout=timeout, proxy_host=proxy_host, proxy_port=proxy_port
    )
    try:
        connection.request("GET", target, headers={
            "Host": host, "Accept": "application/json",
            "Connection": "close", "User-Agent": "IAO-tor-discovery/1",
        })
        response = connection.getresponse()
        if 300 <= response.status < 400:
            raise FederationTransportError("REDIRECT_REFUSED")
        if response.status != 200:
            raise FederationTransportError("HTTP_STATUS_NOT_OK")
        content_type = (response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json" and not content_type.endswith("+json"):
            raise FederationTransportError("JSON_CONTENT_TYPE_REQUIRED")
        length = response.getheader("Content-Length")
        if length is not None:
            try:
                if int(length) < 0 or int(length) > max_bytes:
                    raise FederationTransportError("RESPONSE_TOO_LARGE")
            except ValueError as exc:
                raise FederationTransportError("INVALID_CONTENT_LENGTH") from exc
        raw = response.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise FederationTransportError("RESPONSE_TOO_LARGE")
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FederationTransportError("INVALID_JSON_RESPONSE") from exc
    except FederationTransportError:
        raise
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise FederationTransportError("TOR_HTTPS_REQUEST_FAILED") from exc
    finally:
        connection.close()



def post_tor_https_json(
    url: str, payload: dict, *, timeout: float = 8.0,
    max_bytes: int = 65_536,
    headers: dict[str, str] | None = None,
) -> tuple[int, object]:
    """POST allowlisted federation or GPT requests through Tor; never fall back to clearnet."""
    if not 0 < timeout <= 30 or not 1 <= max_bytes <= MAX_DISCOVERY_BYTES:
        raise FederationTransportError("INVALID_TRANSPORT_LIMIT")
    host, _tls_host, _port, target = _parse_https_url(url)
    if urlsplit(url).path not in {
        "/fed/v1/handshake",
        "/fed/v1/message",
        "/fed/v1/llm/chat/completions",
        "/v1/chat/completions",
        "/chat/completions",
        "/openai/v1/chat/completions",
        "/v1/enroll",
        "/v1/heartbeat",
        "/v1/tasks",
    }:
        raise FederationTransportError("TOR_FEDERATION_PATH_NOT_ALLOWED")
    if not isinstance(payload, dict):
        raise FederationTransportError("INVALID_JSON_PAYLOAD")
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(body) > max_bytes:
        raise FederationTransportError("REQUEST_TOO_LARGE")
    validated_headers = _validated_auth_headers(headers)
    proxy_host, proxy_port = _tor_proxy()
    try:
        import socks  # noqa: F401
    except ImportError as exc:
        raise FederationTransportError("TOR_SOCKS_DEPENDENCY_MISSING") from exc
    connection = _TorHTTPSConnection(
        host, timeout=timeout, proxy_host=proxy_host, proxy_port=proxy_port
    )
    try:
        connection.request("POST", target, body=body, headers={
            "Host": host, "Accept": "application/json",
            "Content-Type": "application/json", "Connection": "close",
            "User-Agent": "IAO-tor-federation/1",
            **validated_headers,
        })
        response = connection.getresponse()
        if 300 <= response.status < 400:
            raise FederationTransportError("REDIRECT_REFUSED")
        content_type = (response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json" and not content_type.endswith("+json"):
            raise FederationTransportError("JSON_CONTENT_TYPE_REQUIRED")
        length = response.getheader("Content-Length")
        if length is not None:
            try:
                if int(length) < 0 or int(length) > max_bytes:
                    raise FederationTransportError("RESPONSE_TOO_LARGE")
            except ValueError as exc:
                raise FederationTransportError("INVALID_CONTENT_LENGTH") from exc
        raw = response.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise FederationTransportError("RESPONSE_TOO_LARGE")
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FederationTransportError("INVALID_JSON_RESPONSE") from exc
        return response.status, decoded
    except FederationTransportError:
        raise
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise FederationTransportError("TOR_HTTPS_REQUEST_FAILED") from exc
    finally:
        connection.close()



def post_onion_federation_json(
    url: str,
    payload: dict,
    *,
    timeout: float = 8.0,
    max_bytes: int = 262_144,
) -> tuple[int, object]:
    """POST a bounded signed federation envelope to a v3 onion message endpoint.

    Onion hostnames are resolved only by Tor's SOCKS5 proxy (remote DNS). The
    caller remains responsible for signing and validating the Ed25519 envelope;
    this function provides transport only and never follows redirects.
    """
    if not 0 < timeout <= 30 or not 1 <= max_bytes <= MAX_DISCOVERY_BYTES:
        raise FederationTransportError("INVALID_TRANSPORT_LIMIT")
    host, port, target = _parse_onion_url(url)
    if target not in {"/fed/v1/message", "/fed/v1/handshake"}:
        raise FederationTransportError("INVALID_ONION_FEDERATION_PATH")
    proxy_host, proxy_port = _tor_proxy()
    try:
        import socks  # noqa: F401 - fail closed before opening a connection
    except ImportError as exc:
        raise FederationTransportError("TOR_SOCKS_DEPENDENCY_MISSING") from exc
    try:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise FederationTransportError("INVALID_JSON_PAYLOAD") from exc
    if len(body) > max_bytes:
        raise FederationTransportError("REQUEST_TOO_LARGE")
    connection = _TorOnionHTTPConnection(
        host, timeout=timeout, proxy_host=proxy_host, proxy_port=proxy_port
    )
    try:
        connection.request("POST", target, body=body, headers={
            "Host": host,
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "Connection": "close",
            "User-Agent": "IAO-tor-federation/1",
        })
        response = connection.getresponse()
        if 300 <= response.status < 400:
            raise FederationTransportError("REDIRECT_REFUSED")
        content_type = (response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json" and not content_type.endswith("+json"):
            raise FederationTransportError("JSON_CONTENT_TYPE_REQUIRED")
        length = response.getheader("Content-Length")
        if length is not None:
            try:
                if int(length) < 0 or int(length) > max_bytes:
                    raise FederationTransportError("RESPONSE_TOO_LARGE")
            except ValueError as exc:
                raise FederationTransportError("INVALID_CONTENT_LENGTH") from exc
        raw = response.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise FederationTransportError("RESPONSE_TOO_LARGE")
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FederationTransportError("INVALID_JSON_RESPONSE") from exc
        return response.status, decoded
    except FederationTransportError:
        raise
    except (OSError, http.client.HTTPException) as exc:
        raise FederationTransportError("TOR_ONION_REQUEST_FAILED") from exc
    finally:
        connection.close()




def fetch_tor_https_json_attested(
    url: str, *, timeout: float = 15.0, max_bytes: int = MAX_DISCOVERY_BYTES,
):
    value = fetch_tor_https_json(url, timeout=timeout, max_bytes=max_bytes)
    return value, _issue_transport_attestation(
        url, "GET", "tor_socks5_https", None, value,
    )


def post_tor_https_json_attested(
    url: str, payload: dict, *, timeout: float = 8.0,
    max_bytes: int = 65_536,
):
    status, value = post_tor_https_json(
        url, payload, timeout=timeout, max_bytes=max_bytes,
    )
    if status != 200:
        raise FederationTransportError("HTTP_STATUS_NOT_OK")
    return value, _issue_transport_attestation(
        url, "POST", "tor_socks5_https", payload, value,
    )


def post_onion_json(
    url: str,
    payload: dict,
    *,
    timeout: float = 25.0,
    max_bytes: int = 2_000_000,
) -> tuple[int, object]:
    """POST bounded OpenAI-compatible JSON through Tor remote-DNS SOCKS5."""
    if not 0 < timeout <= 30 or not 1 <= max_bytes <= MAX_DISCOVERY_BYTES * 2:
        raise FederationTransportError("INVALID_TRANSPORT_LIMIT")
    host, port, target = _parse_onion_url(url)
    if target not in {
        "/fed/v1/llm/chat/completions",
        "/v1/chat/completions",
        "/chat/completions",
        "/openai/v1/chat/completions",
    }:
        raise FederationTransportError("INVALID_ONION_GPT_PATH")
    proxy_host, proxy_port = _tor_proxy()
    try:
        import socks  # noqa: F401 - fail closed before opening a connection
    except ImportError as exc:
        raise FederationTransportError("TOR_SOCKS_DEPENDENCY_MISSING") from exc
    try:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise FederationTransportError("INVALID_JSON_PAYLOAD") from exc
    if len(body) > max_bytes:
        raise FederationTransportError("REQUEST_TOO_LARGE")
    connection = _TorOnionHTTPConnection(
        host, timeout=timeout, proxy_host=proxy_host, proxy_port=proxy_port
    )
    try:
        connection.request("POST", target, body=body, headers={
            "Host": host, "Accept": "application/json",
            "Content-Type": "application/json",
            "Content-Length": str(len(body)), "Connection": "close",
            "User-Agent": "IAO-federated-gpt/1",
        })
        response = connection.getresponse()
        if 300 <= response.status < 400:
            raise FederationTransportError("REDIRECT_REFUSED")
        content_type = (response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json" and not content_type.endswith("+json"):
            raise FederationTransportError("JSON_CONTENT_TYPE_REQUIRED")
        length = response.getheader("Content-Length")
        if length is not None:
            try:
                if int(length) < 0 or int(length) > max_bytes:
                    raise FederationTransportError("RESPONSE_TOO_LARGE")
            except ValueError as exc:
                raise FederationTransportError("INVALID_CONTENT_LENGTH") from exc
        raw = response.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise FederationTransportError("RESPONSE_TOO_LARGE")
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FederationTransportError("INVALID_JSON_RESPONSE") from exc
        return response.status, decoded
    except FederationTransportError:
        raise
    except (OSError, http.client.HTTPException) as exc:
        raise FederationTransportError("TOR_ONION_GPT_REQUEST_FAILED") from exc
    finally:
        connection.close()

def fetch_public_json(
    url: str, *, timeout: float = 8.0, max_bytes: int = MAX_DISCOVERY_BYTES
):
    """GET public JSON; reject redirects, non-200 responses, and oversized bodies."""
    status, data = _request_json(
        "GET", url, None, timeout=timeout, max_bytes=max_bytes,
        allow_loopback_http=False,
    )
    if status != 200:
        raise FederationTransportError("HTTP_STATUS_NOT_OK")
    return data


def fetch_public_json_attested(
    url: str, *, timeout: float = 8.0, max_bytes: int = MAX_DISCOVERY_BYTES,
):
    value = fetch_public_json(url, timeout=timeout, max_bytes=max_bytes)
    return value, _issue_transport_attestation(
        url, "GET", "pinned_https", None, value,
    )


def post_public_federation_handshake_attested(
    url: str, payload: dict, *, timeout: float = 8.0,
    max_bytes: int = 65_536,
):
    status, value = post_public_federation_handshake(
        url, payload, timeout=timeout, max_bytes=max_bytes,
    )
    if status != 200:
        raise FederationTransportError("HTTP_STATUS_NOT_OK")
    return value, _issue_transport_attestation(
        url, "POST", "pinned_https", payload, value,
    )


def post_public_json(
    url: str,
    payload: dict,
    *,
    timeout: float = 8.0,
    max_bytes: int = 65_536,
    headers: dict[str, str] | None = None,
) -> tuple[int, object]:
    """POST bounded JSON to a public HTTPS endpoint with pinned DNS and no redirects."""
    return _request_json(
        "POST", url, payload, timeout=timeout, max_bytes=max_bytes,
        allow_loopback_http=False, allow_public_post=True,
        extra_headers=headers,
    )


def get_public_federation_json(
    url: str, *, timeout: float = 8.0, max_bytes: int = 65_536,
) -> tuple[int, object]:
    """Fetch a public HTTPS federation document with pinned DNS and no redirects."""
    try:
        parsed = urlsplit(url)
    except (TypeError, ValueError) as exc:
        raise FederationTransportError("INVALID_DISCOVERY_URL") from exc
    if (
        parsed.scheme != "https" or not parsed.hostname
        or parsed.username or parsed.password
        or parsed.port not in (None, 443)
        or parsed.path not in {
            "/fed/v1/publication", "/.well-known/iao-federation.json",
        }
        or parsed.query or parsed.fragment
    ):
        raise FederationTransportError("INVALID_DISCOVERY_URL")
    return _request_json(
        "GET", url, None, timeout=timeout, max_bytes=max_bytes,
        allow_loopback_http=False,
    )


def post_public_federation_handshake(
    url: str, payload: dict, *, timeout: float = 8.0,
    max_bytes: int = 65_536,
) -> tuple[int, object]:
    """Post only the signed pre-enrollment challenge to a pinned public HTTPS peer."""
    try:
        parsed = urlsplit(url)
    except (TypeError, ValueError) as exc:
        raise FederationTransportError("INVALID_HANDSHAKE_URL") from exc
    if (
        parsed.scheme != "https" or not parsed.hostname
        or parsed.username or parsed.password
        or parsed.port not in (None, 443)
        or parsed.path != "/fed/v1/handshake"
        or parsed.query or parsed.fragment
    ):
        raise FederationTransportError("INVALID_HANDSHAKE_URL")
    return _request_json(
        "POST", url, payload, timeout=timeout, max_bytes=max_bytes,
        allow_loopback_http=False, allow_public_post=True,
    )


def post_federation_json(
    url: str,
    payload: dict,
    *,
    timeout: float = 5.0,
    max_bytes: int = 262_144,
) -> tuple[int, object]:
    """POST a signed federation envelope over HTTPS, Tor onion, or loopback."""
    try:
        parsed = urlsplit(url)
    except (TypeError, ValueError) as exc:
        raise FederationTransportError("INVALID_ENDPOINT") from exc
    if parsed.hostname and parsed.hostname.endswith(".onion"):
        return post_onion_federation_json(
            url, payload, timeout=timeout, max_bytes=max_bytes
        )
    return _request_json(
        "POST", url, payload, timeout=timeout, max_bytes=max_bytes,
        allow_loopback_http=True,
    )
