"""Double-opt-in email invitations for the public IAOGPT chat.

Addresses are mailed only after an explicit request from their owner. Confirmation
and unsubscribe actions require a deliberate POST, so link scanners cannot trigger
them merely by fetching a URL. SMTP credentials are runtime-only secrets.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import time
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import parse_qs, quote

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

router = APIRouter()
_EMAIL_RE = re.compile(r"^[^\\s@]{1,64}@[^\\s@.]+(?:\\.[^\\s@.]+)+$")
_TOKEN_BYTES = 32
_RATE_WINDOW_SECONDS = 900
_RATE_MAX = 5
_CHAT_URL_DEFAULT = "https://alejandrofrigo.github.io/IAO/iaogpt-gpt.html"


def _database_path() -> Path:
    configured = os.environ.get("IAO_INVITATIONS_DB", "").strip()
    if configured:
        path = Path(configured)
    else:
        path = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao")) / "invitations.sqlite3"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(_database_path(), timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute(
        """CREATE TABLE IF NOT EXISTS invitation_subscribers (
            email TEXT PRIMARY KEY,
            status TEXT NOT NULL CHECK(status IN ('pending','confirmed','unsubscribed')),
            confirm_token_hash TEXT,
            unsubscribe_token_hash TEXT NOT NULL,
            consent_at REAL NOT NULL,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )"""
    )
    connection.execute(
        """CREATE TABLE IF NOT EXISTS invitation_rate_limits (
            bucket TEXT NOT NULL,
            created_at REAL NOT NULL
        )"""
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_invitation_rate_limits "
        "ON invitation_rate_limits(bucket, created_at)"
    )
    connection.commit()
    return connection


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _smtp_settings() -> dict[str, str | int | bool]:
    host = os.environ.get("IAO_INVITATION_SMTP_HOST", "").strip()
    sender = os.environ.get("IAO_INVITATION_FROM", "").strip()
    username = os.environ.get("IAO_INVITATION_SMTP_USERNAME", "").strip()
    password = os.environ.get("IAO_INVITATION_SMTP_PASSWORD", "")
    base_url = os.environ.get("IAO_INVITATION_PUBLIC_BASE_URL", "").strip().rstrip("/")
    if not host or not sender or not base_url:
        raise RuntimeError("INVITATION_MAIL_TRANSPORT_NOT_CONFIGURED")
    if not base_url.startswith("https://"):
        raise RuntimeError("INVITATION_PUBLIC_BASE_URL_MUST_USE_HTTPS")
    try:
        port = int(os.environ.get("IAO_INVITATION_SMTP_PORT", "587"))
    except ValueError as exc:
        raise RuntimeError("INVITATION_SMTP_PORT_INVALID") from exc
    if not 1 <= port <= 65535:
        raise RuntimeError("INVITATION_SMTP_PORT_INVALID")
    return {
        "host": host,
        "port": port,
        "sender": sender,
        "username": username,
        "password": password,
        "base_url": base_url,
        "use_ssl": os.environ.get("IAO_INVITATION_SMTP_SSL", "").lower()
        in {"1", "true", "yes"},
        "use_starttls": os.environ.get("IAO_INVITATION_SMTP_STARTTLS", "true").lower()
        not in {"0", "false", "no"},
    }


def _rate_limit(request: Request, email: str) -> bool:
    address = request.client.host if request.client else "unknown"
    ip_bucket = "ip:" + hashlib.sha256(address.encode()).hexdigest()
    email_bucket = "email:" + hashlib.sha256(email.encode()).hexdigest()
    now = time.time()
    connection = _connect()
    try:
        connection.execute(
            "DELETE FROM invitation_rate_limits WHERE created_at < ?",
            (now - 86400,),
        )
        for bucket in (ip_bucket, email_bucket):
            count = connection.execute(
                "SELECT COUNT(*) FROM invitation_rate_limits "
                "WHERE bucket=? AND created_at>=?",
                (bucket, now - _RATE_WINDOW_SECONDS),
            ).fetchone()[0]
            if count >= _RATE_MAX:
                connection.commit()
                return False
        connection.executemany(
            "INSERT INTO invitation_rate_limits(bucket, created_at) VALUES (?, ?)",
            ((ip_bucket, now), (email_bucket, now)),
        )
        connection.commit()
        return True
    finally:
        connection.close()


def _deliver(message: EmailMessage, settings: dict[str, str | int | bool]) -> None:
    host = str(settings["host"])
    port = int(settings["port"])
    context = ssl.create_default_context()
    username = str(settings["username"])
    password = str(settings["password"])
    if settings["use_ssl"] is True:
        with smtplib.SMTP_SSL(host, port, context=context, timeout=20) as server:
            if username:
                server.login(username, password)
            server.send_message(message)
    else:
        with smtplib.SMTP(host, port, timeout=20) as server:
            server.ehlo()
            if settings["use_starttls"] is True:
                server.starttls(context=context)
                server.ehlo()
            if username:
                server.login(username, password)
            server.send_message(message)


def _confirmation_form(token: str, action: str, title: str, button: str) -> str:
    return (
        "<!doctype html><html lang='es'><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>IAOGPT</title><body style='font:16px system-ui;max-width:36rem;"
        "margin:12vh auto;padding:1.5rem;background:#171717;color:#eee'>"
        f"<h1>{title}</h1><p>Confirma esta acción para continuar.</p>"
        f"<form method='post' action='/v1/public/invitations/{action}'>"
        f"<input type='hidden' name='token' value='{token}'>"
        f"<button type='submit'>{button}</button></form></body></html>"
    )


def _posted_token(request_body: bytes) -> str:
    values = parse_qs(request_body.decode("utf-8", errors="replace"))
    return values.get("token", [""])[0]


@router.post("/v1/public/invitations/subscribe")
async def subscribe(request: Request) -> JSONResponse:
    """Request one invitation email; explicit consent and double opt-in are mandatory."""
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"error": "INVALID_JSON"})
    if not isinstance(payload, dict):
        return JSONResponse(status_code=400, content={"error": "INVALID_REQUEST"})
    email = payload.get("email")
    if not isinstance(email, str):
        return JSONResponse(status_code=422, content={"error": "VALID_EMAIL_REQUIRED"})
    email = email.strip().lower()
    if len(email) > 254 or not _EMAIL_RE.fullmatch(email):
        return JSONResponse(status_code=422, content={"error": "VALID_EMAIL_REQUIRED"})
    if payload.get("consent") is not True:
        return JSONResponse(
            status_code=400,
            content={"error": "EXPLICIT_EMAIL_CONSENT_REQUIRED"},
        )
    if os.environ.get("IAO_INVITATION_EMAIL_ENABLED", "").lower() not in {
        "1", "true", "yes"
    }:
        return JSONResponse(status_code=503, content={"error": "INVITATION_EMAIL_DISABLED"})
    try:
        settings = _smtp_settings()
    except RuntimeError as exc:
        return JSONResponse(status_code=503, content={"error": str(exc)})
    if not _rate_limit(request, email):
        return JSONResponse(status_code=429, content={"error": "INVITATION_RATE_LIMITED"})

    token = secrets.token_urlsafe(_TOKEN_BYTES)
    unsubscribe_token = secrets.token_urlsafe(_TOKEN_BYTES)
    now = time.time()
    connection = _connect()
    try:
        existing = connection.execute(
            "SELECT status FROM invitation_subscribers WHERE email=?", (email,)
        ).fetchone()
        if existing and existing["status"] == "confirmed":
            return JSONResponse(status_code=202, content={"status": "already_subscribed"})
        connection.execute(
            """INSERT INTO invitation_subscribers
               (email,status,confirm_token_hash,unsubscribe_token_hash,consent_at,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?)
               ON CONFLICT(email) DO UPDATE SET
                 status='pending', confirm_token_hash=excluded.confirm_token_hash,
                 unsubscribe_token_hash=excluded.unsubscribe_token_hash,
                 consent_at=excluded.consent_at, updated_at=excluded.updated_at""",
            (email, "pending", _digest(token), _digest(unsubscribe_token), now, now, now),
        )
        connection.commit()
    finally:
        connection.close()

    base_url = str(settings["base_url"])
    confirm_url = (
        f"{base_url}/v1/public/invitations/confirm?token={quote(token)}"
    )
    unsubscribe_url = (
        f"{base_url}/v1/public/invitations/unsubscribe?token={quote(unsubscribe_token)}"
    )
    body = (
        "Has solicitado una invitación de IAOGPT.\n\n"
        "Para confirmar tu dirección y recibir la invitación al chat, abre este enlace:\n"
        f"{confirm_url}\n\n"
        "Si no solicitaste esta invitación, ignora este mensaje. "
        "No se activará ninguna suscripción.\n\n"
        f"Unsubscribe: {unsubscribe_url}\n"
    )
    message = EmailMessage()
    message["From"] = str(settings["sender"])
    message["To"] = email
    message["Subject"] = "Confirma tu invitación a IAOGPT"
    message["List-Unsubscribe"] = f"<{unsubscribe_url}>"
    message.set_content(body)
    try:
        _deliver(message, settings)
    except Exception:
        return JSONResponse(
            status_code=503,
            content={"error": "INVITATION_EMAIL_DELIVERY_FAILED"},
        )
    return JSONResponse(
        status_code=202,
        content={"status": "confirmation_email_queued_or_sent"},
    )


@router.get("/v1/public/invitations/confirm")
def confirm_form(token: str = "") -> HTMLResponse:
    if not token or len(token) > 256:
        return HTMLResponse("Enlace de confirmación no válido.", status_code=400)
    connection = _connect()
    try:
        row = connection.execute(
            "SELECT status FROM invitation_subscribers WHERE confirm_token_hash=?",
            (_digest(token),),
        ).fetchone()
    finally:
        connection.close()
    if row is None or row["status"] != "pending":
        return HTMLResponse("El enlace ya fue utilizado o no es válido.", status_code=410)
    return HTMLResponse(
        _confirmation_form(token, "confirm", "Confirma tu invitación", "CONFIRMAR Y ENTRAR")
    )


@router.post("/v1/public/invitations/confirm")
async def confirm(request: Request) -> HTMLResponse | RedirectResponse:
    token = _posted_token(await request.body())
    if not token or len(token) > 256:
        return HTMLResponse("Enlace de confirmación no válido.", status_code=400)
    connection = _connect()
    try:
        row = connection.execute(
            "SELECT email,status FROM invitation_subscribers WHERE confirm_token_hash=?",
            (_digest(token),),
        ).fetchone()
        if row is None or row["status"] != "pending":
            return HTMLResponse("El enlace ya fue utilizado o no es válido.", status_code=410)
        connection.execute(
            "UPDATE invitation_subscribers SET status='confirmed',"
            "confirm_token_hash=NULL,updated_at=? WHERE email=?",
            (time.time(), row["email"]),
        )
        connection.commit()
    finally:
        connection.close()
    chat_url = os.environ.get("IAO_INVITATION_CHAT_URL", _CHAT_URL_DEFAULT).strip()
    if not chat_url.startswith("https://"):
        chat_url = _CHAT_URL_DEFAULT
    return RedirectResponse(chat_url, status_code=303)


@router.get("/v1/public/invitations/unsubscribe")
def unsubscribe_form(token: str = "") -> HTMLResponse:
    if not token or len(token) > 256:
        return HTMLResponse("Enlace de baja no válido.", status_code=400)
    connection = _connect()
    try:
        row = connection.execute(
            "SELECT email FROM invitation_subscribers WHERE unsubscribe_token_hash=?",
            (_digest(token),),
        ).fetchone()
    finally:
        connection.close()
    if row is None:
        return HTMLResponse("El enlace de baja no es válido.", status_code=410)
    return HTMLResponse(
        _confirmation_form(token, "unsubscribe", "Cancelar invitaciones", "DARME DE BAJA")
    )


@router.post("/v1/public/invitations/unsubscribe")
async def unsubscribe(request: Request) -> HTMLResponse:
    token = _posted_token(await request.body())
    if not token or len(token) > 256:
        return HTMLResponse("Enlace de baja no válido.", status_code=400)
    connection = _connect()
    try:
        row = connection.execute(
            "SELECT email FROM invitation_subscribers WHERE unsubscribe_token_hash=?",
            (_digest(token),),
        ).fetchone()
        if row is None:
            return HTMLResponse("El enlace de baja no es válido.", status_code=410)
        connection.execute(
            "UPDATE invitation_subscribers SET status='unsubscribed',"
            "confirm_token_hash=NULL,updated_at=? WHERE email=?",
            (time.time(), row["email"]),
        )
        connection.commit()
    finally:
        connection.close()
    return HTMLResponse("Has cancelado las invitaciones por correo de IAOGPT.")
