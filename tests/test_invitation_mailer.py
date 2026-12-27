from __future__ import annotations

import re
import sqlite3

from fastapi import FastAPI
from fastapi.testclient import TestClient

from omega import invitation_mailer


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(invitation_mailer.router)
    return TestClient(app, follow_redirects=False)


def _configure(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("IAO_INVITATION_EMAIL_ENABLED", "true")
    monkeypatch.setenv("IAO_INVITATION_SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("IAO_INVITATION_SMTP_PORT", "587")
    monkeypatch.setenv("IAO_INVITATION_FROM", "invitations@example.test")
    monkeypatch.setenv("IAO_INVITATION_PUBLIC_BASE_URL", "https://api.example.test")
    monkeypatch.setenv("IAO_INVITATION_CHAT_URL", "https://chat.example.test/iaogpt")


def test_subscribe_requires_explicit_consent(monkeypatch, tmp_path) -> None:
    _configure(monkeypatch, tmp_path)
    response = _client().post(
        "/v1/public/invitations/subscribe",
        json={"email": "person@example.com", "consent": False},
    )
    assert response.status_code == 400
    assert response.json()["error"] == "EXPLICIT_EMAIL_CONSENT_REQUIRED"


def test_invitation_requires_confirmation_and_supports_unsubscribe(
    monkeypatch, tmp_path
) -> None:
    _configure(monkeypatch, tmp_path)
    sent = []
    monkeypatch.setattr(invitation_mailer, "_deliver", lambda message, settings: sent.append(message))

    client = _client()
    response = client.post(
        "/v1/public/invitations/subscribe",
        json={"email": "Person@Example.com", "consent": True},
    )
    assert response.status_code == 202
    assert response.json()["status"] == "confirmation_email_queued_or_sent"
    assert len(sent) == 1
    assert sent[0]["To"] == "person@example.com"
    assert sent[0]["List-Unsubscribe"].startswith("<https://api.example.test/")

    body = sent[0].get_content()
    confirm_url = re.search(r"https://api\.example\.test/v1/public/invitations/confirm\?token=([^\s]+)", body)
    unsubscribe_url = re.search(r"https://api\.example\.test/v1/public/invitations/unsubscribe\?token=([^\s]+)", body)
    assert confirm_url and unsubscribe_url

    # A mail scanner's GET must not activate the subscription.
    preview = client.get(
        "/v1/public/invitations/confirm",
        params={"token": confirm_url.group(1)},
    )
    assert preview.status_code == 200

    confirmed = client.post(
        "/v1/public/invitations/confirm",
        data={"token": confirm_url.group(1)},
    )
    assert confirmed.status_code == 303
    assert confirmed.headers["location"] == "https://chat.example.test/iaogpt"

    connection = sqlite3.connect(tmp_path / "invitations.sqlite3")
    try:
        row = connection.execute(
            "SELECT status FROM invitation_subscribers WHERE email=?",
            ("person@example.com",),
        ).fetchone()
        assert row == ("confirmed",)
    finally:
        connection.close()

    removed_preview = client.get(
        "/v1/public/invitations/unsubscribe",
        params={"token": unsubscribe_url.group(1)},
    )
    assert removed_preview.status_code == 200
    removed = client.post(
        "/v1/public/invitations/unsubscribe",
        data={"token": unsubscribe_url.group(1)},
    )
    assert removed.status_code == 200
    assert "cancelado" in removed.text

    connection = sqlite3.connect(tmp_path / "invitations.sqlite3")
    try:
        row = connection.execute(
            "SELECT status FROM invitation_subscribers WHERE email=?",
            ("person@example.com",),
        ).fetchone()
        assert row == ("unsubscribed",)
    finally:
        connection.close()


def test_confirmation_token_is_single_use(monkeypatch, tmp_path) -> None:
    _configure(monkeypatch, tmp_path)
    sent = []
    monkeypatch.setattr(invitation_mailer, "_deliver", lambda message, settings: sent.append(message))
    client = _client()
    client.post(
        "/v1/public/invitations/subscribe",
        json={"email": "once@example.com", "consent": True},
    )
    body = sent[0].get_content()
    token = re.search(
        r"/confirm\?token=([^\s]+)", body
    ).group(1)

    assert client.get("/v1/public/invitations/confirm", params={"token": token}).status_code == 200
    assert client.post("/v1/public/invitations/confirm", data={"token": token}).status_code == 303
    assert client.post("/v1/public/invitations/confirm", data={"token": token}).status_code == 410
