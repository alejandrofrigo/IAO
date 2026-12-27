from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_public_mobile_chat_exposes_the_federation_invitation():
    source = (ROOT / "web" / "local-chat.html").read_text(encoding="utf-8")
    assert "./federation-invitation.html" in source
    prompt = (ROOT / "web" / "federation-invitation-prompt.js").read_text(encoding="utf-8")
    assert "Este teléfono puede crear una identidad propia y solicitar admisión como peer BASIC" in prompt


def test_invitation_requires_explicit_acceptance_and_supports_rejection():
    source = (ROOT / "web" / "federation-invitation.html").read_text(encoding="utf-8")
    assert "Aceptar invitación BASIC" in source
    assert "Rechazar" in source
    assert "No envía una notificación push" in source


def test_invitation_signs_local_message_only_consent_and_denies_privileged_scopes():
    source = (ROOT / "web" / "federation-invitation.js").read_text(encoding="utf-8")
    assert 'name:"Ed25519"' in source
    assert "crypto.subtle.sign(" in source
    assert "identity.privateKey" in source
    assert '"federation.message"' in source
    assert '"remote.task.execute"' in source
    assert '"storage.contribute"' in source
    assert '"relay.host"' in source
    assert '"federated.memory.sync"' in source
    assert '"device.control"' in source
    assert '"private.data.read"' in source
    assert "CONSENT_SIGNED_CANDIDATE" in source
    assert "basic-consent" in source


def test_invitation_does_not_claim_membership_before_bilateral_handshake():
    html = (ROOT / "web" / "federation-invitation.html").read_text(encoding="utf-8")
    script = (ROOT / "web" / "federation-invitation.js").read_text(encoding="utf-8")
    assert "no declara que ya seas miembro" in html
    assert "PENDIENTE DE HANDSHAKE BILATERAL" in script


def test_chat_entry_automatically_prompts_uninvited_mobile_visitors():
    html = (ROOT / "web" / "local-chat.html").read_text(encoding="utf-8")
    prompt = (ROOT / "web" / "federation-invitation-prompt.js").read_text(encoding="utf-8")
    assert 'src="./federation-invitation-prompt.js"' in html
    assert "presentInvitationPrompt()" in prompt
    assert "CONSENT_SIGNED_CANDIDATE" in prompt
    assert "DECLINED" in prompt
    assert "Revisar y aceptar invitación" in prompt


def test_service_worker_caches_invitation_assets():
    source = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    assert '"./federation-invitation.html"' in source
    assert '"./federation-invitation.js"' in source
    assert '"./federation-invitation-prompt.js"' in source
