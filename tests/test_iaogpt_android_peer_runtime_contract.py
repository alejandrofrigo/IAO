from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_android_peer_plan_matches_existing_rust_edge_core() -> None:
    cargo = (ROOT / "mobile" / "rust" / "edge-core" / "Cargo.toml").read_text(encoding="utf-8")
    source = (ROOT / "mobile" / "rust" / "edge-core" / "src" / "lib.rs").read_text(encoding="utf-8")
    plan = (ROOT / "docs" / "architecture" / "android-native-peer-runtime.md").read_text(encoding="utf-8")

    for feature in ('"tcp"', '"quic"', '"noise"', '"yamux"', '"identify"', '"kad"',
                    '"request-response"', '"relay"', '"autonat"', '"dcutr"'):
        assert feature in cargo
    assert 'uniffi = { version = "0.29"' in cargo
    assert "uniffi::setup_scaffolding!();" in source
    assert "verify_replica_receipt" in source
    assert "mobile/rust/edge-core" in plan
    assert "Android application module" in plan
    assert "remoteMessaging" in plan
    assert "PHONE_PEER_INDEPENDENTLY_ADMITTED" in plan


def test_android_plan_does_not_confuse_scheduled_work_with_a_persistent_peer() -> None:
    plan = (ROOT / "docs" / "architecture" / "android-native-peer-runtime.md").read_text(encoding="utf-8")

    assert "WorkManager" in plan
    assert "not a continuously listening P2P socket host" in plan
    assert "six-hour-per-24-hour limit" in plan
    assert "Android 16" in plan
    assert "explicit user action" in plan
    assert "Do not label it a persistent phone peer" in plan


def test_browser_https_admission_is_not_mislabeled_as_native_libp2p_transport() -> None:
    plan = (ROOT / "docs" / "architecture" / "android-native-peer-runtime.md").read_text(encoding="utf-8")

    assert "authenticated client/server bridge" in plan
    assert "do not make the browser a libp2p host" in plan
    assert "direct browser-to-native libp2p transport" in plan
    assert "independently operated native peer over the public Internet" in plan
