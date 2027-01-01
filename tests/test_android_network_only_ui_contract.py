from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACTIVITY = (ROOT / "mobile/android/app/src/main/java/org/iaogpt/edge/MainActivity.kt").read_text(encoding="utf-8")


def test_network_only_onboarding_never_requires_a_publisher_public_key():
    network_flow = ACTIVITY.split('val acceptNetwork = Button(this)', 1)[1].split('val connectPeer = Button(this)', 1)[0]
    assert "EdgeNetworkConsent.create(seed" in network_flow
    assert "publisherKey" not in network_flow
    assert "identity.loadOrCreateSeed()" in network_flow


def test_storage_publisher_key_is_hidden_until_separate_explicit_opt_in():
    assert 'val storageOptIn = CheckBox(this)' in ACTIVITY
    assert "isChecked = false" in ACTIVITY.split("val storageOptIn = CheckBox(this)", 1)[1].split("val publisherKey", 1)[0]
    assert "visibility = View.GONE" in ACTIVITY.split("val publisherKey = EditText(this)", 1)[1].split("val networkConsent", 1)[0]
    assert "storageOptIn.setOnCheckedChangeListener" in ACTIVITY
    assert "publisherKey.visibility = if (enabled) View.VISIBLE else View.GONE" in ACTIVITY
    assert "enable.isEnabled = enabled" in ACTIVITY
    assert "publisherKey.text.clear()" in ACTIVITY


def test_storage_opt_in_is_not_implicitly_enabled_by_network_consent():
    network_flow = ACTIVITY.split('val acceptNetwork = Button(this)', 1)[1].split('val connectPeer = Button(this)', 1)[0]
    assert "storageOptIn" not in network_flow
    assert "enableByOwnerAction(" not in network_flow
    assert "enableNetworkOnlyByOwnerAction(signedConsent)" in network_flow
