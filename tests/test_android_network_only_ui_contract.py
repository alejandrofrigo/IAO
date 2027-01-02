from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ACTIVITY = (ROOT / "mobile/android/app/src/main/java/org/iaogpt/edge/MainActivity.kt").read_text(encoding="utf-8")
SERVICE = (ROOT / "mobile/android/app/src/main/java/org/iaogpt/edge/EdgeNodeService.kt").read_text(encoding="utf-8")
TRANSPORT = (ROOT / "mobile/android/app/src/main/java/org/iaogpt/edge/RustEdgeP2PTransport.kt").read_text(encoding="utf-8")


class AndroidNetworkOnlyUiContractTests(unittest.TestCase):
    def test_network_only_onboarding_never_requires_a_publisher_public_key(self):
        network_flow = ACTIVITY.split('val acceptNetwork = Button(this)', 1)[1].split('val connectPeer = Button(this)', 1)[0]
        self.assertIn("EdgeNetworkConsent.create(seed", network_flow)
        self.assertNotIn("publisherKey", network_flow)
        self.assertIn("identity.loadOrCreateSeed()", network_flow)

    def test_storage_publisher_key_is_hidden_until_separate_explicit_opt_in(self):
        self.assertIn('val storageOptIn = CheckBox(this)', ACTIVITY)
        storage_opt_in = ACTIVITY.split("val storageOptIn = CheckBox(this)", 1)[1].split("val publisherKey", 1)[0]
        self.assertIn("isChecked = false", storage_opt_in)
        publisher_field = ACTIVITY.split("val publisherKey = EditText(this)", 1)[1].split("val networkConsent", 1)[0]
        self.assertIn("visibility = View.GONE", publisher_field)
        self.assertIn("storageOptIn.setOnCheckedChangeListener", ACTIVITY)
        self.assertIn("publisherKey.visibility = if (enabled) View.VISIBLE else View.GONE", ACTIVITY)
        self.assertIn("enable.isEnabled = enabled", ACTIVITY)
        self.assertIn("publisherKey.text.clear()", ACTIVITY)

    def test_first_peer_join_uses_native_kademlia_bootstrap_and_persists_hint(self):
        connect_flow = ACTIVITY.split("val connectPeer = Button(this)", 1)[1].split("val inspectNode", 1)[0]
        self.assertIn("EdgeNodeService.bootstrap(this@MainActivity, address)", connect_flow)
        self.assertNotIn("EdgeNodeService.dial(this@MainActivity, address)", connect_flow)
        self.assertIn("ACTION_BOOTSTRAP", SERVICE)
        self.assertIn("transport.bootstrapPeer(address)", SERVICE)
        self.assertIn("node.bootstrapPeer(address)", TRANSPORT)

    def test_storage_opt_in_is_not_implicitly_enabled_by_network_consent(self):
        network_flow = ACTIVITY.split('val acceptNetwork = Button(this)', 1)[1].split('val connectPeer = Button(this)', 1)[0]
        self.assertNotIn("storageOptIn", network_flow)
        self.assertNotIn("enableByOwnerAction(", network_flow)
        self.assertIn("enableNetworkOnlyByOwnerAction(signedConsent)", network_flow)


if __name__ == "__main__":
    unittest.main()
