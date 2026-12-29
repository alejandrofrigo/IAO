import importlib.util
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "check_iaogpt_chat_availability.py"
SPEC = importlib.util.spec_from_file_location("availability_probe", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class AvailabilityProbeTests(unittest.TestCase):
    def test_parser_finds_local_runtime_assets(self):
        parser = MODULE.AssetParser()
        parser.feed(
            '<html><head><link rel="manifest" href="./manifest.webmanifest">'
            '</head><body><script src="./hostless-federation.js"></script>'
            '<script src="./iao-transformers.bundle.js"></script>'
            '<script type="module" src="./iaogpt-gpt.js"></script>'
            '<script src="https://example.invalid/external.js"></script></body></html>'
        )
        self.assertEqual(
            parser.assets,
            ["./manifest.webmanifest", "./hostless-federation.js", "./iao-transformers.bundle.js", "./iaogpt-gpt.js"],
        )

    def test_parser_ignores_remote_and_fragment_links(self):
        parser = MODULE.AssetParser()
        parser.feed(
            '<link rel="stylesheet" href="https://cdn.invalid/site.css">'
            '<link rel="stylesheet" href="#theme">'
            '<script src="/absolute/path.js"></script>'
        )
        self.assertEqual(parser.assets, ["/absolute/path.js"])


if __name__ == "__main__":
    unittest.main()


def test_public_chat_availability_checks_self_hosted_runtime_and_integrity():
    source = (Path(__file__).resolve().parents[1] / "scripts" / "check_iaogpt_chat_availability.py").read_text(encoding="utf-8")
    assert "iao-transformers.bundle.js" in source
    assert "iaogpt-model-manifest.json" in source
    assert "onnxruntime/manifest.json" in source
    assert "RUNTIME_STREAMING_SHA256_VERIFICATION" in source
    assert "pinned_model_config_unreachable" in source


def test_public_chat_availability_prefers_self_hosted_nostr_bundle():
    source = (Path(__file__).resolve().parents[1] / "scripts" / "check_iaogpt_chat_availability.py").read_text(encoding="utf-8")
    assert 'urljoin(pages_base, "./nostr-tools.bundle.js")' in source
    assert 'nostr_signaling_bundle_invalid' in source
    assert "IAOGPT_NOSTR_TOOLS" in source
    assert "federation_bootstrap_invalid" in source
