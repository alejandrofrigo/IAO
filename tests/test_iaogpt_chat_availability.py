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
            '<script type="module" src="./iaogpt-gpt.js"></script>'
            '<script src="https://example.invalid/external.js"></script></body></html>'
        )
        self.assertEqual(
            parser.assets,
            ["./manifest.webmanifest", "./hostless-federation.js", "./iaogpt-gpt.js"],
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


    def test_local_bundle_check_never_uses_network_and_finds_peer_assets(self):
        report = MODULE.check_local_bundle(Path(__file__).resolve().parents[1])
        self.assertEqual(report["status"], "LOCAL_BUNDLE_VALID")
        self.assertEqual(report["network_requests"], 0)
        self.assertEqual(report["remote_dependencies"], 0)
