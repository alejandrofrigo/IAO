import unittest

from omega.config import load_settings


class ConfigTests(unittest.TestCase):
    def test_defaults(self) -> None:
        s = load_settings({})
        self.assertEqual((s.app_env, s.port, s.model_adapter), ("development", 8080, "disabled"))

    def test_accepts_local_ollama_without_provider_secret(self) -> None:
        s = load_settings({"MODEL_ADAPTER": "ollama"})
        self.assertEqual(s.model_adapter, "ollama")

    def test_rejects_hosted_vendor_model_providers(self) -> None:
        for provider in ("openai", "anthropic", "gemini", "groq", "deepseek"):
            with self.subTest(provider=provider):
                with self.assertRaisesRegex(ValueError, "CENTRAL_MODEL_PROVIDER_FORBIDDEN"):
                    load_settings({"MODEL_PROVIDER": provider})
    def test_rejects_bad_env(self) -> None:
        with self.assertRaises(ValueError):
            load_settings({"APP_ENV": "prod-ish"})

    def test_rejects_bad_port(self) -> None:
        with self.assertRaises(ValueError):
            load_settings({"PORT": "99999"})
