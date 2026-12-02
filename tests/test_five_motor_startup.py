from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import iao_five_motor_supervisor as supervisor


class FiveMotorStartupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.state = Path(self.temp.name) / ".state" / "iao-five-motors"
        self.config = self.state / "adapters.json"
        self.patches = [
            patch.object(supervisor, "STATE", self.state),
            patch.object(supervisor, "CONFIG", self.config),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self) -> None:
        for item in reversed(self.patches):
            item.stop()
        self.temp.cleanup()

    def test_defaults_configure_five_independent_entrypoints(self) -> None:
        motors = supervisor.adapters()
        expected = {
            "PADGE",
            "AUTONOMY_CONTINUOUS",
            "GUARDIAN",
            "NODE_NETWORK",
            "DISTRIBUTED_INTELLIGENCE",
        }
        self.assertEqual(set(motors), expected)
        for name, spec in motors.items():
            self.assertTrue(spec["enabled"], name)
            self.assertTrue(spec["command"], name)
            self.assertEqual(spec["command"][0], supervisor.sys.executable)
            entrypoint = Path(supervisor.ROOT) / spec["command"][1]
            self.assertTrue(entrypoint.is_file(), f"{name}: {entrypoint}")

    def test_existing_operator_config_is_preserved_and_missing_motors_added(self) -> None:
        self.state.mkdir(parents=True)
        custom = {
            "motors": {
                "PADGE": {
                    "command": [supervisor.sys.executable, "custom/padge.py"],
                    "enabled": False,
                    "operator_note": "preserve",
                }
            }
        }
        self.config.write_text(json.dumps(custom), encoding="utf-8")
        motors = supervisor.adapters()
        self.assertEqual(motors["PADGE"]["command"], custom["motors"]["PADGE"]["command"])
        self.assertFalse(motors["PADGE"]["enabled"])
        self.assertEqual(motors["PADGE"]["operator_note"], "preserve")
        self.assertEqual(
            set(motors),
            {
                "PADGE",
                "AUTONOMY_CONTINUOUS",
                "GUARDIAN",
                "NODE_NETWORK",
                "DISTRIBUTED_INTELLIGENCE",
            },
        )

    def test_status_never_claims_unconfigured_defaults(self) -> None:
        motors = supervisor.adapters()
        self.assertTrue(all(spec["enabled"] and spec["command"] for spec in motors.values()))


if __name__ == "__main__":
    unittest.main()
