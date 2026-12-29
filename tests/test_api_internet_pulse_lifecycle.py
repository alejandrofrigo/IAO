from __future__ import annotations

import os
import unittest
from unittest.mock import patch

try:
    from fastapi.testclient import TestClient
    from apps.api import main as api_main
    HAVE = True
except ImportError:
    HAVE = False


class _FakePulse:
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.started = False
        self.stopped = False
        self.instances.append(self)

    def start(self):
        self.started = True

    def stop(self):
        self.stopped = True

    def snapshot(self):
        return {
            "state": "ONLINE",
            "sequence": 1,
            "checked_at": 123.0,
            "successful_targets": 1,
            "total_targets": 3,
            "consecutive_failures": 0,
        }


@unittest.skipUnless(HAVE, "fastapi/httpx not installed (offline sandbox)")
class InternetPulseLifecycleTests(unittest.TestCase):
    def setUp(self):
        _FakePulse.instances.clear()

    def test_monitor_is_opt_in_and_stops_on_shutdown(self):
        with patch.dict(os.environ, {"IAO_ENABLE_INTERNET_PULSE": "true"}):
            with patch("omega.internet_pulse.InternetPulse", _FakePulse):
                with TestClient(api_main.app) as client:
                    self.assertEqual(len(_FakePulse.instances), 1)
                    pulse = _FakePulse.instances[0]
                    self.assertTrue(pulse.started)
                    response = client.get("/health/internet-pulse")
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.json()["monitor"], "running")
                    self.assertEqual(response.json()["state"], "ONLINE")
                self.assertTrue(pulse.stopped)

    def test_monitor_does_not_start_by_default(self):
        with patch.dict(os.environ, {"IAO_ENABLE_INTERNET_PULSE": "false"}):
            with patch("omega.internet_pulse.InternetPulse", _FakePulse):
                with TestClient(api_main.app) as client:
                    self.assertEqual(_FakePulse.instances, [])
                    response = client.get("/health/internet-pulse")
                    self.assertEqual(response.status_code, 503)
                    self.assertEqual(response.json()["reason"], "INTERNET_PULSE_NOT_STARTED")

    def test_pulse_status_is_unavailable_outside_lifespan(self):
        previous = api_main._internet_pulse
        api_main._internet_pulse = None
        try:
            response = TestClient(api_main.app).get("/health/internet-pulse")
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.json()["reason"], "INTERNET_PULSE_NOT_STARTED")
        finally:
            api_main._internet_pulse = previous
