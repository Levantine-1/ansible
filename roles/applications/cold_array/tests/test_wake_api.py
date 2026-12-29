"""Tests for array-wake-api.py: python3 -m pytest roles/applications/cold_array/tests"""
import datetime as dt
import importlib.util
import os
import pathlib
import tempfile
import unittest
from unittest import mock

_spec = importlib.util.spec_from_file_location(
    "wake_api", pathlib.Path(__file__).parent.parent / "files" / "array-wake-api.py")
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)


class ArrayTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.cfg = {"FLAG": f"{t}/QUARANTINED", "POOL": f"{t}/pool", "RUNDIR": f"{t}/run",
                    "STATE": f"{t}/state", "WAKE_CAP": "3"}
        os.makedirs(f"{t}/run"); os.makedirs(f"{t}/state")
        self.a = api.Array(self.cfg)
        self.mounted = False
        p = mock.patch.object(api.os.path, "ismount", side_effect=lambda x: self.mounted and x == self.cfg["POOL"])
        p.start(); self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)
        self.calls = []

    def runner(self, cmd, **kw):
        self.calls.append(cmd)
        open(os.path.join(self.cfg["RUNDIR"], "transition"), "w").close()   # array-wake would

    def test_states(self):
        self.assertEqual(self.a.state(), "parked")
        self.mounted = True
        self.assertEqual(self.a.state(), "online")
        open(self.cfg["FLAG"], "w").close()
        self.assertEqual(self.a.state(), "quarantined")

    def test_wake_from_parked_starts_array_wake(self):
        status, body = self.a.wake("user", runner=self.runner)
        self.assertEqual(status, 202)
        self.assertEqual(body["state"], "waking")
        self.assertEqual(self.calls[0][-2:], [api.WAKE_CMD, "user"])

    def test_wake_when_online_or_waking_does_nothing(self):
        self.mounted = True
        self.assertEqual(self.a.wake("user", runner=self.runner)[0], 200)
        self.mounted = False
        open(os.path.join(self.cfg["RUNDIR"], "transition"), "w").close()
        self.assertEqual(self.a.wake("user", runner=self.runner)[0], 200)
        self.assertEqual(self.calls, [])

    def test_quarantine_refuses_wake(self):
        open(self.cfg["FLAG"], "w").close()
        self.assertEqual(self.a.wake("user", runner=self.runner)[0], 409)
        self.assertEqual(self.calls, [])

    def test_daily_cap(self):
        with open(os.path.join(self.cfg["STATE"], f"wakes.{dt.date.today():%Y-%m-%d}"), "w") as f:
            f.write("3")
        self.assertEqual(self.a.wake("user", runner=self.runner)[0], 429)
        self.assertEqual(self.calls, [])

    def test_miss_parked_web_prompts_without_waking(self):
        st, h, _ = self.a.miss("404", "/api/assets/abc/original", "Mozilla/5.0", runner=self.runner)
        self.assertEqual((st, h["X-Cold-Archive"]), (503, "parked"))
        self.assertEqual(self.calls, [])

    def test_miss_parked_app_wakes(self):
        st, h, _ = self.a.miss("500", "/api/assets/abc/video/playback", "Immich_Android_2.1.0", runner=self.runner)
        self.assertEqual((st, h["X-Cold-Archive"]), (503, "waking"))
        self.assertEqual(len(self.calls), 1)

    def test_miss_online_passes_real_error_through(self):
        self.mounted = True
        st, h, _ = self.a.miss("404", "/api/assets/abc/original", "Mozilla/5.0", runner=self.runner)
        self.assertEqual((st, h), (404, {}))

    def test_miss_preview_thumbnail_is_not_cold(self):
        st, h, _ = self.a.miss("404", "/api/assets/abc/thumbnail?size=preview", "Mozilla/5.0", runner=self.runner)
        self.assertEqual((st, h), (404, {}))
        st, h, _ = self.a.miss("404", "/api/assets/abc/thumbnail?size=fullsize", "Mozilla/5.0", runner=self.runner)
        self.assertEqual(st, 503)

    def test_read_config_parses_shell_assignments(self):
        p = os.path.join(self.tmp.name, "config")
        with open(p, "w") as f:
            f.write('FLAG="/etc/cold-array/QUARANTINED"\nRUNDIR=/run/cold-array            # comment\nWAKE_CAP=12\n')
        c = api.read_config(p)
        self.assertEqual((c["FLAG"], c["RUNDIR"], c["WAKE_CAP"]), ("/etc/cold-array/QUARANTINED", "/run/cold-array", "12"))


if __name__ == "__main__":
    unittest.main()
