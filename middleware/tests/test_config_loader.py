import tempfile
import unittest
from pathlib import Path
from middleware.config_loader import (
    ConfigValidationError,
    list_profiles,
    load_profile,
    load_ruleset,
    save_ruleset,
)


class ConfigLoaderTests(unittest.TestCase):
    def test_all_shipped_profiles_load_cleanly(self):
        profiles = list_profiles()
        for expected in ("default", "home-network", "home-lab", "app-server", "strict-lockdown"):
            self.assertIn(expected, profiles)
            loaded = load_profile(expected)
            self.assertEqual(loaded["profile"], expected if expected != "default" else "default")
            self.assertGreater(len(loaded["rules"]), 0)

    def test_rejects_invalid_cidr(self):
        bad = {
            "version": "1.0.0",
            "profile": "broken",
            "defaults": {"inbound": "block", "outbound": "allow"},
            "rules": [
                {
                    "id": "r1",
                    "action": "block",
                    "direction": "inbound",
                    "protocol": "tcp",
                    "src_cidr": "999.999.999.999/32",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "bad.json"
            with self.assertRaises(ConfigValidationError):
                save_ruleset(out, bad)

    def test_atomic_save_and_reload(self):
        valid = load_profile("home-lab")
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "custom.json"
            save_ruleset(target, valid)
            reloaded = load_ruleset(target)
            self.assertEqual(reloaded["profile"], "home-lab")
            self.assertEqual(len(reloaded["rules"]), len(valid["rules"]))


if __name__ == "__main__":
    unittest.main()
