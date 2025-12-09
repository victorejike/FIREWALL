import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from cli.fwctl import main


class FwctlTests(unittest.TestCase):
    def _run_cli(self, *args: str):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(list(args))
        return code, buf.getvalue()

    def test_status_profiles_and_apply_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "fw.db")
            code, out = self._run_cli("--db", db, "--json", "status")
            self.assertEqual(code, 0)
            status = json.loads(out)
            self.assertEqual(status["profile"], "default")
            self.assertGreater(status["rules_loaded"], 0)

            code, prof_out = self._run_cli("--db", db, "--json", "profiles")
            self.assertEqual(code, 0)
            self.assertIn("home-network", json.loads(prof_out)["profiles"])

            code, apply_out = self._run_cli("--db", db, "--json", "apply", "home-lab")
            self.assertEqual(code, 0)
            preview = json.loads(apply_out)
            self.assertTrue(preview["dry_run"])
            self.assertFalse(preview["applied"])
            self.assertIn("nftables_script", preview)


if __name__ == "__main__":
    unittest.main()
