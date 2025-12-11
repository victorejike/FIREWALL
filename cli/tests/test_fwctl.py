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

    def test_rules_allow_block_and_unban_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "fw.db")
            saved_rules = str(Path(tmp) / "custom_rules.json")

            code, list_out = self._run_cli("--db", db, "--json", "rules", "list")
            self.assertEqual(code, 0)
            self.assertGreater(len(json.loads(list_out)["rules"]), 0)

            code, add_out = self._run_cli(
                "--db", db, "--json", "rules", "add",
                "--id", "cli-test-9090", "--action", "allow", "--protocol", "tcp",
                "--port", "9090", "--save", saved_rules,
            )
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(add_out)["id"], "cli-test-9090")
            self.assertTrue(Path(saved_rules).exists())

            code, allow_out = self._run_cli("--db", db, "--json", "allow", "192.168.50.0/24")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(allow_out)["allowed"], "192.168.50.0/24")

            code, block_out = self._run_cli("--db", db, "--json", "block", "203.0.113.88", "--ttl", "120")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(block_out)["blocked"], "203.0.113.88")

            code, unban_out = self._run_cli("--db", db, "--json", "unban", "203.0.113.88")
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(unban_out)["unbanned"])

    def test_simulate_events_and_alerts_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "fw.db")
            code, sim_out = self._run_cli("--db", db, "--json", "simulate")
            self.assertEqual(code, 0)
            sim = json.loads(sim_out)
            self.assertGreaterEqual(sim["processed"], 20)
            self.assertGreater(sim["summary"]["blocked_events"], 0)

            code, ev_out = self._run_cli("--db", db, "--json", "events", "--action", "block", "--limit", "5")
            self.assertEqual(code, 0)
            self.assertGreater(len(json.loads(ev_out)["events"]), 0)

            code, alerts_out = self._run_cli("--db", db, "--json", "alerts", "--unack")
            self.assertEqual(code, 0)
            alerts = json.loads(alerts_out)["alerts"]
            self.assertGreaterEqual(len(alerts), 1)

            alert_id = str(alerts[0]["id"])
            code, ack_out = self._run_cli("--db", db, "--json", "alerts", "--ack", alert_id)
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(ack_out)["acknowledged"])


if __name__ == "__main__":
    unittest.main()
