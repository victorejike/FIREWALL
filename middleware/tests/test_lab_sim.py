import threading
import unittest
from middleware.api_server import create_server
from scripts.lab_sim import SCENARIOS, build_scenario, run_simulation


class LabSimTests(unittest.TestCase):
    def test_all_scenario_builders_produce_valid_packets(self):
        for name in SCENARIOS:
            packets = build_scenario(name, now_ms=1_700_000_000_000)
            self.assertGreater(len(packets), 0)
            for pkt in packets:
                self.assertIn("src_ip", pkt)
                self.assertIn("dst_ip", pkt)
                self.assertIn("protocol", pkt)
                self.assertIn("dst_port", pkt)

    def test_direct_and_http_simulation_modes(self):
        direct = run_simulation(scenario="all", profile="home-lab", db_path=":memory:")
        self.assertEqual(direct["mode"], "direct")
        self.assertGreater(direct["processed"], 80)
        self.assertGreater(direct["summary"]["blocked_events"], 0)
        self.assertGreater(direct["summary"]["unacknowledged_alerts"], 0)

        server = create_server(host="127.0.0.1", port=0, profile="home-network", db_path=":memory:")
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            http_out = run_simulation(scenario="port_scan", api_url=f"http://127.0.0.1:{port}")
            self.assertEqual(http_out["mode"], "http")
            self.assertGreaterEqual(http_out["sent"], 24)
            alerts = server.processor.storage.list_alerts()
            self.assertGreaterEqual(len(alerts), 1)
        finally:
            server.shutdown()
            server.server_close()
            server.processor.close()

    def test_unknown_scenario_raises_value_error(self):
        with self.assertRaises(ValueError):
            build_scenario("nonexistent")


if __name__ == "__main__":
    unittest.main()
