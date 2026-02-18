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


if __name__ == "__main__":
    unittest.main()
