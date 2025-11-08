import json
from pathlib import Path
import tempfile
import time
import unittest
from middleware.data_processor import FirewallProcessor


class DataProcessorTests(unittest.TestCase):
    def setUp(self):
        self.proc = FirewallProcessor(profile_name="default", db_path=":memory:")

    def tearDown(self):
        self.proc.close()

    def test_consumes_ndjson_stream_and_persists_decisions(self):
        now = int(time.time() * 1000)
        lines = [
            "not-json-noise",
            json.dumps({"timestamp_ms": now, "src_ip": "192.168.1.2", "dst_ip": "10.0.0.1", "protocol": "tcp", "dst_port": 443}),
            json.dumps({"timestamp_ms": now + 1, "src_ip": "185.220.101.4", "dst_ip": "10.0.0.1", "protocol": "tcp", "dst_port": 23}),
        ]
        results = self.proc.consume_ndjson_stream(lines)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["decision"]["action"], "allow")
        self.assertEqual(results[1]["decision"]["action"], "block")

    def test_port_scan_auto_bans_and_persists_profile_switch(self):
        base = int(time.time() * 1000)
        for p in range(2000, 2015):
            self.proc.process_packet_dict({
                "timestamp_ms": base + p,
                "src_ip": "198.51.100.77",
                "dst_ip": "10.0.0.1",
                "protocol": "tcp",
                "dst_port": p,
                "syn": True,
            })

        self.proc.switch_profile("home-lab")
        res = self.proc.process_packet_dict({
            "timestamp_ms": base + 5000,
            "src_ip": "198.51.100.77",
            "dst_ip": "10.0.0.1",
            "protocol": "tcp",
            "dst_port": 443,
        })
        self.assertEqual(res["decision"]["matched_rule_id"], "dynamic-ids-ban")

    def test_cpp_demo_capture_integration_when_binary_built(self):
        binary = Path(__file__).resolve().parent.parent.parent / "backend" / "bin" / "firewall_capture"
        if not binary.exists():
            self.skipTest("C++ binary not built")
        results = self.proc.ingest_cpp_capture(binary, mode="demo")
        self.assertEqual(len(results), 5)

    def test_subscriber_broadcast_and_blocklist_export(self):
        received = []
        self.proc.subscribe(received.append)
        now = int(time.time() * 1000)
        self.proc.manual_ban_ip("203.0.113.200", ttl_sec=120, reason="Test export")
        self.proc.process_packet_dict({
            "timestamp_ms": now,
            "src_ip": "192.168.1.10",
            "dst_ip": "10.0.0.1",
            "protocol": "tcp",
            "dst_port": 443,
        })
        self.assertEqual(len(received), 1)
        self.proc.unsubscribe(received.append)

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "blocklist.txt"
            count = self.proc.export_blocklist_txt(out_path)
            self.assertEqual(count, 1)
            self.assertIn("203.0.113.200", out_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
