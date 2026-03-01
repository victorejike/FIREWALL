from pathlib import Path
import tempfile
import threading
import time
import unittest
from middleware.api_server import create_server
from middleware.data_processor import FirewallProcessor


class EndToEndPipelineTests(unittest.TestCase):
    def test_cpp_capture_to_processor_and_blocklist_export(self):
        root = Path(__file__).resolve().parent.parent
        cpp_bin = root / "backend" / "bin" / "firewall_capture"
        if not cpp_bin.exists():
            self.skipTest("C++ binary backend/bin/firewall_capture not compiled")

        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "e2e.db")
            blocklist = Path(tmp) / "blocklist.txt"
            proc = FirewallProcessor(profile_name="home-lab", db_path=db_path)
            try:
                decisions = proc.ingest_cpp_capture(str(cpp_bin), mode="demo")
                self.assertGreater(len(decisions), 0)
                proc.manual_ban_ip("203.0.113.200", ttl_sec=600, reason="E2E block")
                count = proc.export_blocklist_txt(blocklist)
                self.assertGreaterEqual(count, 1)
                self.assertIn("203.0.113.200", blocklist.read_text(encoding="utf-8"))
            finally:
                proc.close()


if __name__ == "__main__":
    unittest.main()
