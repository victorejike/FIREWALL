from pathlib import Path
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from urllib.request import Request, urlopen
from middleware.api_server import create_server
from middleware.data_processor import FirewallProcessor
from sdk.python import FirewallGuard, GuardConfig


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

    def test_cpp_json_pipe_to_live_api_and_metrics(self):
        root = Path(__file__).resolve().parent.parent
        cpp_bin = root / "backend" / "bin" / "firewall_capture"
        if not cpp_bin.exists():
            self.skipTest("C++ binary backend/bin/firewall_capture not compiled")

        server = create_server(host="127.0.0.1", port=0, profile="default", db_path=":memory:")
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            demo = subprocess.run(
                [str(cpp_bin), "--mode", "demo", "--json"],
                capture_output=True,
                text=True,
                check=True,
            )
            pipe = subprocess.run(
                [sys.executable, "-m", "middleware.data_processor", "--target", f"http://127.0.0.1:{port}"],
                input=demo.stdout,
                text=True,
                cwd=str(root),
                capture_output=True,
                check=True,
            )
            self.assertEqual(pipe.returncode, 0)
            with urlopen(f"http://127.0.0.1:{port}/api/stats", timeout=5) as resp:
                stats = json.loads(resp.read().decode("utf-8"))
                self.assertGreater(stats["data"]["total_events"], 0)
            with urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as mresp:
                metrics = mresp.read().decode("utf-8")
                self.assertIn("firewall_packets_total", metrics)
        finally:
            server.shutdown()
            server.server_close()
            server.processor.close()

    def test_app_sdk_telemetry_reports_into_central_api(self):
        server = create_server(host="127.0.0.1", port=0, profile="app-server", db_path=":memory:")
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            guard = FirewallGuard(GuardConfig(report_url=f"http://127.0.0.1:{port}/api/events/ingest"))

            def app(_env, start_response):
                start_response("200 OK", [("Content-Type", "text/plain")])
                return [b"ok"]

            wrapped = guard.wsgi_middleware(app)
            wrapped(
                {"REMOTE_ADDR": "203.0.113.45", "PATH_INFO": "/.env", "SERVER_PORT": "80"},
                lambda _s, _h, _e=None: None,
            )
            # Wait briefly for daemon background reporter thread
            for _ in range(30):
                events = server.processor.storage.list_events(src_ip="203.0.113.45")
                if events:
                    break
                time.sleep(0.05)
            self.assertEqual(len(events), 1)
        finally:
            server.shutdown()
            server.server_close()
            server.processor.close()


if __name__ == "__main__":
    unittest.main()
