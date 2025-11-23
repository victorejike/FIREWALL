import http.client
import json
import threading
import time
import unittest
from middleware.api_server import create_server


class ApiServerTests(unittest.TestCase):
    def setUp(self):
        self.server = create_server(host="127.0.0.1", port=0, profile="default", db_path=":memory:")
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.server.processor.close()

    def _request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        req_headers = dict(headers or {})
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8") if not isinstance(body, (bytes, str)) else body
            if isinstance(raw, str):
                raw = raw.encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw, headers=req_headers)
        resp = conn.getresponse()
        data = json.loads(resp.read().decode("utf-8"))
        conn.close()
        return resp.status, data

    def test_health_profiles_ingest_and_stats(self):
        status, health = self._request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(health["status"], "ok")

        status, profiles = self._request("GET", "/api/profiles")
        self.assertEqual(status, 200)
        self.assertIn("home-lab", profiles["data"])

        status, ingested = self._request("POST", "/api/events/ingest", {
            "packets": [
                {"src_ip": "192.168.1.9", "dst_ip": "10.0.0.1", "protocol": "tcp", "dst_port": 443},
                {"src_ip": "203.0.113.9", "dst_ip": "10.0.0.1", "protocol": "tcp", "dst_port": 23},
            ]
        })
        self.assertEqual(status, 201)
        self.assertEqual(len(ingested["data"]), 2)

        status, stats = self._request("GET", "/api/stats")
        self.assertEqual(status, 200)
        self.assertEqual(stats["data"]["total_events"], 2)
        self.assertEqual(stats["data"]["blocked_events"], 1)

    def test_rules_crud_lifecycle(self):
        status, rules_resp = self._request("GET", "/api/rules")
        self.assertEqual(status, 200)
        initial_count = len(rules_resp["data"])

        status, created = self._request("POST", "/api/rules", {
            "id": "custom-block-8080",
            "name": "Block 8080",
            "priority": 12,
            "action": "block",
            "protocol": "tcp",
            "dst_port": 8080,
            "direction": "inbound",
        })
        self.assertEqual(status, 201)
        self.assertEqual(created["data"]["id"], "custom-block-8080")

        status, toggled = self._request("PATCH", "/api/rules/custom-block-8080/toggle", {})
        self.assertEqual(status, 200)
        self.assertFalse(toggled["data"]["enabled"])

        status, deleted = self._request("DELETE", "/api/rules/custom-block-8080")
        self.assertEqual(status, 200)
        self.assertEqual(deleted["data"]["deleted"], "custom-block-8080")

        status, rules_after = self._request("GET", "/api/rules")
        self.assertEqual(len(rules_after["data"]), initial_count)


if __name__ == "__main__":
    unittest.main()
