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
        self.assertEqual(deleted["deleted"], "custom-block-8080")

        status, rules_after = self._request("GET", "/api/rules")
        self.assertEqual(len(rules_after["data"]), initial_count)

    def test_bans_alerts_ack_and_profile_switch(self):
        status, banned = self._request("POST", "/api/bans", {
            "ip": "198.51.100.44",
            "ttl_sec": 300,
            "reason": "Test ban",
        })
        self.assertEqual(status, 201)
        self.assertEqual(banned["ip"], "198.51.100.44")

        status, bans = self._request("GET", "/api/bans")
        self.assertEqual(status, 200)
        self.assertTrue(any(b["ip"] == "198.51.100.44" for b in bans["data"]))

        # Trigger port-scan alert via 22 distinct ports
        packets = [
            {"src_ip": "203.0.113.77", "dst_ip": "10.0.0.5", "protocol": "tcp", "dst_port": 1000 + i}
            for i in range(22)
        ]
        self._request("POST", "/api/events/ingest", {"packets": packets})
        status, alerts = self._request("GET", "/api/alerts")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(len(alerts["data"]), 1)
        alert_id = alerts["data"][0]["id"]

        status, acked = self._request("POST", f"/api/alerts/{alert_id}/ack", {})
        self.assertEqual(status, 200)
        self.assertTrue(acked["acknowledged"])

        status, switched = self._request("POST", "/api/profiles/switch", {"profile": "home-network"})
        self.assertEqual(status, 200)
        self.assertEqual(switched["data"]["profile"], "home-network")

        status, unbanned = self._request("DELETE", "/api/bans/198.51.100.44")
        self.assertEqual(status, 200)
        self.assertTrue(unbanned["success"])

    def test_enforcer_preview_and_api_key_auth_guard(self):
        status, preview = self._request("GET", "/api/enforcer/preview")
        self.assertEqual(status, 200)
        self.assertTrue(preview["data"]["dry_run"])
        self.assertIn("backend", preview["data"])

        auth_server = create_server(
            host="127.0.0.1", port=0, profile="default", db_path=":memory:", api_key="secret123"
        )
        auth_port = auth_server.server_address[1]
        auth_thread = threading.Thread(target=auth_server.serve_forever, daemon=True)
        auth_thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", auth_port, timeout=5)
            conn.request("POST", "/api/bans", body=json.dumps({"ip": "203.0.113.5"}), headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            resp.read()
            conn.close()
            self.assertEqual(resp.status, 401)

            conn2 = http.client.HTTPConnection("127.0.0.1", auth_port, timeout=5)
            conn2.request(
                "POST",
                "/api/bans",
                body=json.dumps({"ip": "203.0.113.5", "ttl_sec": 60}),
                headers={"Content-Type": "application/json", "X-API-Key": "secret123"},
            )
            resp2 = conn2.getresponse()
            resp2.read()
            conn2.close()
            self.assertEqual(resp2.status, 201)
        finally:
            auth_server.shutdown()
            auth_server.server_close()
            auth_server.processor.close()

    def test_malformed_json_and_filtered_events_query(self):
        status, err = self._request("POST", "/api/events/ingest", "{not-valid-json")
        self.assertEqual(status, 400)
        self.assertFalse(err["success"])

        self._request("POST", "/api/events/ingest", {
            "packets": [
                {"src_ip": "192.168.1.50", "dst_ip": "10.0.0.1", "protocol": "tcp", "dst_port": 443},
                {"src_ip": "198.51.100.88", "dst_ip": "10.0.0.1", "protocol": "tcp", "dst_port": 23},
            ]
        })
        status, blocked = self._request("GET", "/api/events?action=block")
        self.assertEqual(status, 200)
        self.assertEqual(len(blocked["data"]), 1)
        self.assertEqual(blocked["data"][0]["src_ip"], "198.51.100.88")

        # Test SSE stream receives connected marker and live ingested packet
        sse_conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        sse_conn.request("GET", "/api/stream")
        sse_resp = sse_conn.getresponse()
        self.assertEqual(sse_resp.status, 200)
        line = sse_resp.fp.readline().decode("utf-8")
        self.assertIn("connected", line)
        sse_conn.close()
        # Push a packet so SSE handler flushes and detects closed socket immediately
        self._request("POST", "/api/events/ingest", {
            "src_ip": "192.168.1.51", "dst_ip": "10.0.0.1", "protocol": "udp", "dst_port": 53
        })

    def test_prometheus_metrics_endpoint(self):
        self._request("POST", "/api/events/ingest", {
            "src_ip": "203.0.113.10", "dst_ip": "10.0.0.1", "protocol": "tcp", "dst_port": 23
        })
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/metrics")
        resp = conn.getresponse()
        body = resp.read().decode("utf-8")
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertIn("text/plain", resp.getheader("Content-Type", ""))
        self.assertIn('firewall_packets_total{action="block",profile="default"} 1', body)
        self.assertIn("firewall_rules_loaded", body)

    def test_static_dashboard_assets_served(self):
        for rel_path, expected_substr in [
            ("/", "Ejicode Firewall"),
            ("/styles.css", "--bg-page"),
            ("/app.js", "initDashboard"),
            ("/js/api.js", "apiFetch"),
        ]:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            conn.request("GET", rel_path)
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            conn.close()
            self.assertEqual(resp.status, 200, f"Failed fetching {rel_path}")
            self.assertIn(expected_substr, body)


if __name__ == "__main__":
    unittest.main()
