import json
import unittest
from sdk.python import FirewallGuard, GuardConfig


class PythonFirewallGuardTests(unittest.TestCase):
    def test_cidr_block_allow_and_rate_limit(self):
        guard = FirewallGuard(GuardConfig(
            allow_cidrs=("10.10.0.0/16",),
            block_cidrs=("203.0.113.0/24",),
            max_requests_per_window=2,
            window_sec=60,
            auto_ban_sec=120,
        ))
        self.assertFalse(guard.inspect_request("203.0.113.15").allowed)
        self.assertTrue(guard.inspect_request("10.10.5.9").allowed)

        # Third request from unprivileged IP triggers 429 then auto-ban 403
        self.assertTrue(guard.inspect_request("198.51.100.20").allowed)
        self.assertTrue(guard.inspect_request("198.51.100.20").allowed)
        d3 = guard.inspect_request("198.51.100.20")
        self.assertFalse(d3.allowed)
        self.assertEqual(d3.status_code, 429)
        d4 = guard.inspect_request("198.51.100.20")
        self.assertFalse(d4.allowed)
        self.assertEqual(d4.status_code, 403)

    def test_probe_detection_and_wsgi_middleware(self):
        guard = FirewallGuard(GuardConfig(max_requests_per_window=20))

        def app(environ, start_response):
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"hello"]

        wrapped = guard.wsgi_middleware(app)
        captured = {}

        def start_resp(status, headers, exc_info=None):
            captured["status"] = status
            captured["headers"] = dict(headers)

        body = b"".join(wrapped({"REMOTE_ADDR": "192.168.1.10", "PATH_INFO": "/api/items"}, start_resp))
        self.assertEqual(body, b"hello")
        self.assertEqual(captured["status"], "200 OK")
        self.assertEqual(captured["headers"]["X-Frame-Options"], "DENY")

        # Malicious path traversal attempt gets 403 JSON block
        body2 = b"".join(wrapped({"REMOTE_ADDR": "198.51.100.44", "PATH_INFO": "/../../etc/passwd"}, start_resp))
        self.assertTrue(captured["status"].startswith("403"))
        self.assertIn("suspicious probe", json.loads(body2.decode())["error"].lower())


if __name__ == "__main__":
    unittest.main()
