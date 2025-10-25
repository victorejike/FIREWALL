import unittest
from middleware.models import PacketEvent, RuleDecision, SecurityAlert
from middleware.storage import FirewallStorage


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.store = FirewallStorage(":memory:")

    def tearDown(self):
        self.store.close()

    def test_event_summary_and_top_blocked_sources(self):
        e1 = PacketEvent(1000, "198.51.100.1", "10.0.0.1", "tcp", dst_port=23, length=60)
        d1 = RuleDecision("block", "block-telnet", "Telnet dropped")
        e2 = PacketEvent(2000, "192.168.1.5", "10.0.0.1", "tcp", dst_port=443, length=120)
        d2 = RuleDecision("allow", "allow-https-in", "TLS permitted")

        self.store.record_event(e1, d1)
        self.store.record_event(e1, d1)
        self.store.record_event(e2, d2)

        summary = self.store.get_traffic_summary()
        self.assertEqual(summary["total_events"], 3)
        self.assertEqual(summary["blocked_events"], 2)
        self.assertEqual(summary["allowed_events"], 1)

        top = self.store.top_blocked_sources()
        self.assertEqual(top[0]["src_ip"], "198.51.100.1")
        self.assertEqual(top[0]["blocked_count"], 2)

    def test_alert_acknowledge_bans_and_audit(self):
        aid = self.store.record_alert(
            SecurityAlert(
                timestamp_ms=3000,
                severity="high",
                category="port_scan",
                src_ip="203.0.113.10",
                summary="Detected 20-port scan",
                auto_blocked=True,
                details={"ports": [21, 22, 23]},
            )
        )
        self.assertEqual(len(self.store.list_alerts(include_ack=False)), 1)
        self.assertTrue(self.store.acknowledge_alert(aid))
        self.assertEqual(len(self.store.list_alerts(include_ack=False)), 0)

        self.store.save_ban("203.0.113.10", "Port scan", 1000, 5000)
        self.assertEqual(len(self.store.list_active_bans(now_ms=2000)), 1)
        self.assertEqual(self.store.purge_expired_bans(now_ms=6000), 1)

        self.store.record_audit(4000, "admin", "ban_ip", "203.0.113.10", "Manual containment")
        audits = self.store.list_audit_log()
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0]["action"], "ban_ip")


if __name__ == "__main__":
    unittest.main()
