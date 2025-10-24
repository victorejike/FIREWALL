import unittest
from middleware.ids_detector import IntrusionDetector
from middleware.models import PacketEvent, ThresholdConfig


class IdsDetectorTests(unittest.TestCase):
    def test_port_scan_triggers_once_within_cooldown(self):
        cfg = ThresholdConfig(port_scan_unique_ports=5, port_scan_window_sec=10)
        detector = IntrusionDetector(cfg, alert_cooldown_sec=30)

        triggered = []
        for port in range(1000, 1010):
            evt = PacketEvent(
                timestamp_ms=50_000 + port,
                src_ip="198.51.100.20",
                dst_ip="10.0.0.5",
                protocol="tcp",
                dst_port=port,
                syn=True,
            )
            triggered.extend(detector.inspect(evt))

        self.assertEqual(len(triggered), 1)
        self.assertEqual(triggered[0].category, "port_scan")
        self.assertTrue(triggered[0].auto_blocked)

    def test_syn_flood_and_ssh_brute_force_detection(self):
        cfg = ThresholdConfig(syn_flood_pps=5, brute_force_attempts=4, port_scan_unique_ports=99)
        detector = IntrusionDetector(cfg, alert_cooldown_sec=30)

        categories = []
        for i in range(6):
            evt = PacketEvent(
                timestamp_ms=10_000 + i * 50,
                src_ip="203.0.113.88",
                dst_ip="10.0.0.5",
                protocol="tcp",
                dst_port=22,
                syn=True,
                ack=False,
            )
            for alert in detector.inspect(evt):
                categories.append(alert.category)

        self.assertIn("brute_force", categories)
        self.assertIn("syn_flood", categories)

    def test_icmp_sweep_detection(self):
        detector = IntrusionDetector(alert_cooldown_sec=30)
        alerts = []
        for host in range(1, 7):
            evt = PacketEvent(
                timestamp_ms=20_000 + host * 10,
                src_ip="192.0.2.5",
                dst_ip=f"10.0.0.{host}",
                protocol="icmp",
            )
            alerts.extend(detector.inspect(evt))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].category, "icmp_sweep")


if __name__ == "__main__":
    unittest.main()
