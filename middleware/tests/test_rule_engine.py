import unittest
from middleware.config_loader import load_profile
from middleware.models import PacketEvent, Rule, port_matches
from middleware.rule_engine import FirewallRuleEngine


class RuleEngineTests(unittest.TestCase):
    def test_port_range_and_csv_matching(self):
        self.assertTrue(port_matches("8000-8010", 8006))
        self.assertFalse(port_matches("8000-8010", 9000))
        self.assertTrue(port_matches("80, 443", 443))

    def test_default_profile_allows_https_blocks_telnet_and_rate_limits_ssh(self):
        engine = FirewallRuleEngine(load_profile("default"))

        https = PacketEvent(1000, "203.0.113.5", "10.0.0.2", "tcp", dst_port=443, syn=True)
        self.assertEqual(engine.evaluate(https).action, "allow")

        telnet = PacketEvent(1001, "203.0.113.5", "10.0.0.2", "tcp", dst_port=23, syn=True)
        self.assertEqual(engine.evaluate(telnet).action, "block")

        # SSH rule permits 6 packets/sec then drops bursts
        allowed_ssh = 0
        blocked_ssh = 0
        for i in range(9):
            evt = PacketEvent(2000 + i * 20, "198.51.100.7", "10.0.0.2", "tcp", dst_port=22, syn=True)
            res = engine.evaluate(evt)
            if res.action == "allow":
                allowed_ssh += 1
            elif res.rate_limited:
                blocked_ssh += 1
        self.assertEqual(allowed_ssh, 6)
        self.assertEqual(blocked_ssh, 3)

    def test_dynamic_ban_overrides_allow_rules_until_ttl_expires(self):
        engine = FirewallRuleEngine(load_profile("home-lab"))
        engine.ban_ip("10.10.1.99", now_ms=1000, ttl_sec=30, reason="Port scan containment")

        during_ban = PacketEvent(5000, "10.10.1.99", "10.10.0.2", "tcp", dst_port=8006)
        self.assertEqual(engine.evaluate(during_ban).matched_rule_id, "dynamic-ids-ban")

        after_expiry = PacketEvent(35000, "10.10.1.99", "10.10.0.2", "tcp", dst_port=8006)
        self.assertEqual(engine.evaluate(after_expiry).action, "allow")

    def test_runtime_rule_crud(self):
        engine = FirewallRuleEngine(load_profile("app-server"))
        engine.add_rule(
            Rule(
                id="custom-admin",
                action="allow",
                direction="inbound",
                protocol="tcp",
                priority=5,
                src_cidr="10.0.0.0/8",
                dst_port=5432,
            )
        )
        internal_pg = PacketEvent(1000, "10.1.2.3", "10.1.2.10", "tcp", dst_port=5432)
        self.assertEqual(engine.evaluate(internal_pg).action, "allow")
        engine.toggle_rule("custom-admin", enabled=False)
        self.assertEqual(engine.evaluate(internal_pg).action, "block")
        self.assertTrue(engine.remove_rule("custom-admin"))


if __name__ == "__main__":
    unittest.main()
