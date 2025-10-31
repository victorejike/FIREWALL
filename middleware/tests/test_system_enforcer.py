import unittest
from middleware.config_loader import load_profile
from middleware.system_enforcer import (
    apply_ruleset,
    detect_firewall_backend,
    generate_iptables_commands,
    generate_nftables_script,
)


class SystemEnforcerTests(unittest.TestCase):
    def test_renders_nftables_for_home_lab_and_bans(self):
        ruleset = load_profile("home-lab")
        script = generate_nftables_script(ruleset, banned_ips=["198.51.100.77"])
        self.assertIn("table inet ejicode_fw", script)
        self.assertIn("ip saddr 198.51.100.77 drop", script)
        self.assertIn("udp dport { 51820 } accept", script)

    def test_renders_iptables_commands_for_home_network(self):
        ruleset = load_profile("home-network")
        cmds = generate_iptables_commands(ruleset, banned_ips=["203.0.113.5"])
        joined = [" ".join(c) for c in cmds]
        self.assertTrue(any("-s 203.0.113.5 -j DROP" in c for c in joined))
        self.assertTrue(any("--dport 3389 -j DROP" in c for c in joined))

    def test_dry_run_never_mutates_host_kernel(self):
        caps = detect_firewall_backend()
        self.assertIn(caps["preferred"], {"nftables", "iptables", "simulation"})
        res = apply_ruleset(load_profile("default"), dry_run=True)
        self.assertTrue(res["dry_run"])
        self.assertFalse(res["applied"])
        self.assertIn("table inet ejicode_fw", res["nftables_script"])


if __name__ == "__main__":
    unittest.main()
