"""Ordered firewall policy engine evaluating PacketEvents against active rules."""

from typing import Any, Dict, List
from .models import (
    PacketEvent,
    Rule,
    RuleDecision,
    ThresholdConfig,
    cidr_matches,
    port_matches,
)
from .rate_limiter import SlidingRateLimiter


class FirewallRuleEngine:
    """Evaluates packet events in rule priority order with rate limiting and default fallback."""

    def __init__(self, ruleset: Dict[str, Any]) -> None:
        self.profile: str = str(ruleset.get("profile", "default"))
        defaults = ruleset.get("defaults") or {}
        self.default_inbound: str = defaults.get("inbound", "block")
        self.default_outbound: str = defaults.get("outbound", "allow")
        self.thresholds = ThresholdConfig.from_dict(ruleset.get("thresholds"))
        self.rules: List[Rule] = sorted(
            [Rule.from_dict(r) for r in ruleset.get("rules", [])],
            key=lambda r: r.priority,
        )
        self.rate_limiter = SlidingRateLimiter(window_ms=1000)

    def _rule_matches(self, rule: Rule, event: PacketEvent) -> bool:
        if not rule.enabled:
            return False
        if rule.direction not in ("both", event.direction):
            return False
        if rule.protocol not in ("any", event.protocol):
            return False
        if not cidr_matches(rule.src_cidr, event.src_ip):
            return False
        if not cidr_matches(rule.dst_cidr, event.dst_ip):
            return False
        if not port_matches(rule.dst_port, event.dst_port):
            return False
        return True

    def evaluate(self, event: PacketEvent) -> RuleDecision:
        """Evaluates an incoming/outgoing packet event and returns an actionable decision."""
        for rule in self.rules:
            if not self._rule_matches(rule, event):
                continue

            if rule.action == "allow":
                return RuleDecision(
                    action="allow",
                    matched_rule_id=rule.id,
                    reason=rule.comment or f"Permitted by rule '{rule.name}'",
                )

            if rule.action == "block":
                return RuleDecision(
                    action="block",
                    matched_rule_id=rule.id,
                    reason=rule.comment or f"Blocked by rule '{rule.name}'",
                )

            if rule.action == "rate_limit":
                limit_pps = int(rule.rate_limit_pps or 10)
                within_budget = self.rate_limiter.allow(
                    rule.id, event.src_ip, limit_pps, event.timestamp_ms
                )
                if within_budget:
                    return RuleDecision(
                        action="allow",
                        matched_rule_id=rule.id,
                        reason=f"Within rate limit ({limit_pps} pps) for '{rule.name}'",
                    )
                return RuleDecision(
                    action="block",
                    matched_rule_id=rule.id,
                    reason=f"Exceeded rate limit ({limit_pps} pps) on '{rule.name}'",
                    rate_limited=True,
                )

        default_action = (
            self.default_outbound if event.direction == "outbound" else self.default_inbound
        )
        return RuleDecision(
            action=default_action,
            matched_rule_id=f"default-{event.direction}",
            reason=f"Matched default {event.direction} policy ({default_action})",
        )
