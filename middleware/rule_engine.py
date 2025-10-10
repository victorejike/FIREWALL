"""Ordered firewall policy engine evaluating PacketEvents against active rules."""

from typing import Any, Dict, List, Optional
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
        self._bans: Dict[str, Dict[str, Any]] = {}

    def ban_ip(
        self,
        ip: str,
        now_ms: int,
        ttl_sec: Optional[int] = None,
        reason: str = "Automated IDS mitigation",
    ) -> None:
        ttl = int(ttl_sec if ttl_sec is not None else self.thresholds.auto_block_ttl_sec)
        expires_at = now_ms + max(1, ttl) * 1000
        self._bans[ip] = {
            "ip": ip,
            "reason": reason,
            "banned_at_ms": now_ms,
            "expires_at_ms": expires_at,
        }

    def unban_ip(self, ip: str) -> bool:
        return self._bans.pop(ip, None) is not None

    def active_bans(self, now_ms: int) -> List[Dict[str, Any]]:
        expired = [ip for ip, info in self._bans.items() if info["expires_at_ms"] <= now_ms]
        for ip in expired:
            del self._bans[ip]
        return list(self._bans.values())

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
        ban = self._bans.get(event.src_ip)
        if ban:
            if ban["expires_at_ms"] > event.timestamp_ms:
                return RuleDecision(
                    action="block",
                    matched_rule_id="dynamic-ids-ban",
                    reason=ban["reason"],
                )
            del self._bans[event.src_ip]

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
