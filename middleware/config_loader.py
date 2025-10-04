"""Utilities for loading, validating, and persisting firewall ruleset JSON files."""

import ipaddress
import json
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"
VALID_ACTIONS = {"allow", "block", "rate_limit"}
VALID_DIRECTIONS = {"inbound", "outbound", "both"}
VALID_PROTOCOLS = {"any", "tcp", "udp", "icmp"}


class ConfigValidationError(ValueError):
    """Raised when a firewall ruleset or profile fails validation."""


def _validate_cidr(value: Any, field: str) -> None:
    if value is None or value == "":
        return
    try:
        ipaddress.ip_network(str(value), strict=False)
    except ValueError as exc:
        raise ConfigValidationError(f"Invalid CIDR in {field}: {value}") from exc


def validate_ruleset(data: Dict[str, Any]) -> Dict[str, Any]:
    """Validates structure, CIDR syntax, actions, and priorities of a ruleset dict."""
    if not isinstance(data, dict):
        raise ConfigValidationError("Ruleset payload must be a JSON object.")

    for key in ("version", "profile", "defaults", "rules"):
        if key not in data:
            raise ConfigValidationError(f"Missing required top-level key: {key}")

    defaults = data["defaults"]
    if not isinstance(defaults, dict):
        raise ConfigValidationError("'defaults' must be an object.")
    if defaults.get("inbound") not in {"allow", "block"}:
        raise ConfigValidationError("'defaults.inbound' must be 'allow' or 'block'.")
    if defaults.get("outbound") not in {"allow", "block"}:
        raise ConfigValidationError("'defaults.outbound' must be 'allow' or 'block'.")

    rules = data["rules"]
    if not isinstance(rules, list):
        raise ConfigValidationError("'rules' must be a list.")

    seen_ids = set()
    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise ConfigValidationError(f"Rule #{idx} must be an object.")
        rid = str(rule.get("id", "")).strip()
        if not rid:
            raise ConfigValidationError(f"Rule #{idx} missing non-empty 'id'.")
        if rid in seen_ids:
            raise ConfigValidationError(f"Duplicate rule id: {rid}")
        seen_ids.add(rid)

        if rule.get("action") not in VALID_ACTIONS:
            raise ConfigValidationError(f"Invalid action on rule '{rid}': {rule.get('action')}")
        if rule.get("direction") not in VALID_DIRECTIONS:
            raise ConfigValidationError(f"Invalid direction on rule '{rid}': {rule.get('direction')}")
        if rule.get("protocol") not in VALID_PROTOCOLS:
            raise ConfigValidationError(f"Invalid protocol on rule '{rid}': {rule.get('protocol')}")

        _validate_cidr(rule.get("src_cidr"), f"{rid}.src_cidr")
        _validate_cidr(rule.get("dst_cidr"), f"{rid}.dst_cidr")

        if rule.get("action") == "rate_limit":
            pps = rule.get("rate_limit_pps")
            if not isinstance(pps, int) or pps < 1:
                raise ConfigValidationError(f"Rule '{rid}' requires positive integer 'rate_limit_pps'.")

    return data


def load_ruleset(path: Path) -> Dict[str, Any]:
    """Reads and validates a firewall JSON config from disk."""
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Firewall config not found: {target}")
    with target.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return validate_ruleset(data)


def load_profile(profile_name: str, config_dir: Path = DEFAULT_CONFIG_DIR) -> Dict[str, Any]:
    """Loads either 'default' ruleset or a named preset under config/profiles/."""
    clean = str(profile_name or "default").strip()
    if clean == "default":
        return load_ruleset(config_dir / "firewall_rules.json")
    return load_ruleset(config_dir / "profiles" / f"{clean}.json")


def list_profiles(config_dir: Path = DEFAULT_CONFIG_DIR) -> List[str]:
    """Lists available firewall profile names sorted alphabetically."""
    profiles = ["default"]
    profiles_dir = config_dir / "profiles"
    if profiles_dir.is_dir():
        for entry in sorted(profiles_dir.glob("*.json")):
            profiles.append(entry.stem)
    return profiles


def save_ruleset(path: Path, data: Dict[str, Any]) -> Path:
    """Validates and atomically writes a ruleset config to disk."""
    validated = validate_ruleset(data)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_suffix(".tmp")
    with tmp_path.open("w", encoding="utf-8") as fh:
        json.dump(validated, fh, indent=2)
        fh.write("\n")
    tmp_path.replace(target)
    return target
