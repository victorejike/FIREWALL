#!/usr/bin/env python3
"""Static sanity checker for shell scripts, systemd units, Dockerfile, and compose setup."""

from __future__ import annotations

from pathlib import Path
import json
import os
import subprocess
import sys

ROOT_DIR = Path(__file__).resolve().parent.parent


def check_shell_scripts() -> None:
    scripts = sorted((ROOT_DIR / "scripts").glob("*.sh"))
    assert len(scripts) >= 4, "Expected shell scripts in scripts/"
    for script in scripts:
        subprocess.run(["bash", "-n", str(script)], check=True)


def check_deploy_manifests() -> None:
    dockerfile = (ROOT_DIR / "Dockerfile").read_text(encoding="utf-8")
    assert "EXPOSE 8765" in dockerfile
    assert "middleware.api_server" in dockerfile

    compose = (ROOT_DIR / "docker-compose.lab.yml").read_text(encoding="utf-8")
    assert "8765:8765" in compose
    assert "lab_sim.py" in compose

    for unit_name in ("ejicode-firewall.service", "ejicode-capture.service"):
        text = (ROOT_DIR / "scripts" / unit_name).read_text(encoding="utf-8")
        assert "[Unit]" in text and "[Service]" in text and "[Install]" in text


def check_live_preflight() -> None:
    env = {**os.environ, "PYTHONPATH": str(ROOT_DIR)}
    subprocess.run(["bash", str(ROOT_DIR / "scripts" / "check_env.sh")], check=True, env=env)
    proc = subprocess.run(
        [sys.executable, str(ROOT_DIR / "cli" / "fwctl.py"), "--profile", "home-lab", "--db", ":memory:", "--json", "apply"],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    payload = json.loads(proc.stdout)
    assert payload["dry_run"] is True


def main() -> int:
    check_shell_scripts()
    check_deploy_manifests()
    check_live_preflight()
    print("All ops scripts and deployment manifests passed verification.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
