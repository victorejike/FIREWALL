# Installation Guide

Ejicode Firewall has zero external third-party Python or Node package dependencies and compiles its C++17 packet engine using only standard system headers.

## 1. System Prerequisites

On Ubuntu, Debian, or Raspberry Pi OS:

```bash
sudo apt-get update
sudo apt-get install -y g++ make python3 nftables
```

Optional tools:
- `nodejs` (v18+) if using the `@ejicode/firewall-guard` Node.js SDK or running frontend unit tests
- `docker` & Docker Compose if running the containerized home-lab sandbox

## 2. Host Installation (From Source)

```bash
git clone https://github.com/victorejike/FIREWALL.git
cd FIREWALL

# Compile C++ engine, run unit tests, and validate all firewall profiles
bash scripts/install.sh
```

To also install the `fwctl` CLI command globally/in your active virtualenv:

```bash
bash scripts/install.sh --install-cli
```

## 3. Install into Your Own Software Project

### Python Applications (Flask, FastAPI, Django, Gunicorn)

```bash
pip install --no-build-isolation --no-deps -e /path/to/FIREWALL
```

Then import `from sdk.python import FirewallGuard, GuardConfig`. See [`PROJECT_INTEGRATION.md`](./PROJECT_INTEGRATION.md) for copy-paste middleware snippets.

### Node.js / Express Applications

```bash
npm install /path/to/FIREWALL/sdk/node
```

Or import directly via relative path in ESM projects:

```js
import { FirewallGuard } from "../FIREWALL/sdk/node/firewallGuard.mjs";
```

## 4. Docker / Sandboxed Deployment

```bash
cp .env.example .env
docker compose -f docker-compose.lab.yml up -d --build
```
