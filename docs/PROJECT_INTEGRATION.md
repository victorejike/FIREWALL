# Integrating Ejicode Firewall into Your Project

Embed zero-dependency application-layer rate limiting, CIDR allow/blocklists, and exploit probe blocking inside your web service, or pair it with host-level enforcement (`app-server` profile).

## 1. Python Web Apps (Flask, Django, FastAPI, Uvicorn)

Install once into your project environment:

```bash
pip install --no-build-isolation --no-deps -e /path/to/FIREWALL
```

Wrap Flask/WSGI apps:

```python
from flask import Flask
from sdk.python import FirewallGuard, GuardConfig

app = Flask(__name__)
guard = FirewallGuard(GuardConfig(
    allow_cidrs=("10.0.0.0/8",),
    block_cidrs=("203.0.113.0/24",),
    max_requests_per_window=120,
    window_sec=60,
    auto_ban_sec=300,
))
app.wsgi_app = guard.wsgi_middleware(app.wsgi_app)
```

Wrap FastAPI/Starlette (ASGI 3):

```python
from fastapi import FastAPI
from sdk.python import FirewallGuard, GuardConfig

app = FastAPI()
guard = FirewallGuard(GuardConfig(max_requests_per_window=120, window_sec=60))
protected_app = guard.asgi_middleware(app)
```

## 2. Node.js / Express Applications

```js
import express from "express";
import { FirewallGuard } from "../FIREWALL/sdk/node/firewallGuard.mjs";

const app = express();
const guard = FirewallGuard.fromProfile("./config/profiles/app-server.json", {
  maxRequests: 100,
  windowSec: 60,
});
app.use(guard.expressMiddleware());
```

## 3. Running Behind Nginx, Caddy, or Traefik (`X-Forwarded-For`)

To prevent IP spoofing from untrusted callers while still seeing real client IPs behind a local reverse proxy, restrict `trusted_proxies`:

```python
guard = FirewallGuard(GuardConfig(
    trusted_proxies=("127.0.0.1/32", "172.18.0.0/16"),
    report_url="http://127.0.0.1:8765/api/events/ingest",
    report_api_key="your-dashboard-api-key",
))
```

And in Node.js:

```js
const guard = new FirewallGuard({
  trustedProxies: ["127.0.0.1/32", "172.18.0.0/16"],
  reportUrl: "http://127.0.0.1:8765/api/events/ingest",
  reportApiKey: process.env.FIREWALL_API_KEY,
});
```

## 4. Prometheus Monitoring Integration

Scrape live packet allow/block counters, active bans, and open IDS alerts directly from `/metrics`:

```yaml
scrape_configs:
  - job_name: ejicode-firewall
    scrape_interval: 10s
    static_configs:
      - targets: ["127.0.0.1:8765"]
```

Or export metrics from the C++ engine alone:

```bash
./backend/bin/firewall_capture --mode demo --metrics-format prom
```
