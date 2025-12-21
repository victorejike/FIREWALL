# Python Application Firewall SDK (`sdk.python`)

Drop-in, zero-dependency Python middleware to protect your web services against floods, exploit probes, scanner bots, and blocked CIDR ranges — with optional live telemetry streaming into the main firewall dashboard.

## Install into Your Project

```bash
pip install -e /path/to/FIREWALL
```

Or copy `sdk/python/` directly into your project.

## Flask / Gunicorn / Django (WSGI)

```python
from flask import Flask
from sdk.python import FirewallGuard, GuardConfig

app = Flask(__name__)

guard = FirewallGuard(GuardConfig(
    allow_cidrs=("10.0.0.0/8", "192.168.1.0/24"),
    block_cidrs=("203.0.113.0/24",),
    max_requests_per_window=100,
    window_sec=60,
    auto_ban_sec=300,
    report_url="http://127.0.0.1:8765/api/events/ingest",  # optional telemetry
))

app.wsgi_app = guard.wsgi_middleware(app.wsgi_app)
```

## FastAPI / Starlette / Uvicorn (ASGI)

```python
from fastapi import FastAPI
from sdk.python import FirewallGuard, GuardConfig

app = FastAPI()
guard = FirewallGuard(GuardConfig(max_requests_per_window=120, window_sec=60))
protected_app = guard.asgi_middleware(app)
# Run with: uvicorn my_app:protected_app --host 0.0.0.0 --port 8000
```
