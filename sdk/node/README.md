# Node.js Application Firewall SDK (`@ejicode/firewall-guard`)

Zero-dependency ESM middleware for Express, Connect, Fastify, or built-in `node:http` servers.

## Usage in Your Node Project

```js
import express from "express";
import { FirewallGuard } from "../FIREWALL/sdk/node/firewallGuard.mjs";

const app = express();
const guard = new FirewallGuard({
  allowCidrs: ["192.168.1.0/24"],
  blockCidrs: ["203.0.113.0/24"],
  maxRequests: 120,
  windowSec: 60,
  autoBanSec: 300,
  reportUrl: "http://127.0.0.1:8765/api/events/ingest", // optional live telemetry
});

app.use(guard.expressMiddleware());
```

## Reuse a Firewall Profile Directly

```js
const guard = FirewallGuard.fromProfile("./config/profiles/app-server.json", {
  maxRequests: 80,
});
```

## Run Tests

```bash
node sdk/node/test_firewall_guard.mjs
```
