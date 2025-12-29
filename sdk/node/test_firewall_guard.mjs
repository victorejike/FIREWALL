import http from "node:http";
import path from "node:path";
import test from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { FirewallGuard, ipMatchesCidrList } from "./firewallGuard.mjs";

test("CIDR helper matches IPv4 subnets accurately", () => {
  assert.equal(ipMatchesCidrList("192.168.1.42", ["192.168.1.0/24"]), true);
  assert.equal(ipMatchesCidrList("192.168.2.42", ["192.168.1.0/24"]), false);
});

test("FirewallGuard enforces blocklist, allowlist, rate limit, and probe detection", () => {
  const guard = new FirewallGuard({
    allowCidrs: ["10.0.0.0/8"],
    blockCidrs: ["203.0.113.0/24"],
    maxRequests: 2,
    windowSec: 60,
    autoBanSec: 60,
  });

  assert.equal(guard.inspectRequest({ ip: "203.0.113.10", url: "/" }).statusCode, 403);
  assert.equal(guard.inspectRequest({ ip: "10.0.1.5", url: "/../../etc/passwd" }).statusCode, 200);

  assert.equal(guard.inspectRequest({ ip: "198.51.100.9", url: "/ok" }).statusCode, 200);
  assert.equal(guard.inspectRequest({ ip: "198.51.100.9", url: "/ok" }).statusCode, 200);
  assert.equal(guard.inspectRequest({ ip: "198.51.100.9", url: "/ok" }).statusCode, 429);
  assert.equal(guard.inspectRequest({ ip: "198.51.100.9", url: "/ok" }).statusCode, 403);

  const probe = guard.inspectRequest({ ip: "198.51.100.77", url: "/.env" });
  assert.equal(probe.allowed, false);
  assert.equal(probe.statusCode, 403);
});

test("wrapHttpHandler protects live Node http server and fromProfile loads config", async () => {
  const dir = path.dirname(fileURLToPath(import.meta.url));
  const profilePath = path.resolve(dir, "../../config/profiles/home-network.json");
  const guard = FirewallGuard.fromProfile(profilePath, { maxRequests: 10 });

  const server = http.createServer(
    guard.wrapHttpHandler((_req, res) => {
      res.statusCode = 200;
      res.end("ok");
    })
  );

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    const okRes = await fetch(`http://127.0.0.1:${port}/hello`);
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get("x-frame-options"), "DENY");

    const blockedRes = await fetch(`http://127.0.0.1:${port}/wp-login.php`);
    assert.equal(blockedRes.status, 403);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
