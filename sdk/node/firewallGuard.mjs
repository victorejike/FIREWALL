/**
 * Zero-dependency Node.js application firewall middleware.
 */

import fs from "node:fs";

const SUSPICIOUS_URL_RE = /(\.\.\/|\.\.\\|\/etc\/passwd|\/\.env\b|\/\.git\/|\/wp-login\.php|\/phpmyadmin|<\s*script\b|union\s+select)/i;
const SCANNER_UA_RE = /(sqlmap|nikto|nessus|masscan|acunetix)/i;

export function normalizeIp(rawIp = "") {
  const clean = String(rawIp).trim().split("%")[0];
  if (clean.startsWith("::ffff:")) {
    return clean.slice(7);
  }
  if (clean === "::1") {
    return "127.0.0.1";
  }
  return clean;
}

export function ipv4ToInt(ip) {
  const parts = normalizeIp(ip).split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = ((value << 8) | n) >>> 0;
  }
  return value;
}

export function parseCidr(cidr) {
  const text = String(cidr).trim();
  const [ipPart, prefixPart] = text.split("/");
  const baseInt = ipv4ToInt(ipPart);
  if (baseInt === null) return null;
  const prefix = prefixPart === undefined ? 32 : Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return { network: (baseInt & mask) >>> 0, mask };
}

export function ipMatchesCidrList(ip, cidrList = []) {
  const target = ipv4ToInt(ip);
  if (target === null) return false;
  for (const cidr of cidrList) {
    const parsed = typeof cidr === "string" ? parseCidr(cidr) : cidr;
    if (parsed && ((target & parsed.mask) >>> 0) === parsed.network) {
      return true;
    }
  }
  return false;
}

export class FirewallGuard {
  constructor(options = {}) {
    this.allowCidrs = (options.allowCidrs || []).map(parseCidr).filter(Boolean);
    this.blockCidrs = (options.blockCidrs || []).map(parseCidr).filter(Boolean);
    this.trustedProxies = (options.trustedProxies || ["127.0.0.1/32"]).map(parseCidr).filter(Boolean);
    this.maxRequests = options.maxRequests ?? 120;
    this.windowMs = (options.windowSec ?? 60) * 1000;
    this.autoBanMs = (options.autoBanSec ?? 300) * 1000;
    this.inspectProbes = options.inspectProbes ?? true;
    this.reportUrl = options.reportUrl || null;
    this.reportApiKey = options.reportApiKey || null;
    this.extraHeaders = {
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      ...(options.extraHeaders || {}),
    };
    this._hits = new Map();
    this._bans = new Map();
  }

  resolveIp(remoteAddr = "0.0.0.0", headers = {}) {
    const base = normalizeIp(remoteAddr);
    if (this.trustedProxies.length > 0 && ipMatchesCidrList(base, this.trustedProxies)) {
      const xff = headers["x-forwarded-for"] || headers["X-Forwarded-For"];
      if (typeof xff === "string" && xff.trim()) {
        const candidate = normalizeIp(xff.split(",")[0]);
        if (ipv4ToInt(candidate) !== null) return candidate;
      }
    }
    return base;
  }

  banIp(ip, ttlSec = 300) {
    const clean = normalizeIp(ip);
    this._bans.set(clean, Date.now() + Math.max(1, ttlSec) * 1000);
  }

  unbanIp(ip) {
    return this._bans.delete(normalizeIp(ip));
  }

  _checkRateLimit(clientIp, now) {
    if (this.maxRequests <= 0) return { allowed: true, remaining: 0 };
    const banUntil = this._bans.get(clientIp);
    if (banUntil !== undefined) {
      if (now < banUntil) return { allowed: false, remaining: 0, banned: true };
      this._bans.delete(clientIp);
    }

    const bucket = this._hits.get(clientIp) || [];
    const cutoff = now - this.windowMs;
    const active = bucket.filter((ts) => ts > cutoff);
    if (active.length >= this.maxRequests) {
      if (this.autoBanMs > 0) {
        this._bans.set(clientIp, now + this.autoBanMs);
      }
      this._hits.set(clientIp, active);
      return { allowed: false, remaining: 0, banned: false };
    }
    active.push(now);
    this._hits.set(clientIp, active);
    return { allowed: true, remaining: Math.max(0, this.maxRequests - active.length), banned: false };
  }

  _detectProbe(url = "/", headers = {}) {
    let decoded = String(url);
    try {
      decoded = decodeURIComponent(decoded);
    } catch {
      // keep raw url if malformed percent-encoding (itself suspicious)
    }
    if (SUSPICIOUS_URL_RE.test(decoded)) {
      return "Blocked suspicious probe signature";
    }
    const ua = headers["user-agent"] || headers["User-Agent"] || "";
    if (ua && SCANNER_UA_RE.test(String(ua))) {
      return "Blocked known vulnerability scanner User-Agent";
    }
    return null;
  }

  inspectRequest(req = {}) {
    const remote = req.ip || req.socket?.remoteAddress || req.connection?.remoteAddress || "0.0.0.0";
    const headers = req.headers || {};
    const clientIp = this.resolveIp(remote, headers);

    if (ipMatchesCidrList(clientIp, this.blockCidrs)) {
      return { allowed: false, statusCode: 403, reason: "Blocked by application CIDR policy", clientIp, remaining: 0 };
    }
    if (ipMatchesCidrList(clientIp, this.allowCidrs)) {
      return { allowed: true, statusCode: 200, reason: "Allowlisted CIDR", clientIp, remaining: this.maxRequests };
    }

    const now = Date.now();
    const banUntil = this._bans.get(clientIp);
    if (banUntil !== undefined && now < banUntil) {
      return { allowed: false, statusCode: 403, reason: "Temporarily banned by rate/probe guard", clientIp, remaining: 0 };
    }

    if (this.inspectProbes) {
      const probeReason = this._detectProbe(req.originalUrl || req.url || "/", headers);
      if (probeReason) {
        if (this.autoBanMs > 0) this._bans.set(clientIp, now + this.autoBanMs);
        return { allowed: false, statusCode: 403, reason: probeReason, clientIp, remaining: 0 };
      }
    }

    const rate = this._checkRateLimit(clientIp, now);
    if (!rate.allowed) {
      return {
        allowed: false,
        statusCode: rate.banned ? 403 : 429,
        reason: rate.banned ? "Temporarily banned by rate/probe guard" : "Rate limit exceeded",
        clientIp,
        remaining: 0,
      };
    }
    return { allowed: true, statusCode: 200, reason: "Allowed", clientIp, remaining: rate.remaining };
  }

  _applyHeaders(res, remaining) {
    for (const [k, v] of Object.entries(this.extraHeaders)) {
      if (typeof res.setHeader === "function") {
        res.setHeader(k, v);
      }
    }
    if (typeof res.setHeader === "function") {
      res.setHeader("X-RateLimit-Remaining", String(remaining));
    }
  }

  /** Express / Connect / Fastify middleware factory. */
  expressMiddleware() {
    return (req, res, next) => {
      const decision = this.inspectRequest(req);
      this._reportDecision(decision, req.socket?.localPort || 80);
      this._applyHeaders(res, decision.remaining);
      if (!decision.allowed) {
        const body = JSON.stringify({ error: decision.reason, status: decision.statusCode });
        res.statusCode = decision.statusCode;
        res.setHeader("Content-Type", "application/json");
        res.setHeader("X-Firewall-Decision", "block");
        res.end(body);
        return;
      }
      next();
    };
  }

  _reportDecision(decision, dstPort = 80) {
    if (!this.reportUrl || typeof fetch !== "function") return;
    const headers = { "Content-Type": "application/json" };
    if (this.reportApiKey) headers["X-API-Key"] = this.reportApiKey;
    fetch(this.reportUrl, {
      method: "POST",
      headers,
      body: JSON.stringify({
        src_ip: decision.clientIp,
        dst_ip: "127.0.0.1",
        protocol: "tcp",
        dst_port: dstPort,
        direction: "inbound",
        timestamp_ms: Date.now(),
      }),
    }).catch(() => {});
  }

  /** Wrap raw Node http.createServer request listeners. */
  wrapHttpHandler(handler) {
    return (req, res) => {
      const middleware = this.expressMiddleware();
      middleware(req, res, () => handler(req, res));
    };
  }

  /** Build a FirewallGuard initialized from an Ejicode Firewall JSON ruleset file or object. */
  static fromProfile(profileInput, overrides = {}) {
    const data = typeof profileInput === "string"
      ? JSON.parse(fs.readFileSync(profileInput, "utf8"))
      : (profileInput || {});
    const allowCidrs = [];
    const blockCidrs = [];
    for (const rule of data.rules || []) {
      if (rule.enabled === false) continue;
      if (!rule.src_cidr || rule.src_cidr === "0.0.0.0/0") continue;
      if (rule.action === "allow") allowCidrs.push(rule.src_cidr);
      if (rule.action === "block") blockCidrs.push(rule.src_cidr);
    }
    return new FirewallGuard({
      allowCidrs,
      blockCidrs,
      autoBanSec: data.thresholds?.auto_ban_ttl_sec ?? 300,
      ...overrides,
    });
  }
}
