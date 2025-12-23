/**
 * Zero-dependency Node.js application firewall middleware.
 */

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
}
