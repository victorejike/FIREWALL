"""Zero-dependency application firewall guard for Python web apps and APIs."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import ipaddress
import json
import re
import threading
import time
from typing import Any, Callable, Deque, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import unquote
from urllib.request import Request, urlopen


_SUSPICIOUS_PATH_RE = re.compile(
    r"(\.\./|\.\.\\|/etc/passwd|/.env\b|/\.git/|/wp-login\.php|/phpmyadmin|<\s*script\b|union\s+select)",
    re.IGNORECASE,
)
_SCANNER_UA_RE = re.compile(r"(sqlmap|nikto|nessus|masscan|acunetix)", re.IGNORECASE)


@dataclass
class GuardConfig:
    """Configuration for application-layer firewall checks."""

    allow_cidrs: Tuple[str, ...] = ()
    block_cidrs: Tuple[str, ...] = ()
    trusted_proxies: Tuple[str, ...] = ("127.0.0.1/32", "::1/128")
    max_requests_per_window: int = 120
    window_sec: int = 60
    auto_ban_sec: int = 300
    inspect_probes: bool = True
    report_url: Optional[str] = None
    report_api_key: Optional[str] = None
    extra_headers: Dict[str, str] = field(
        default_factory=lambda: {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        }
    )


@dataclass
class GuardDecision:
    allowed: bool
    status_code: int
    reason: str
    client_ip: str
    remaining: int = 0


def _compile_networks(cidrs: Iterable[str]) -> List[ipaddress._BaseNetwork]:
    nets: List[ipaddress._BaseNetwork] = []
    for item in cidrs:
        text = str(item).strip()
        if text:
            nets.append(ipaddress.ip_network(text, strict=False))
    return nets


def _ip_in_networks(ip_str: str, networks: Sequence[ipaddress._BaseNetwork]) -> bool:
    if not networks:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def extract_client_ip(
    remote_addr: str,
    headers: Mapping[str, str],
    trusted_proxies: Sequence[ipaddress._BaseNetwork] = (),
) -> str:
    """Resolve client IP safely, trusting X-Forwarded-For only from configured proxies."""
    clean_remote = (remote_addr or "0.0.0.0").split("%", 1)[0].strip()
    if trusted_proxies and _ip_in_networks(clean_remote, trusted_proxies):
        lowered = {k.lower(): v for k, v in headers.items()}
        xff = lowered.get("x-forwarded-for", "")
        if xff:
            candidate = xff.split(",")[0].strip()
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                pass
    return clean_remote


class FirewallGuard:
    """Thread-safe application firewall guard evaluating IPs, rate limits, and probes."""

    def __init__(self, config: Optional[GuardConfig] = None) -> None:
        self.config = config or GuardConfig()
        self._allow_nets = _compile_networks(self.config.allow_cidrs)
        self._block_nets = _compile_networks(self.config.block_cidrs)
        self._proxy_nets = _compile_networks(self.config.trusted_proxies)
        self._lock = threading.Lock()
        self._hits: Dict[str, Deque[float]] = {}
        self._bans: Dict[str, float] = {}

    def resolve_ip(self, remote_addr: str, headers: Optional[Mapping[str, str]] = None) -> str:
        return extract_client_ip(remote_addr, headers or {}, self._proxy_nets)

    def ban_ip(self, client_ip: str, ttl_sec: Optional[int] = None) -> None:
        ttl = ttl_sec if ttl_sec is not None else self.config.auto_ban_sec
        with self._lock:
            self._bans[client_ip] = time.monotonic() + max(1, ttl)

    def unban_ip(self, client_ip: str) -> bool:
        with self._lock:
            return self._bans.pop(client_ip, None) is not None

    def _check_rate_limit(self, client_ip: str, now: float) -> Tuple[bool, int]:
        limit = self.config.max_requests_per_window
        window = max(1, self.config.window_sec)
        if limit <= 0:
            return True, 0
        with self._lock:
            expires = self._bans.get(client_ip)
            if expires is not None:
                if now < expires:
                    return False, 0
                del self._bans[client_ip]

            bucket = self._hits.setdefault(client_ip, deque())
            cutoff = now - window
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                if self.config.auto_ban_sec > 0:
                    self._bans[client_ip] = now + self.config.auto_ban_sec
                return False, 0
            bucket.append(now)
            return True, max(0, limit - len(bucket))

    def inspect_request(
        self,
        remote_addr: str,
        method: str = "GET",
        path: str = "/",
        query: str = "",
        headers: Optional[Mapping[str, str]] = None,
    ) -> GuardDecision:
        client_ip = self.resolve_ip(remote_addr, headers)
        if _ip_in_networks(client_ip, self._block_nets):
            return GuardDecision(False, 403, "Blocked by application CIDR policy", client_ip)
        if _ip_in_networks(client_ip, self._allow_nets):
            return GuardDecision(True, 200, "Allowlisted CIDR", client_ip, self.config.max_requests_per_window)

        now = time.monotonic()
        with self._lock:
            expires = self._bans.get(client_ip)
            if expires is not None and now < expires:
                return GuardDecision(False, 403, "Temporarily banned by rate/probe guard", client_ip, 0)

        if self.config.inspect_probes:
            probe_reason = self._detect_probe(path, query, headers or {})
            if probe_reason:
                self.ban_ip(client_ip)
                return GuardDecision(False, 403, probe_reason, client_ip, 0)

        allowed, remaining = self._check_rate_limit(client_ip, now)
        if not allowed:
            return GuardDecision(False, 429, "Rate limit exceeded", client_ip, 0)
        return GuardDecision(True, 200, "Allowed", client_ip, remaining)

    @staticmethod
    def _detect_probe(path: str, query: str, headers: Mapping[str, str]) -> Optional[str]:
        decoded = unquote(f"{path}?{query}" if query else path)
        if _SUSPICIOUS_PATH_RE.search(decoded):
            return "Blocked suspicious probe signature"
        lowered = {k.lower(): v for k, v in headers.items()}
        ua = lowered.get("user-agent", "")
        if ua and _SCANNER_UA_RE.search(ua):
            return "Blocked known vulnerability scanner User-Agent"
        return None

    def _report_decision(self, decision: GuardDecision, dst_port: int = 80) -> None:
        if not self.config.report_url:
            return
        payload = json.dumps({
            "src_ip": decision.client_ip,
            "dst_ip": "127.0.0.1",
            "protocol": "tcp",
            "dst_port": dst_port,
            "direction": "inbound",
            "timestamp_ms": int(time.time() * 1000),
        }).encode("utf-8")

        def _send() -> None:
            try:
                headers = {"Content-Type": "application/json"}
                if self.config.report_api_key:
                    headers["X-API-Key"] = self.config.report_api_key
                req = Request(self.config.report_url, data=payload, headers=headers, method="POST")
                with urlopen(req, timeout=1.5):
                    pass
            except Exception:
                pass

        threading.Thread(target=_send, daemon=True).start()

    def wsgi_middleware(self, app: Callable[..., Any]) -> Callable[..., Any]:
        """Wrap any WSGI application (Flask, Django, Gunicorn, stdlib wsgiref)."""

        def wrapped(environ: Dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
            headers: Dict[str, str] = {}
            for key, val in environ.items():
                if key.startswith("HTTP_"):
                    headers[key[5:].replace("_", "-").lower()] = str(val)
            decision = self.inspect_request(
                remote_addr=str(environ.get("REMOTE_ADDR", "0.0.0.0")),
                method=str(environ.get("REQUEST_METHOD", "GET")),
                path=str(environ.get("PATH_INFO", "/")),
                query=str(environ.get("QUERY_STRING", "")),
                headers=headers,
            )
            try:
                port = int(environ.get("SERVER_PORT", 80))
            except ValueError:
                port = 80
            self._report_decision(decision, dst_port=port)

            if not decision.allowed:
                status_text = "429 Too Many Requests" if decision.status_code == 429 else "403 Forbidden"
                body = json.dumps({"error": decision.reason, "status": decision.status_code}).encode("utf-8")
                resp_headers = [
                    ("Content-Type", "application/json"),
                    ("Content-Length", str(len(body))),
                    ("X-Firewall-Decision", "block"),
                ]
                for hk, hv in self.config.extra_headers.items():
                    resp_headers.append((hk, hv))
                start_response(status_text, resp_headers)
                return [body]

            def guarded_start_response(status: str, response_headers: List[Tuple[str, str]], exc_info: Any = None) -> Any:
                merged = list(response_headers)
                existing = {k.lower() for k, _ in merged}
                for hk, hv in self.config.extra_headers.items():
                    if hk.lower() not in existing:
                        merged.append((hk, hv))
                merged.append(("X-RateLimit-Remaining", str(decision.remaining)))
                return start_response(status, merged, exc_info)

            return app(environ, guarded_start_response)

        return wrapped

    def asgi_middleware(self, app: Callable[..., Any]) -> Callable[..., Any]:
        """Wrap any ASGI 3 application (FastAPI, Starlette, Quart, Uvicorn)."""

        async def wrapped(scope: Dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
            if scope.get("type") != "http":
                await app(scope, receive, send)
                return

            client = scope.get("client") or ("0.0.0.0", 0)
            headers = {
                k.decode("latin1").lower(): v.decode("latin1")
                for k, v in (scope.get("headers") or ())
            }
            raw_qs = scope.get("query_string") or b""
            decision = self.inspect_request(
                remote_addr=str(client[0]),
                method=str(scope.get("method", "GET")),
                path=str(scope.get("path", "/")),
                query=raw_qs.decode("latin1") if isinstance(raw_qs, bytes) else str(raw_qs),
                headers=headers,
            )
            server = scope.get("server") or ("127.0.0.1", 80)
            self._report_decision(decision, dst_port=int(server[1] or 80))

            if not decision.allowed:
                body = json.dumps({"error": decision.reason, "status": decision.status_code}).encode("utf-8")
                raw_headers = [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("latin1")),
                    (b"x-firewall-decision", b"block"),
                ]
                for hk, hv in self.config.extra_headers.items():
                    raw_headers.append((hk.lower().encode("latin1"), hv.encode("latin1")))
                await send({"type": "http.response.start", "status": decision.status_code, "headers": raw_headers})
                await send({"type": "http.response.body", "body": body})
                return

            async def guarded_send(message: Dict[str, Any]) -> None:
                if message.get("type") == "http.response.start":
                    hdrs = list(message.get("headers") or ())
                    existing = {k.lower() for k, _ in hdrs}
                    for hk, hv in self.config.extra_headers.items():
                        key_b = hk.lower().encode("latin1")
                        if key_b not in existing:
                            hdrs.append((key_b, hv.encode("latin1")))
                    hdrs.append((b"x-ratelimit-remaining", str(decision.remaining).encode("latin1")))
                    message = {**message, "headers": hdrs}
                await send(message)

            await app(scope, receive, guarded_send)

        return wrapped
