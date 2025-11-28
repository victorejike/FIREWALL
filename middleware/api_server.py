"""HTTP REST + Server-Sent Events (SSE) telemetry & control API for Ejicode Firewall."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import ipaddress
import json
import mimetypes
import os
from pathlib import Path
import queue
import time
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse
from .config_loader import list_profiles
from .data_processor import FirewallProcessor
from .prometheus_exporter import format_prometheus_metrics
from .system_enforcer import apply_ruleset, detect_firewall_backend

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
MAX_REQUEST_BODY_BYTES = 262_144


class FirewallAPIError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


class FirewallHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        processor: FirewallProcessor,
        frontend_dir: Path = FRONTEND_DIR,
        api_key: Optional[str] = None,
    ) -> None:
        self.processor = processor
        self.frontend_dir = Path(frontend_dir)
        self.api_key = api_key if api_key is not None else os.environ.get("FIREWALL_API_KEY", "")
        super().__init__(server_address, FirewallRequestHandler)


class FirewallRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    @staticmethod
    def _parse_limit(qs: Dict[str, Any], default: int = 50) -> int:
        try:
            return max(1, min(500, int(qs.get("limit", [str(default)])[0])))
        except (TypeError, ValueError):
            return default

    def _require_auth(self) -> None:
        expected = self.server.api_key
        if not expected:
            return
        provided = self.headers.get("X-API-Key", "")
        if not provided:
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                provided = auth[len("Bearer "):].strip()
        if not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
            raise FirewallAPIError(401, "Missing or invalid API key")

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-API-Key, Authorization")

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> Dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise FirewallAPIError(400, "Invalid Content-Length header") from exc
        if length < 0 or length > MAX_REQUEST_BODY_BYTES:
            raise FirewallAPIError(413, "Request payload exceeds limit")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FirewallAPIError(400, "Malformed JSON payload") from exc
        if not isinstance(parsed, dict):
            raise FirewallAPIError(400, "JSON body must be an object")
        return parsed

    def _serve_static(self, rel_path: str) -> bool:
        frontend_dir = self.server.frontend_dir.resolve()
        if not frontend_dir.is_dir():
            return False
        candidate = (frontend_dir / rel_path.lstrip("/")).resolve()
        if not str(candidate).startswith(str(frontend_dir)):
            return False
        if candidate.is_dir():
            candidate = candidate / "index.html"
        if not candidate.is_file():
            return False
        mime, _ = mimetypes.guess_type(str(candidate))
        data = candidate.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        return True

    def _serve_sse_stream(self, proc: FirewallProcessor) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self._send_cors_headers()
        self.end_headers()

        event_q: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=100)

        def on_packet(item: Dict[str, Any]) -> None:
            try:
                event_q.put_nowait(item)
            except queue.Full:
                pass

        proc.subscribe(on_packet)
        try:
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            while True:
                try:
                    item = event_q.get(timeout=5.0)
                    chunk = f"data: {json.dumps(item)}\n\n".encode("utf-8")
                except queue.Empty:
                    chunk = b": heartbeat\n\n"
                self.wfile.write(chunk)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            proc.unsubscribe(on_packet)

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        proc: FirewallProcessor = self.server.processor

        if path == "/api/health":
            self._send_json(200, {
                "success": True,
                "status": "ok",
                "profile": proc.engine.profile,
                "backend": detect_firewall_backend()["preferred"],
                "timestamp_ms": int(time.time() * 1000),
            })
            return

        if path == "/api/stats":
            now_ms = int(time.time() * 1000)
            summary = proc.storage.get_traffic_summary()
            summary["active_profile"] = proc.engine.profile
            summary["rule_count"] = len(proc.engine.rules)
            summary["active_bans"] = len(proc.engine.active_bans(now_ms))
            summary["top_blocked_sources"] = proc.storage.top_blocked_sources(5)
            self._send_json(200, {"success": True, "data": summary})
            return

        if path == "/api/events":
            qs = parse_qs(parsed.query)
            action = qs.get("action", [None])[0]
            src_ip = qs.get("src_ip", [None])[0]
            events = proc.storage.list_events(
                limit=self._parse_limit(qs), action=action, src_ip=src_ip
            )
            self._send_json(200, {"success": True, "data": events})
            return

        if path == "/api/alerts":
            qs = parse_qs(parsed.query)
            include_ack = qs.get("unacknowledged", ["false"])[0].lower() != "true"
            alerts = proc.storage.list_alerts(
                limit=self._parse_limit(qs), include_ack=include_ack
            )
            self._send_json(200, {"success": True, "data": alerts})
            return

        if path == "/api/rules":
            self._send_json(200, {
                "success": True,
                "profile": proc.engine.profile,
                "defaults": {
                    "inbound": proc.engine.default_inbound,
                    "outbound": proc.engine.default_outbound,
                },
                "data": [r.to_dict() for r in proc.engine.rules],
            })
            return

        if path == "/api/profiles":
            self._send_json(200, {
                "success": True,
                "active": proc.engine.profile,
                "data": list_profiles(proc.config_dir),
            })
            return

        if path == "/api/bans":
            now_ms = int(time.time() * 1000)
            self._send_json(200, {"success": True, "data": proc.engine.active_bans(now_ms)})
            return

        if path == "/api/enforcer/preview":
            now_ms = int(time.time() * 1000)
            bans = [b["ip"] for b in proc.engine.active_bans(now_ms)]
            preview = apply_ruleset(proc.engine.export_ruleset(), banned_ips=bans, dry_run=True)
            self._send_json(200, {"success": True, "data": preview})
            return

        if path == "/metrics":
            payload = format_prometheus_metrics(proc).encode("utf-8")
            self.send_response(200)
            self._send_cors_headers()
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if path == "/api/stream":
            self._serve_sse_stream(proc)
            return

        if path == "/api/audit":
            qs = parse_qs(parsed.query)
            self._send_json(200, {
                "success": True,
                "data": proc.storage.list_audit_log(limit=self._parse_limit(qs)),
            })
            return

        if not path.startswith("/api/"):
            rel = "index.html" if path in ("", "/") else path
            if self._serve_static(rel):
                return
        self._send_json(404, {"success": False, "error": f"Unknown endpoint: {path}"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        proc: FirewallProcessor = self.server.processor
        try:
            self._require_auth()
            body = self._read_json_body()
            if path == "/api/events/ingest":
                packets = body.get("packets") if isinstance(body.get("packets"), list) else [body]
                results = []
                for pkt in packets:
                    if not isinstance(pkt, dict) or "src_ip" not in pkt or "protocol" not in pkt:
                        raise FirewallAPIError(400, "Each packet requires 'src_ip' and 'protocol'")
                    if "timestamp_ms" not in pkt:
                        pkt = {**pkt, "timestamp_ms": int(time.time() * 1000)}
                    results.append(proc.process_packet_dict(pkt))
                self._send_json(201, {"success": True, "data": results})
                return

            if path.startswith("/api/alerts/") and path.endswith("/ack"):
                alert_id_str = path[len("/api/alerts/"):-len("/ack")]
                try:
                    alert_id = int(alert_id_str)
                except ValueError as exc:
                    raise FirewallAPIError(400, "Alert ID must be an integer") from exc
                updated = proc.storage.acknowledge_alert(alert_id)
                if not updated:
                    raise FirewallAPIError(404, f"Alert {alert_id} not found")
                self._send_json(200, {"success": True, "acknowledged": True, "id": alert_id})
                return

            if path == "/api/rules":
                if not body.get("id") or not body.get("action"):
                    raise FirewallAPIError(400, "Rule requires 'id' and 'action'")
                if body.get("action") not in ("allow", "block", "rate_limit"):
                    raise FirewallAPIError(400, "Rule action must be allow, block, or rate_limit")
                saved = proc.add_rule(body)
                self._send_json(201, {"success": True, "data": saved})
                return

            if path == "/api/profiles/switch":
                profile_name = str(body.get("profile", "")).strip()
                if not profile_name:
                    raise FirewallAPIError(400, "Missing 'profile' name")
                try:
                    switched = proc.switch_profile(profile_name)
                except FileNotFoundError as exc:
                    raise FirewallAPIError(404, f"Unknown profile: {profile_name}") from exc
                self._send_json(200, {"success": True, "data": switched})
                return

            if path == "/api/bans":
                ip_str = str(body.get("ip", "")).strip()
                try:
                    ipaddress.ip_address(ip_str)
                except ValueError as exc:
                    raise FirewallAPIError(400, f"Invalid IP address: {ip_str}") from exc
                try:
                    ttl = max(1, int(body.get("ttl_sec", 900)))
                except (TypeError, ValueError) as exc:
                    raise FirewallAPIError(400, "ttl_sec must be a positive integer") from exc
                reason = str(body.get("reason", "Manual block via API"))
                proc.manual_ban_ip(ip_str, ttl_sec=ttl, reason=reason)
                self._send_json(201, {"success": True, "ip": ip_str, "ttl_sec": ttl})
                return

            if path == "/api/enforcer/apply":
                now_ms = int(time.time() * 1000)
                bans = [b["ip"] for b in proc.engine.active_bans(now_ms)]
                dry_run = not bool(body.get("apply", False))
                try:
                    result = apply_ruleset(proc.engine.export_ruleset(), banned_ips=bans, dry_run=dry_run)
                except PermissionError as exc:
                    raise FirewallAPIError(403, str(exc)) from exc
                self._send_json(200, {"success": True, "data": result})
                return

            self._send_json(404, {"success": False, "error": f"Unknown endpoint: {path}"})
        except FirewallAPIError as exc:
            self._send_json(exc.status_code, {"success": False, "error": exc.message})

    def do_PATCH(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        proc: FirewallProcessor = self.server.processor
        try:
            self._require_auth()
            body = self._read_json_body()
            if path.startswith("/api/rules/") and path.endswith("/toggle"):
                rule_id = path[len("/api/rules/"):-len("/toggle")]
                enabled = body.get("enabled") if "enabled" in body else None
                toggled = proc.toggle_rule(rule_id, enabled=enabled)
                if not toggled:
                    raise FirewallAPIError(404, f"Rule '{rule_id}' not found")
                self._send_json(200, {"success": True, "data": toggled})
                return
            self._send_json(404, {"success": False, "error": f"Unknown endpoint: {path}"})
        except FirewallAPIError as exc:
            self._send_json(exc.status_code, {"success": False, "error": exc.message})

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        proc: FirewallProcessor = self.server.processor
        try:
            self._require_auth()
            if path.startswith("/api/rules/"):
                rule_id = path[len("/api/rules/"):]
                removed = proc.remove_rule(rule_id)
                if not removed:
                    raise FirewallAPIError(404, f"Rule '{rule_id}' not found")
                self._send_json(200, {"success": True, "deleted": rule_id})
                return

            if path.startswith("/api/bans/"):
                ip_str = path[len("/api/bans/"):]
                removed = proc.unban_ip(ip_str)
                if not removed:
                    raise FirewallAPIError(404, f"Ban for '{ip_str}' not found")
                self._send_json(200, {"success": True, "unbanned": ip_str})
                return
            self._send_json(404, {"success": False, "error": f"Unknown endpoint: {path}"})
        except FirewallAPIError as exc:
            self._send_json(exc.status_code, {"success": False, "error": exc.message})


def create_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    profile: str = "default",
    db_path: str = "logs/firewall.db",
    api_key: Optional[str] = None,
) -> FirewallHTTPServer:
    """Builds a configured FirewallHTTPServer bound to the requested address."""
    processor = FirewallProcessor(profile_name=profile, db_path=db_path)
    return FirewallHTTPServer((host, port), processor, api_key=api_key)


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Ejicode Real-Time Firewall Telemetry API")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--profile", default="default")
    parser.add_argument("--db", default="logs/firewall.db")
    parser.add_argument("--seed-demo", action="store_true")
    args = parser.parse_args()

    server = create_server(host=args.host, port=args.port, profile=args.profile, db_path=args.db)
    if args.seed_demo:
        now = int(time.time() * 1000)
        for idx, sample in enumerate([
            {"src_ip": "192.168.1.25", "dst_ip": "10.0.0.5", "protocol": "tcp", "dst_port": 443, "syn": True},
            {"src_ip": "185.220.101.4", "dst_ip": "10.0.0.5", "protocol": "tcp", "dst_port": 23, "syn": True},
            {"src_ip": "192.168.1.10", "dst_ip": "1.1.1.1", "protocol": "udp", "dst_port": 53},
        ]):
            server.processor.process_packet_dict({"timestamp_ms": now + idx, **sample})

    print(f"Firewall API listening on http://{args.host}:{args.port} (profile={args.profile})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        server.processor.close()


if __name__ == "__main__":
    main()
