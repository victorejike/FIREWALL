"""HTTP REST + Server-Sent Events (SSE) telemetry & control API for Ejicode Firewall."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse
from .data_processor import FirewallProcessor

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
    ) -> None:
        self.processor = processor
        self.frontend_dir = Path(frontend_dir)
        super().__init__(server_address, FirewallRequestHandler)


class FirewallRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-API-Key, Authorization")
        self.end_headers()
        self.wfile.write(body)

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

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-API-Key, Authorization")
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if not parsed.path.startswith("/api/"):
            rel = "index.html" if parsed.path in ("", "/") else parsed.path
            if self._serve_static(rel):
                return
        self._send_json(404, {"success": False, "error": f"Unknown endpoint: {parsed.path}"})
