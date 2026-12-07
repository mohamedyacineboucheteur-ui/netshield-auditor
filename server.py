"""HTTP server and REST API for NetShield Auditor (Python stdlib only)."""

from __future__ import annotations

import argparse
import json
import mimetypes
import threading
import uuid
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from auditor import (
    collect_local_ports,
    compute_audit_diff,
    load_policy,
    run_audit,
    save_policy,
)
from auditor.samples import SAMPLES

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DATA_DIR = BASE_DIR / "data"
HISTORY_FILE = DATA_DIR / "audit_history.json"
POLICY_FILE = BASE_DIR / "policy.json"
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB defensive payload limit
MAX_HISTORY_ITEMS = 30

_history_lock = threading.Lock()


def _load_history() -> list[dict[str, Any]]:
    if not HISTORY_FILE.exists():
        return []
    try:
        data = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _save_history(entries: list[dict[str, Any]]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    HISTORY_FILE.write_text(json.dumps(entries[:MAX_HISTORY_ITEMS], ensure_ascii=False, indent=2), encoding="utf-8")


def append_history_entry_with_diff(name: str, report: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Compute drift diff against the latest history entry, then persist the new entry."""
    with _history_lock:
        entries = _load_history()
        previous = entries[0] if entries else None
        diff = compute_audit_diff(report, previous)
        if diff is not None:
            report["diff"] = diff

        entry = {
            "id": uuid.uuid4().hex[:10],
            "name": name or "Untitled Audit",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "mode_detected": report["mode_detected"],
            "score": report["score"],
            "grade": report["grade"],
            "summary": report["summary"],
            "report": report,
        }
        entries.insert(0, entry)
        _save_history(entries)
    return entry, diff


class AuditRequestHandler(BaseHTTPRequestHandler):
    """Serves static UI assets and JSON audit endpoints."""

    server_version = "NetShieldAuditor/2.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: Any) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> dict[str, Any] | None:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing Content-Length header"})
            return None
        try:
            length = int(length_header)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length header"})
            return None
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Payload size out of bounds"})
            return None

        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
            return None

        if not isinstance(data, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON body must be an object"})
            return None
        return data

    def _serve_static(self, rel_path: str) -> None:
        clean = "index.html" if rel_path in ("", "/") else rel_path.lstrip("/")
        target = (STATIC_DIR / clean).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        ext = target.suffix.lower()
        explicit_types = {
            ".webmanifest": "application/manifest+json; charset=utf-8",
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".js": "application/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".html": "text/html; charset=utf-8",
        }
        content_type = explicit_types.get(ext)
        if not content_type:
            mime_type, _ = mimetypes.guess_type(str(target))
            content_type = f"{mime_type or 'application/octet-stream'}"
            if content_type.startswith("text/"):
                content_type += "; charset=utf-8"

        content = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if target.name == "sw.js":
            self.send_header("Service-Worker-Allowed", "/")
            self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(content)

    def _handle_live_port_collection(self) -> None:
        try:
            collection = collect_local_ports()
        except Exception as exc:  # noqa: BLE001
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Local socket collection failed: {exc}"})
            return

        policy = load_policy(POLICY_FILE)
        report = run_audit(collection["enriched_output"], mode="ports", policy=policy)
        label = f"Live Scan ({collection['platform']})"
        saved, diff = append_history_entry_with_diff(label, report)
        self._send_json(
            HTTPStatus.OK,
            {
                "collection": collection,
                "report": report,
                "entry": saved,
                "diff": diff,
            },
        )

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok", "service": "netshield-auditor"})
            return

        if path == "/api/samples":
            self._send_json(HTTPStatus.OK, {"samples": SAMPLES})
            return

        if path == "/api/policy":
            self._send_json(HTTPStatus.OK, {"policy": load_policy(POLICY_FILE)})
            return

        if path == "/api/collect/ports":
            self._handle_live_port_collection()
            return

        if path == "/api/history":
            with _history_lock:
                entries = _load_history()
            self._send_json(HTTPStatus.OK, {"history": entries})
            return

        self._serve_static(path)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/api/collect/ports":
            self._handle_live_port_collection()
            return

        if parsed.path == "/api/policy":
            body = self._read_json_body()
            if body is None:
                return
            saved_policy = save_policy(body, POLICY_FILE)
            self._send_json(HTTPStatus.OK, {"policy": saved_policy})
            return

        if parsed.path != "/api/audit":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})
            return

        body = self._read_json_body()
        if body is None:
            return

        content = str(body.get("content", ""))
        mode = str(body.get("mode", "auto"))
        name = str(body.get("name", "")).strip()[:80]

        if not content.strip():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Audit input content cannot be empty"})
            return

        policy = load_policy(POLICY_FILE)
        report = run_audit(content, mode=mode, policy=policy)
        saved, diff = append_history_entry_with_diff(name, report)
        self._send_json(HTTPStatus.OK, {"entry": saved, "report": report, "diff": diff})

    def do_PUT(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/api/policy":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})
            return
        body = self._read_json_body()
        if body is None:
            return
        saved_policy = save_policy(body, POLICY_FILE)
        self._send_json(HTTPStatus.OK, {"policy": saved_policy})

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/api/history":
            with _history_lock:
                _save_history([])
            self._send_json(HTTPStatus.OK, {"cleared": True})
            return

        if parsed.path.startswith("/api/history/"):
            target_id = parsed.path.removeprefix("/api/history/").strip()
            with _history_lock:
                entries = [e for e in _load_history() if e.get("id") != target_id]
                _save_history(entries)
            self._send_json(HTTPStatus.OK, {"deleted": target_id})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer instance."""
    return ThreadingHTTPServer((host, port), AuditRequestHandler)


def main() -> None:
    parser = argparse.ArgumentParser(description="NetShield Auditor local web server")
    parser.add_argument("--lan", action="store_true", help="Bind to 0.0.0.0 so mobile devices on LAN can install the PWA")
    parser.add_argument("--port", type=int, default=8765, help="Port to listen on (default: 8765)")
    args = parser.parse_args()

    host = "0.0.0.0" if args.lan else "127.0.0.1"
    server = create_server(host, args.port)
    print(f"NetShield Auditor running at http://{host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
