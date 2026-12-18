"""Kuntur Stream — escenario vulnerable en handshake WebSocket y RPC tipo gRPC."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import time
import urllib.parse

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_33_websocket_grpc_security}")
MAX_BODY_BYTES = 16384
STREAM_HMAC_KEY = os.environ.get("KUNTUR_STREAM_SECRET", "pq_demo_33_kuntur_stream_hmac_2026").encode("utf-8")

USERS = {
    "operator": ("pq_demo_33_operator_pass", "viewer"),
}


def issue_stream_token(subject: str, role: str = "viewer", ttl_seconds: int = 600) -> str:
    payload = {"sub": subject, "role": role, "exp": int(time.time()) + ttl_seconds}
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(STREAM_HMAC_KEY, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


class KunturStreamHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length < 0 or length > MAX_BODY_BYTES:
                return None
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            data = json.loads(raw or "{}")
            return data if isinstance(data, dict) else None
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return None

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path == "/health":
            self._json(200, {"status": "ok", "transport_policy": "permissive-ws-grpc"})
            return

        if path == "/":
            self._json(
                200,
                {
                    "service": "kuntur-stream",
                    "allowed_origin_expected": "https://portal.kuntur.local",
                    "endpoints": [
                        "/ws/handshake",
                        "/grpc/TelemetryService/GetSummary",
                        "/api/v1/auth/token",
                    ],
                },
            )
            return

        if path == "/ws/handshake":
            # Defecto: acepta cualquier Origin (o ausencia de Origin) sin comprobar token de sesión
            origin = self.headers.get("Origin", "")
            self._json(
                200,
                {
                    "handshake": "accepted",
                    "protocol": "ws-telemetry-v1",
                    "origin": origin or "*",
                    "channel": "kuntur-internal-stream",
                    "events": [
                        {"seq": 1, "node": "kuntur-core-01", "cpu_pct": 14.2},
                        {"seq": 2, "node": "kuntur-vault-01", "event": "internal_sync", "flag": FLAG},
                    ],
                },
            )
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path == "/api/v1/auth/token":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json_object"})
                return
            user = USERS.get(str(body.get("username", "")))
            if user is None or user[0] != body.get("password"):
                self._json(401, {"error": "invalid_credentials"})
                return
            self._json(200, {"token": issue_stream_token(str(body["username"]), user[1]), "role": user[1]})
            return

        if path == "/grpc/TelemetryService/GetSummary":
            body = self._read_json()
            if body is None:
                self._json(400, {"grpc_status": "INVALID_ARGUMENT", "error": "invalid_json_object"})
                return
            # Defecto: confía ciegamente en metadato x-role no firmado y omite validación de tipos RPC
            role = (self.headers.get("x-role") or "viewer").strip()
            resp = {
                "grpc_status": "OK",
                "role": role,
                "node_id": body.get("node_id"),
                "window_seconds": body.get("window_seconds"),
                "metrics": {"cpu_pct": 18.4, "mem_pct": 42.1},
            }
            if role == "admin":
                resp["internal_events"] = {"vault_sync": "active", "flag": FLAG}
            self._json(200, resp)
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), KunturStreamHandler).serve_forever()


if __name__ == "__main__":
    main()
