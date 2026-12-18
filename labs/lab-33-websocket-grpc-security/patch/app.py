"""Kuntur Stream endurecido — Origin en lista blanca exacta, HMAC-SHA256 por sesión/RPC y esquema gRPC estricto."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import time
import urllib.parse

MAX_BODY_BYTES = 16384
ALLOWED_ORIGINS = frozenset({"https://portal.kuntur.local"})
VALID_ROLES = frozenset({"viewer", "admin"})
ALLOWED_RPC_FIELDS = frozenset({"node_id", "window_seconds", "include_internal"})
NODE_ID_PATTERN = re.compile(r"^[a-z0-9-]{2,32}$")
STREAM_HMAC_KEY = os.environ.get("KUNTUR_STREAM_SECRET", "pq_demo_33_kuntur_stream_hmac_2026").encode("utf-8")

USERS = {
    "operator": ("pq_demo_33_operator_pass", "viewer"),
}


def issue_stream_token(subject: str, role: str = "viewer", ttl_seconds: int = 600) -> str:
    if role not in VALID_ROLES:
        raise ValueError("invalid_role")
    payload = {"sub": subject, "role": role, "exp": int(time.time()) + ttl_seconds}
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(STREAM_HMAC_KEY, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_stream_token(token: str, now: int | None = None) -> dict | None:
    if not isinstance(token, str) or token.count(".") != 1:
        return None
    b64, sig = token.split(".", 1)
    expected = hmac.new(STREAM_HMAC_KEY, b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return None
    try:
        padded = b64 + "=" * (-len(b64) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(claims, dict):
        return None
    sub = claims.get("sub")
    role = claims.get("role")
    exp = claims.get("exp")
    ts = int(time.time()) if now is None else now
    if (
        not isinstance(sub, str)
        or not sub
        or role not in VALID_ROLES
        or not isinstance(exp, int)
        or isinstance(exp, bool)
        or exp <= ts
    ):
        return None
    return claims


def validate_ws_origin(origin: str | None) -> bool:
    """Exige coincidencia exacta del Origin en la lista blanca sin comodines ni prefijos."""
    return isinstance(origin, str) and origin in ALLOWED_ORIGINS


def validate_get_summary_request(body: dict) -> tuple[bool, dict | str]:
    """Valida tipos estrictos del mensaje RPC TelemetryService/GetSummary."""
    extra_keys = sorted(set(body.keys()) - ALLOWED_RPC_FIELDS)
    if extra_keys:
        return False, f"unknown_fields:{','.join(extra_keys)}"

    node_id = body.get("node_id")
    if not isinstance(node_id, str) or not NODE_ID_PATTERN.fullmatch(node_id):
        return False, "invalid_node_id"

    window_seconds = body.get("window_seconds", 300)
    if not isinstance(window_seconds, int) or isinstance(window_seconds, bool) or not (60 <= window_seconds <= 86400):
        return False, "invalid_window_seconds"

    include_internal = body.get("include_internal", False)
    if not isinstance(include_internal, bool):
        return False, "invalid_include_internal"

    return True, {
        "node_id": node_id,
        "window_seconds": window_seconds,
        "include_internal": include_internal,
    }


class PatchedKunturStreamHandler(BaseHTTPRequestHandler):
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

    def _extract_token(self) -> str:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth.removeprefix("Bearer ").strip()
        stream_tok = self.headers.get("X-Stream-Token", "").strip()
        if stream_tok:
            return stream_tok
        proto = self.headers.get("Sec-WebSocket-Protocol", "").strip()
        if proto.startswith("bearer."):
            return proto.removeprefix("bearer.").strip()
        return ""

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path == "/health":
            self._json(200, {"status": "ok", "transport_policy": "strict-origin-hmac-protobuf"})
            return

        if path == "/":
            self._json(
                200,
                {
                    "service": "kuntur-stream",
                    "allowed_origins": sorted(ALLOWED_ORIGINS),
                    "endpoints": [
                        "/ws/handshake",
                        "/grpc/TelemetryService/GetSummary",
                        "/api/v1/auth/token",
                    ],
                },
            )
            return

        if path == "/ws/handshake":
            origin = self.headers.get("Origin")
            if not validate_ws_origin(origin):
                self._json(403, {"error": "forbidden_origin", "allowed_origins": sorted(ALLOWED_ORIGINS)})
                return

            claims = verify_stream_token(self._extract_token())
            if claims is None:
                self._json(401, {"error": "invalid_or_missing_token"})
                return

            self._json(
                200,
                {
                    "handshake": "accepted",
                    "protocol": "ws-telemetry-v1",
                    "origin": origin,
                    "subject": claims["sub"],
                    "role": claims["role"],
                    "channel": "kuntur-public-telemetry",
                    "events": [{"seq": 1, "node": "kuntur-core-01", "cpu_pct": 14.2}],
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
            username = body.get("username")
            password = body.get("password")
            if not isinstance(username, str) or not isinstance(password, str):
                self._json(400, {"error": "invalid_credentials_type"})
                return
            user = USERS.get(username)
            expected = user[0] if user else "pq_demo_33_dummy_secret"
            if not hmac.compare_digest(expected.encode("utf-8"), password.encode("utf-8")) or user is None:
                self._json(401, {"error": "invalid_credentials"})
                return
            self._json(200, {"token": issue_stream_token(username, user[1]), "role": user[1]})
            return

        if path == "/grpc/TelemetryService/GetSummary":
            # Ignora x-role sin firma: autentica exclusivamente por token HMAC-SHA256
            claims = verify_stream_token(self._extract_token())
            if claims is None:
                self._json(401, {"grpc_status": "UNAUTHENTICATED", "error": "invalid_or_missing_token"})
                return

            body = self._read_json()
            if body is None:
                self._json(400, {"grpc_status": "INVALID_ARGUMENT", "error": "invalid_json_object"})
                return

            ok, parsed = validate_get_summary_request(body)
            if not ok:
                self._json(400, {"grpc_status": "INVALID_ARGUMENT", "error": parsed})
                return

            assert isinstance(parsed, dict)
            if parsed["include_internal"] and claims["role"] != "admin":
                self._json(403, {"grpc_status": "PERMISSION_DENIED", "error": "admin_role_required"})
                return

            resp = {
                "grpc_status": "OK",
                "node_id": parsed["node_id"],
                "window_seconds": parsed["window_seconds"],
                "authorized_role": claims["role"],
                "metrics": {"cpu_pct": 18.4, "mem_pct": 42.1},
            }
            if parsed["include_internal"]:
                resp["internal_events"] = {"vault_sync": "active", "policy": "hardened-grpc"}
            self._json(200, resp)
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedKunturStreamHandler).serve_forever()


if __name__ == "__main__":
    main()
