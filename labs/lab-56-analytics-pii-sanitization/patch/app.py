"""Mayu Telemetry endurecido — saneamiento regex, seudónimos HMAC y bloqueo de campos prohibidos."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import threading

PSEUDONYM_SECRET = os.environ.get(
    "MAYU_PSEUDONYM_KEY", "pq_demo_mayu_telemetry_hmac_key_2026_v1"
).encode("utf-8")
PSEUDONYM_KEY = hmac.new(PSEUDONYM_SECRET, b"mayu:telemetry:pseudonym:v1", hashlib.sha256).digest()

FORBIDDEN_FIELDS = {
    "authorization",
    "x-api-key",
    "api_key",
    "cookie",
    "set-cookie",
    "raw_token",
    "token",
    "access_token",
    "refresh_token",
    "password",
    "secret",
    "auth_header",
}

TOKEN_RE = re.compile(
    r"\b(?:Bearer\s+[A-Za-z0-9._~+/=-]{8,}|PQ\{[^}]+\}|(?:pq_demo|tok_live|sk_live|api_key)[A-Za-z0-9._-]{4,})\b",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
NATIONAL_ID_RE = re.compile(
    r"\b(?:DNI|DOC|NID|CIT)[-_:\s]?\d{6,12}\b|\b\d{8,12}\b",
    re.IGNORECASE,
)


def pseudonymize(kind: str, raw_value: str) -> str:
    """Genera un token seudónimo determinista HMAC-SHA256 con prefijo tok_<hex>."""
    digest = hmac.new(
        PSEUDONYM_KEY,
        f"{kind}:{raw_value.strip()}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:16]
    return f"tok_{digest}"


def sanitize_text(text: str) -> str:
    """Reemplaza tokens, correos y documentos nacionales detectados por seudónimos HMAC."""
    scrubbed = TOKEN_RE.sub(lambda m: pseudonymize("token", m.group(0)), text)
    scrubbed = EMAIL_RE.sub(lambda m: pseudonymize("email", m.group(0)), scrubbed)
    scrubbed = NATIONAL_ID_RE.sub(lambda m: pseudonymize("doc", m.group(0)), scrubbed)
    return scrubbed


def sanitize_value(value: object) -> object:
    """Sanea recursivamente diccionarios, listas y cadenas eliminando campos prohibidos."""
    if isinstance(value, dict):
        clean: dict = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str.strip().lower() in FORBIDDEN_FIELDS:
                continue
            clean[key_str] = sanitize_value(v)
        return clean
    if isinstance(value, list):
        return [sanitize_value(item) for item in value]
    if isinstance(value, str):
        return sanitize_text(value)
    return value


def sanitize_event(event: dict) -> dict:
    """Aplica la tubería obligatoria de saneamiento previo a persistencia y exportación."""
    sanitized = sanitize_value(event)
    if not isinstance(sanitized, dict):
        raise ValueError("invalid_event_structure")
    return sanitized


_SEED_RAW_EVENTS = [
    {
        "event_id": "evt-1001",
        "service": "portal-auth",
        "action": "login_ok",
        "message": "Usuario ana.quispe@mayu.example autenticado con DNI-00012345",
        "headers": {
            "Authorization": "Bearer pq_demo_synthetic_secret_token",
            "X-Request-Id": "req-1001",
        },
    },
    {
        "event_id": "evt-1002",
        "service": "billing-sync",
        "action": "invoice_export",
        "message": "Factura emitida para carlos.mendoza@mayu.example documento 00098765",
        "raw_token": "tok_live_demo_99887766",
    },
]

EVENTS_LOCK = threading.Lock()
EVENTS: list[dict] = [sanitize_event(item) for item in _SEED_RAW_EVENTS]


class PatchedTelemetryHandler(BaseHTTPRequestHandler):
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
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            data = json.loads(raw or "{}")
            return data if isinstance(data, dict) else None
        except (ValueError, json.JSONDecodeError):
            return None

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "mayu-telemetry", "sanitization_mode": "hmac-pseudonymized-pipeline"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "mayu-telemetry",
                    "endpoints": ["/health", "/api/v1/telemetry/ingest", "/api/v1/telemetry/events"],
                    "forbidden_fields": sorted(FORBIDDEN_FIELDS),
                },
            )
            return
        if self.path == "/api/v1/telemetry/events":
            with EVENTS_LOCK:
                snapshot = [sanitize_event(ev) for ev in EVENTS]
            self._json(200, {"events": snapshot, "count": len(snapshot), "sanitized": True})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/telemetry/ingest":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        clean_event = sanitize_event(body)
        with EVENTS_LOCK:
            clean_event.setdefault("event_id", f"evt-{1000 + len(EVENTS) + 1}")
            EVENTS.append(clean_event)
        self._json(202, {"accepted": True, "event_id": clean_event["event_id"], "sanitized": True})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedTelemetryHandler).serve_forever()


if __name__ == "__main__":
    main()
