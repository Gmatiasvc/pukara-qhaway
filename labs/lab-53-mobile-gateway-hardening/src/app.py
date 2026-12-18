"""Tambo MobileBFF — escenario base que confía en cabeceras autodeclaradas y clave estática."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_53_mobile_gateway_hardening}")
SHARED_MOBILE_API_KEY = "pq_demo_tambo_static_mobile_key_v1"


class TamboMobileBffHandler(BaseHTTPRequestHandler):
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

    def _check_static_key(self) -> bool:
        return self.headers.get("X-Mobile-Api-Key", "") == SHARED_MOBILE_API_KEY

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "tambo-mobile-bff",
                    "gateway_mode": "unverified-client-headers-no-ratelimit",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "tambo-mobile-bff",
                    "endpoints": ["/health", "/api/v1/bff/telemetry", "/api/v1/bff/payouts"],
                    "required_headers": ["X-Mobile-Api-Key", "X-Device-Integrity"],
                    "shared_mobile_api_key": SHARED_MOBILE_API_KEY,
                    "rate_limit_enabled": False,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path not in ("/api/v1/bff/telemetry", "/api/v1/bff/payouts"):
            self._json(404, {"error": "not_found"})
            return

        if not self._check_static_key():
            self._json(401, {"error": "invalid_static_api_key"})
            return

        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        if self.path == "/api/v1/bff/telemetry":
            device_id = str(body.get("device_id", "unknown-device"))
            event = str(body.get("event", "heartbeat"))
            self._json(
                200,
                {
                    "accepted": True,
                    "device_id": device_id,
                    "event": event,
                    "rate_limited": False,
                },
            )
            return

        # Defecto: confía ciegamente en cabecera X-Device-Integrity declarada por el cliente
        integrity = self.headers.get("X-Device-Integrity", "")
        if integrity != "passed":
            self._json(403, {"error": "device_integrity_header_required"})
            return

        amount = body.get("amount", 100)
        recipient = str(body.get("recipient", "merchant-tambo"))
        self._json(
            200,
            {
                "status": "approved",
                "trusted_header_mode": True,
                "amount": amount,
                "recipient": recipient,
                "rate_limited": False,
                "settlement_receipt": FLAG,
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), TamboMobileBffHandler).serve_forever()


if __name__ == "__main__":
    main()
