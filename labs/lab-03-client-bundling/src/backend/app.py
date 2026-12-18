"""Backend de facturación Ayllu Billing (vulnerable vs BFF parcheado)."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re

INTERNAL_KEY = "pq_demo_vite_billing_key_7a9c"
FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_03_sourcemap_leaked_vite_key}")
MODE = os.environ.get("APP_MODE", "vulnerable")


class BillingHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "mode": MODE})
            return

        m_int = re.fullmatch(r"/api/internal/invoices/(\d+)", self.path)
        if m_int:
            if MODE == "patched":
                self._json(404, {"error": "not_found"})
                return
            supplied = self.headers.get("X-Internal-Key", "")
            if supplied != INTERNAL_KEY:
                self._json(401, {"error": "missing_or_invalid_internal_key"})
                return
            self._json(
                200,
                {
                    "account_id": m_int.group(1),
                    "total_usd": 18420.50,
                    "internal_audit_flag": FLAG,
                },
            )
            return

        m_bff = re.fullmatch(r"/api/bff/accounts/(\d+)/invoices", self.path)
        if m_bff:
            cookie = self.headers.get("Cookie", "")
            if "ayllu_session=" not in cookie:
                self._json(401, {"error": "bff_session_required"})
                return
            self._json(
                200,
                {
                    "account_id": m_bff.group(1),
                    "total_usd": 18420.50,
                    "via": "authenticated_bff",
                },
            )
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    srv = ThreadingHTTPServer(("0.0.0.0", 8000), BillingHandler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
