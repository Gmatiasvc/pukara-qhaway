"""Kuntur Internal PKI — escenario vulnerable sin pathlen:0, EKU ni lista blanca SAN en mTLS."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import time

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_19_mtls_missing_san_and_pathlen0}")
CA_KEY = b"pq_demo_kuntur_internal_ca_2026"


def issue_cert_vulnerable(san: str, ttl_days: int = 1825, pathlen: int | None = None) -> dict:
    cert = {
        "san": san,
        "issuer": "Kuntur Internal CA",
        "ttl_seconds": ttl_days * 86400,
        "pathlen": pathlen,
        "issued_at": int(time.time()),
    }
    payload = json.dumps(cert, sort_keys=True).encode()
    cert["sig"] = hmac.new(CA_KEY, payload, hashlib.sha256).hexdigest()
    return cert


def verify_ca_sig(cert: dict) -> bool:
    try:
        payload = json.dumps(
            {k: cert[k] for k in ("san", "issuer", "ttl_seconds", "pathlen", "issued_at")},
            sort_keys=True,
        ).encode()
        expected = hmac.new(CA_KEY, payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, str(cert.get("sig", "")))
    except Exception:
        return False


class InternalCaHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "pki_policy": "permissive-ca"})
            return
        if self.path in ("/", "/api/v1/pki/policy"):
            self._json(
                200,
                {
                    "service": "kuntur-internal-pki",
                    "authorized_treasury_san": "treasury-api.kuntur.local",
                    "worker_san": "staging-worker.kuntur.local",
                    "endpoints": ["/api/v1/pki/issue", "/api/v1/ledger/payouts"],
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")

        if self.path == "/api/v1/pki/issue":
            san = str(body.get("san", "staging-worker.kuntur.local"))
            cert = issue_cert_vulnerable(san=san, ttl_days=1825, pathlen=None)
            self._json(200, {"certificate": cert})
            return

        if self.path == "/api/v1/ledger/payouts":
            cert = body.get("client_cert") or {}
            # Defecto: solo verifica firma CA sin comprobar SAN autorizado, EKU ni TTL corto
            if not verify_ca_sig(cert):
                self._json(403, {"error": "untrusted_ca_signature"})
                return
            self._json(200, {"peer_san": cert.get("san"), "payouts": "authorized", "flag": FLAG})
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), InternalCaHandler).serve_forever()


if __name__ == "__main__":
    main()
