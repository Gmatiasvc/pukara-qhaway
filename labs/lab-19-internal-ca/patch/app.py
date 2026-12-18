"""Kuntur Internal PKI endurecido — pathlen:0, TTL <= 72h, EKU clientAuth y lista blanca SAN."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import time

CA_KEY = os.environ.get("KUNTUR_CA_KEY", "pq_demo_kuntur_internal_ca_2026").encode("utf-8")
MAX_CERT_TTL_SECONDS = 72 * 3600
ALLOWED_LEDGER_SANS = {"treasury-api.kuntur.local"}


def issue_cert_strict(san: str, ttl_seconds: int = MAX_CERT_TTL_SECONDS) -> dict:
    if "*" in san:
        raise ValueError("Comodines prohibidos en certificados internos")
    if ttl_seconds <= 0 or ttl_seconds > MAX_CERT_TTL_SECONDS:
        raise ValueError("TTL excede máximo de 72 horas")
    cert = {
        "san": san,
        "issuer": "Kuntur Intermediate CA",
        "pathlen": 0,
        "eku": ["clientAuth"],
        "ttl_seconds": ttl_seconds,
        "issued_at": int(time.time()),
    }
    payload = json.dumps(cert, sort_keys=True).encode()
    cert["sig"] = hmac.new(CA_KEY, payload, hashlib.sha256).hexdigest()
    return cert


def verify_mtls_peer(cert: dict, allowed_sans: set[str] = ALLOWED_LEDGER_SANS, now: int | None = None) -> tuple[bool, str]:
    try:
        payload = json.dumps(
            {k: cert[k] for k in ("san", "issuer", "pathlen", "eku", "ttl_seconds", "issued_at")},
            sort_keys=True,
        ).encode()
    except KeyError:
        return False, "missing_required_x509_extensions"
    expected = hmac.new(CA_KEY, payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, str(cert.get("sig", ""))):
        return False, "invalid_signature"
    if cert.get("pathlen") != 0:
        return False, "missing_pathlen_zero"
    if "clientAuth" not in (cert.get("eku") or []):
        return False, "missing_client_auth_eku"
    ts = int(time.time()) if now is None else now
    ttl = int(cert.get("ttl_seconds", 0))
    if ttl <= 0 or ttl > MAX_CERT_TTL_SECONDS or int(cert["issued_at"]) + ttl <= ts:
        return False, "invalid_or_excessive_ttl"
    if cert.get("san") not in allowed_sans:
        return False, "unauthorized_peer_san"
    return True, "ok"


class PatchedInternalCaHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "pki_policy": "strict-mtls-san"})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        if self.path == "/api/v1/pki/issue":
            san = str(body.get("san", ""))
            if san != "staging-worker.kuntur.local":
                self._json(403, {"error": "san_not_authorized_for_requester"})
                return
            self._json(200, {"certificate": issue_cert_strict(san)})
            return
        if self.path == "/api/v1/ledger/payouts":
            ok, reason = verify_mtls_peer(body.get("client_cert") or {})
            if not ok:
                self._json(403, {"error": reason})
                return
            self._json(200, {"payouts": "authorized", "policy": "strict-san"})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedInternalCaHandler).serve_forever()


if __name__ == "__main__":
    main()
