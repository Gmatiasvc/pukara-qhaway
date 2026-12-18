"""Suyu OCSP Stapler endurecido — verificación fail-closed con frescura nextUpdate y firma OCSP."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import time

OCSP_RESPONDER_KEY = os.environ.get("OCSP_RESPONDER_KEY", "pq_demo_ocsp_responder_hmac_key").encode("utf-8")
REVOKED_SERIALS = {"REV-2026-09": "keyCompromise"}


def sign_ocsp_staple(serial: str, status: str, next_update: int) -> dict:
    msg = f"{serial}|{status}|{next_update}".encode("utf-8")
    sig = hmac.new(OCSP_RESPONDER_KEY, msg, hashlib.sha256).hexdigest()
    return {"serial": serial, "status": status, "next_update": next_update, "sig": sig}


def verify_ocsp_fail_closed(serial: str, staple: dict | None, now: int | None = None) -> tuple[bool, str]:
    if not serial or serial in REVOKED_SERIALS:
        return False, "cert_revoked"
    if not isinstance(staple, dict):
        return False, "missing_ocsp_staple"
    if staple.get("serial") != serial or staple.get("status") != "good":
        return False, "ocsp_status_not_good"
    ts = int(time.time()) if now is None else now
    if int(staple.get("next_update", 0)) <= ts:
        return False, "ocsp_staple_expired"
    msg = f"{staple['serial']}|{staple['status']}|{staple['next_update']}".encode("utf-8")
    expected = hmac.new(OCSP_RESPONDER_KEY, msg, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, str(staple.get("sig", ""))):
        return False, "invalid_ocsp_signature"
    return True, "ok"


class PatchedOcspHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "ocsp_policy": "fail-closed"})
            return
        if self.path == "/api/v1/ocsp/crl":
            self._json(200, {"revoked": REVOKED_SERIALS, "stapling_verify": True})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/pki/vault":
            self._json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        ok, reason = verify_ocsp_fail_closed(str(body.get("cert_serial", "")), body.get("ocsp_staple"))
        if not ok:
            self._json(403, {"error": reason})
            return
        self._json(200, {"accepted": True, "policy": "fail-closed"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedOcspHandler).serve_forever()


if __name__ == "__main__":
    main()
