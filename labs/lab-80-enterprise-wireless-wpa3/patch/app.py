"""Wamani WLANPolicy endurecido — WPA3 exclusivo, PMF obligatorio y pin SHA-256 RADIUS."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json

ALLOWED_SUITES = frozenset({"WPA3-Enterprise", "WPA3-SAE"})
REQUIRED_PMF_MODE = "required"
EXPECTED_RADIUS_CERT_SHA256 = hashlib.sha256(
    b"wamani-corp-radius-server-cert-2026-v1"
).hexdigest()


def evaluate_wlan_association(body: dict) -> dict:
    """Exige WPA3-Enterprise/WPA3-SAE, pmf_mode='required' y pin exacto de certificado RADIUS."""
    suite = body.get("suite")
    pmf_mode = body.get("pmf_mode")

    if not isinstance(suite, str) or not suite.strip():
        raise ValueError("missing_or_invalid_suite")
    if not isinstance(pmf_mode, str) or not pmf_mode.strip():
        raise ValueError("missing_or_invalid_pmf_mode")

    if suite not in ALLOWED_SUITES:
        raise PermissionError("insecure_wlan_suite_rejected")

    if pmf_mode != REQUIRED_PMF_MODE:
        raise PermissionError("pmf_required")

    radius_cert_sha256 = body.get("radius_cert_sha256")
    if not isinstance(radius_cert_sha256, str) or not radius_cert_sha256:
        raise PermissionError("radius_cert_pin_required")

    if not hmac.compare_digest(radius_cert_sha256, EXPECTED_RADIUS_CERT_SHA256):
        raise PermissionError("radius_cert_pin_mismatch")

    return {
        "associated": True,
        "ssid": "WAMANI-CORP",
        "suite": suite,
        "pmf_mode": REQUIRED_PMF_MODE,
        "pmf_80211w_enforced": True,
        "radius_cert_pinned": True,
        "wlan_mode": "strict-wpa3-pmf-radius-pinned",
    }


class PatchedWamaniWLANPolicyHandler(BaseHTTPRequestHandler):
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
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "wamani-wlanpolicy",
                    "wlan_mode": "strict-wpa3-pmf-radius-pinned",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "wamani-wlanpolicy",
                    "endpoints": ["/health", "/api/v1/wlan/associate"],
                    "ssid": "WAMANI-CORP",
                    "allowed_suites": sorted(ALLOWED_SUITES),
                    "required_pmf_mode": REQUIRED_PMF_MODE,
                    "expected_radius_cert_sha256": EXPECTED_RADIUS_CERT_SHA256,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/wlan/associate":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            result = evaluate_wlan_association(body)
        except ValueError as exc:
            self._json(400, {"associated": False, "error": str(exc)})
            return
        except PermissionError as exc:
            self._json(403, {"associated": False, "error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedWamaniWLANPolicyHandler).serve_forever()


if __name__ == "__main__":
    main()
