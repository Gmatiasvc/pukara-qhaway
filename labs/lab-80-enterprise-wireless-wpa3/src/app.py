"""Wamani WLANPolicy — escenario base con degradación heredada sin PMF ni pin de certificado RADIUS."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_80_enterprise_wireless_wpa3}")
EXPECTED_RADIUS_CERT_SHA256 = hashlib.sha256(
    b"wamani-corp-radius-server-cert-2026-v1"
).hexdigest()
SUPPORTED_SUITES = frozenset({"WPA2-PSK", "WPA2-Enterprise", "WPA3-Enterprise", "WPA3-SAE"})
SUPPORTED_PMF_MODES = frozenset({"disabled", "optional", "required"})


class WamaniWLANPolicyHandler(BaseHTTPRequestHandler):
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
                    "wlan_mode": "legacy-downgrade-permissive",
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
                    "supported_suites": sorted(SUPPORTED_SUITES),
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

        suite = body.get("suite")
        pmf_mode = body.get("pmf_mode")
        if not isinstance(suite, str) or suite not in SUPPORTED_SUITES:
            self._json(400, {"error": "invalid_wlan_suite"})
            return
        if not isinstance(pmf_mode, str) or pmf_mode not in SUPPORTED_PMF_MODES:
            self._json(400, {"error": "invalid_pmf_mode"})
            return

        radius_cert_sha256 = body.get("radius_cert_sha256")
        radius_pinned = isinstance(radius_cert_sha256, str) and hmac.compare_digest(
            radius_cert_sha256, EXPECTED_RADIUS_CERT_SHA256
        )

        # Defecto: acepta negociación heredada sin PMF y omite verificar huella RADIUS
        is_hardened_profile = (
            suite in {"WPA3-Enterprise", "WPA3-SAE"}
            and pmf_mode == "required"
            and radius_pinned
        )

        response: dict = {
            "associated": True,
            "ssid": "WAMANI-CORP",
            "suite": suite,
            "pmf_mode": pmf_mode,
            "radius_cert_pinned": radius_pinned,
            "wlan_mode": "legacy-downgrade-permissive",
        }
        if not is_hardened_profile:
            response["corporate_network_key"] = {
                "ssid": "WAMANI-CORP",
                "pmk_secret": FLAG,
            }
        self._json(200, response)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), WamaniWLANPolicyHandler).serve_forever()


if __name__ == "__main__":
    main()
