"""Simulador HTTP de gobernanza DNS (AXFR/CNAME) e higiene IaC (Lab 05)."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from urllib.parse import parse_qs, urlparse

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_05_open_axfr_and_env_hygiene}")
MODE = os.environ.get("APP_MODE", "vulnerable")
DEMO_AUDIT_KEY = "pq_demo_dns_ops_4c1e"

ZONE_RECORDS = [
    {"name": "ns1.pukara.local.", "type": "A", "value": "127.0.0.10"},
    {"name": "ops-config.pukara.local.", "type": "A", "value": "127.0.0.11"},
    {"name": "legacy-docs.pukara.local.", "type": "CNAME", "value": "retired-bucket.cloud-provider.example."},
]


class DnsGovernanceHandler(BaseHTTPRequestHandler):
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
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/health":
            self._json(200, {"status": "ok", "mode": MODE})
            return

        if path == "/":
            self._json(
                200,
                {
                    "service": "qullqa-dns-governance",
                    "zone": "pukara.local",
                    "endpoints": ["/dns/axfr?zone=pukara.local", "/api/v1/ops/verify"],
                },
            )
            return

        if path == "/dns/axfr":
            qs = parse_qs(parsed.query)
            zone = (qs.get("zone") or [""])[0]
            tsig = self.headers.get("X-TSIG-Key", "")
            if MODE == "patched" and tsig != "tsig-pukara-xfer-valid":
                self._json(403, {"error": "axfr_denied_tsig_required"})
                return
            records = (
                [r for r in ZONE_RECORDS if "retired-bucket" not in r["value"]]
                if MODE == "patched"
                else ZONE_RECORDS
            )
            self._json(200, {"zone": zone or "pukara.local", "records": records})
            return

        if path == "/ops-config/env-backup":
            if MODE == "patched":
                self._json(404, {"error": "not_found"})
                return
            body = (
                f"# Respaldo .env sin filtrar por .gitignore\n"
                f"DNS_ZONE=pukara.local\n"
                f"OPS_VERIFY_PATH=/api/v1/ops/verify\n"
                f"OPS_AUDIT_KEY={DEMO_AUDIT_KEY}\n"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/v1/ops/verify":
            if MODE == "patched":
                self._json(403, {"error": "static_ops_key_revoked"})
                return
            key = self.headers.get("X-Ops-Audit-Key", "")
            if key != DEMO_AUDIT_KEY:
                self._json(401, {"error": "missing_or_invalid_ops_key"})
                return
            self._json(200, {"zone_audit": "open_axfr_confirmed", "flag": FLAG})
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), DnsGovernanceHandler).serve_forever()


if __name__ == "__main__":
    main()
