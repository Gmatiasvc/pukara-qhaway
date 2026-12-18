"""Tambo ServiceMesh — escenario base en modo permisivo con tráfico interno en texto claro."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_73_internal_transit_confidentiality}")
TRUST_DOMAIN = "pukara.local"
NOMINAL_SPIFFE_IDS = [
    "spiffe://pukara.local/ns/prod/sa/orders-api",
    "spiffe://pukara.local/ns/prod/sa/billing-worker",
]


class TamboServiceMeshHandler(BaseHTTPRequestHandler):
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
                    "service": "tambo-servicemesh",
                    "mesh_mode": "permissive-plaintext-allowed",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "tambo-servicemesh",
                    "endpoints": ["/health", "/api/v1/mesh/relay"],
                    "trust_domain": TRUST_DOMAIN,
                    "sample_spiffe_ids": NOMINAL_SPIFFE_IDS,
                    "mesh_policy": "permissive",
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/mesh/relay":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        protocol = body.get("protocol")
        peer_spiffe_id = body.get("peer_spiffe_id")
        mtls_verified = body.get("mtls_verified")
        if not isinstance(protocol, str) or not isinstance(peer_spiffe_id, str) or mtls_verified is None:
            self._json(400, {"error": "missing_transport_descriptor_fields"})
            return

        normalized_proto = protocol.strip().lower()
        if normalized_proto not in {"http", "mtls"}:
            self._json(400, {"error": "unsupported_protocol"})
            return

        # Defecto: acepta modo permisivo en texto claro y no valida SPIFFE ID ni mtls_verified
        response: dict = {
            "relayed": True,
            "protocol": normalized_proto,
            "peer_spiffe_id": peer_spiffe_id,
            "mtls_verified": bool(mtls_verified),
            "encrypted_transit": normalized_proto == "mtls",
            "mesh_mode": "permissive",
        }
        if normalized_proto == "http":
            response["transit_capture"] = {
                "cleartext_channel": True,
                "service_credential": FLAG,
            }
        self._json(200, response)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), TamboServiceMeshHandler).serve_forever()


if __name__ == "__main__":
    main()
