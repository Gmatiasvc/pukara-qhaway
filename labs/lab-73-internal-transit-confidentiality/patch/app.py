"""Tambo ServiceMesh endurecido — mTLS estricto y lista blanca exacta de identidades SPIFFE."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re

TRUST_DOMAIN = "pukara.local"
SPIFFE_ID_RE = re.compile(r"^spiffe://pukara\.local(?:/[a-zA-Z0-9._-]+)+$")
ALLOWED_SPIFFE_IDS = frozenset(
    {
        "spiffe://pukara.local/ns/prod/sa/orders-api",
        "spiffe://pukara.local/ns/prod/sa/billing-worker",
    }
)


def verify_mesh_descriptor(body: dict) -> dict:
    """Valida modo estricto mTLS, peer verificado y coincidencia exacta de identidad SPIFFE."""
    required = ("protocol", "peer_spiffe_id", "mtls_verified")
    if any(key not in body for key in required):
        raise ValueError("missing_transport_descriptor_fields")

    protocol = body.get("protocol")
    peer_spiffe_id = body.get("peer_spiffe_id")
    mtls_verified = body.get("mtls_verified")

    if not isinstance(protocol, str) or protocol != "mtls":
        raise PermissionError("strict_mtls_required")
    if not isinstance(mtls_verified, bool) or mtls_verified is not True:
        raise PermissionError("mtls_peer_not_verified")
    if (
        not isinstance(peer_spiffe_id, str)
        or not SPIFFE_ID_RE.fullmatch(peer_spiffe_id)
        or peer_spiffe_id not in ALLOWED_SPIFFE_IDS
    ):
        raise PermissionError("unauthorized_spiffe_identity")

    return {
        "relayed": True,
        "protocol": "mtls",
        "peer_spiffe_id": peer_spiffe_id,
        "mtls_verified": True,
        "encrypted_transit": True,
        "mesh_mode": "strict-mtls-spiffe-allowlist",
    }


class PatchedTamboServiceMeshHandler(BaseHTTPRequestHandler):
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
                    "mesh_mode": "strict-mtls-spiffe-allowlist",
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
                    "allowed_spiffe_ids": sorted(ALLOWED_SPIFFE_IDS),
                    "mesh_policy": "strict-mtls",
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
        try:
            result = verify_mesh_descriptor(body)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        except PermissionError as exc:
            self._json(403, {"relayed": False, "error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedTamboServiceMeshHandler).serve_forever()


if __name__ == "__main__":
    main()
