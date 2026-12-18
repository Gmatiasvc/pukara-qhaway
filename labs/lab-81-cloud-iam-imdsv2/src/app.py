"""Phuyu MetadataIAM — escenario base IMDSv1 sin token de sesión y con comodines IAM."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from urllib.parse import urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_81_cloud_iam_imdsv2}")

ADMIN_WILDCARD_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": "*",
            "Resource": "*",
        }
    ],
}


def get_imdsv1_credentials() -> dict[str, object]:
    """Retorna credenciales administrativas sin exigir sesión IMDSv2."""
    return {
        "service": "phuyu-metadata-iam",
        "imds_version": "v1",
        "token_required": False,
        "role": "phuyu-instance-admin-role",
        "access_key_id": "AKIA_PQ_DEMO_ADMIN_81",
        "secret_access_key": "pq_demo_static_secret_81",
        "session_token": FLAG,
        "policy": ADMIN_WILDCARD_POLICY,
    }


class PhuyuMetadataIAMHandler(BaseHTTPRequestHandler):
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
        path = urlsplit(self.path).path
        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "phuyu-metadata-iam",
                    "imds_mode": "imdsv1-unauthenticated-wildcard",
                },
            )
            return
        if path == "/":
            self._json(
                200,
                {
                    "service": "phuyu-metadata-iam",
                    "imds_version": "v1",
                    "endpoints": [
                        "/health",
                        "/latest/api/token",
                        "/latest/meta-data/iam/credentials",
                    ],
                },
            )
            return
        if path == "/latest/meta-data/iam/credentials":
            self._json(200, get_imdsv1_credentials())
            return
        if path == "/latest/api/token":
            self._json(405, {"error": "method_not_allowed"})
            return
        self._json(404, {"error": "not_found"})

    def do_PUT(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/latest/api/token":
            self._json(404, {"error": "imdsv2_not_enabled"})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PhuyuMetadataIAMHandler).serve_forever()


if __name__ == "__main__":
    main()
