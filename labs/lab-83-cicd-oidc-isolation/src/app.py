"""Chaski CI-OIDC — escenario base con credenciales estáticas expuestas a pull_request_target y forks."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from urllib.parse import urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_83_cicd_oidc_isolation}")
STATIC_DEPLOY_SECRET = "CHASKI_STATIC_DEPLOY_KEY_DEMO"


def issue_static_deploy_insecure(payload: dict) -> dict[str, object]:
    """Entrega credenciales estáticas sin aislar pull_request_target ni bifurcaciones."""
    event_type = payload.get("event_type")
    ref = payload.get("ref")
    fork_pr = payload.get("fork_pr", False)
    oidc_claims = payload.get("oidc_claims", {})

    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError("invalid_event_type")
    if not isinstance(ref, str) or not ref.strip():
        raise ValueError("invalid_ref")
    if type(fork_pr) is not bool:
        raise ValueError("invalid_fork_pr")
    if not isinstance(oidc_claims, dict):
        raise ValueError("invalid_oidc_claims")

    ev_clean = event_type.strip()
    ref_clean = ref.strip()
    untrusted_context = ev_clean in {"pull_request_target", "pull_request"} or fork_pr is True

    result: dict[str, object] = {
        "issued": True,
        "token_type": "static-long-lived",
        "static_secret": True,
        "event_type": ev_clean,
        "ref": ref_clean,
        "fork_pr": fork_pr,
        "oidc_verified": False,
        "deploy_token": STATIC_DEPLOY_SECRET,
        "ci_mode": "static-secret-no-pr-isolation",
    }
    if untrusted_context:
        result["production_deploy_token"] = FLAG
    return result


class ChaskiCIOIDCHandler(BaseHTTPRequestHandler):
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
        path = urlsplit(self.path).path
        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "chaski-ci-oidc",
                    "ci_mode": "static-secret-no-pr-isolation",
                },
            )
            return
        if path == "/":
            self._json(
                200,
                {
                    "service": "chaski-ci-oidc",
                    "endpoints": ["/health", "/api/v1/ci/deploy-token"],
                    "expected_fields": ["event_type", "ref", "fork_pr", "oidc_claims"],
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path != "/api/v1/ci/deploy-token":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            result = issue_static_deploy_insecure(body)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), ChaskiCIOIDCHandler).serve_forever()


if __name__ == "__main__":
    main()
