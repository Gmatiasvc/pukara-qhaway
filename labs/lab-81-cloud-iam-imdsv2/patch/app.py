"""Phuyu MetadataIAM endurecido — IMDSv2 con token HMAC acotado, bloqueo proxy y mínimo privilegio."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import secrets
import time
from urllib.parse import urlsplit

IMDS_HMAC_KEY = os.environ.get("PHUYU_IMDS_KEY", "pq_phuyu_imds_v2_hmac_key_2026").encode("utf-8")
MIN_TTL_SECONDS = 1
MAX_TTL_SECONDS = 21600
TTL_RE = re.compile(r"^[0-9]{1,6}$")
LEAST_PRIVILEGE_ROLE = "phuyu-worker-readonly-role"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "s3:GetObject",
                "logs:PutLogEvents",
            ],
            "Resource": [
                "arn:phuyu:s3:::phuyu-app-artifacts-ro/releases/manifest.json",
                "arn:phuyu:logs:sa-east-1:1001:log-group:/phuyu/worker",
            ],
        }
    ],
}


class ImdsPolicyError(PermissionError):
    """Error de política de red/proxy en IMDSv2."""


class ImdsAuthError(ValueError):
    """Error de autenticación o expiración de token IMDSv2."""


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


def parse_ttl_header(raw_ttl: str | None) -> int:
    """Valida que X-aws-ec2-metadata-token-ttl-seconds esté en 1..21600."""
    if raw_ttl is None or not raw_ttl.strip():
        raise ValueError("missing_ttl_header")
    cleaned = raw_ttl.strip()
    if not TTL_RE.fullmatch(cleaned):
        raise ValueError("invalid_token_ttl")
    ttl = int(cleaned)
    if not (MIN_TTL_SECONDS <= ttl <= MAX_TTL_SECONDS):
        raise ValueError("invalid_token_ttl")
    return ttl


def issue_imds_token(
    ttl_seconds: int,
    role: str = LEAST_PRIVILEGE_ROLE,
    now: int | None = None,
) -> tuple[str, int]:
    """Emite un token temporal firmado con HMAC-SHA256 para sesiones IMDSv2."""
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
        raise ValueError("invalid_token_ttl")
    if not (MIN_TTL_SECONDS <= ttl_seconds <= MAX_TTL_SECONDS):
        raise ValueError("invalid_token_ttl")

    issued_at = int(time.time()) if now is None else now
    expires_at = issued_at + ttl_seconds
    claims = {
        "ver": "imds-v2",
        "role": role,
        "iat": issued_at,
        "exp": expires_at,
        "ttl": ttl_seconds,
        "jti": secrets.token_hex(8),
    }
    encoded_claims = _b64u_encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(IMDS_HMAC_KEY, encoded_claims.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{encoded_claims}.{sig}", expires_at


def verify_imds_token(token: str | None, now: int | None = None) -> dict[str, object]:
    """Verifica firma HMAC y vigencia temporal del token IMDSv2."""
    if not isinstance(token, str) or not token.strip():
        raise ImdsAuthError("metadata_token_required")
    parts = token.strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ImdsAuthError("invalid_metadata_token")

    encoded_claims, sig = parts
    expected_sig = hmac.new(IMDS_HMAC_KEY, encoded_claims.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, sig):
        raise ImdsAuthError("invalid_metadata_token")

    try:
        claims = json.loads(_b64u_decode(encoded_claims).decode("utf-8"))
    except Exception as exc:
        raise ImdsAuthError("invalid_metadata_token") from exc

    if not isinstance(claims, dict) or claims.get("ver") != "imds-v2":
        raise ImdsAuthError("invalid_metadata_token")

    iat = claims.get("iat")
    exp = claims.get("exp")
    ttl = claims.get("ttl")
    role = claims.get("role")
    if (
        isinstance(iat, bool)
        or isinstance(exp, bool)
        or isinstance(ttl, bool)
        or not isinstance(iat, int)
        or not isinstance(exp, int)
        or not isinstance(ttl, int)
        or not isinstance(role, str)
    ):
        raise ImdsAuthError("invalid_metadata_token")
    if not (MIN_TTL_SECONDS <= ttl <= MAX_TTL_SECONDS) or (exp - iat) != ttl:
        raise ImdsAuthError("invalid_metadata_token")

    current = int(time.time()) if now is None else now
    if iat > current + 5:
        raise ImdsAuthError("invalid_metadata_token")
    if current > exp:
        raise ImdsAuthError("expired_metadata_token")
    return claims


def build_least_privilege_credentials(claims: dict[str, object]) -> dict[str, object]:
    """Retorna credenciales temporales de mínimo privilegio sin comodines."""
    return {
        "service": "phuyu-metadata-iam",
        "imds_version": "v2",
        "role": claims["role"],
        "access_key_id": "ASIA_PQ_SCOPED_WORKER_81",
        "token_expires_at": claims["exp"],
        "policy": LEAST_PRIVILEGE_POLICY,
    }


class PatchedPhuyuMetadataIAMHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _reject_proxy_hop(self) -> bool:
        if self.headers.get("X-Forwarded-For") is not None or self.headers.get("Forwarded") is not None:
            self._json(403, {"error": "proxy_hop_forbidden"})
            return True
        return False

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "phuyu-metadata-iam",
                    "imds_mode": "imdsv2-strict-least-privilege",
                },
            )
            return
        if path == "/":
            self._json(
                200,
                {
                    "service": "phuyu-metadata-iam",
                    "imds_version": "v2",
                    "endpoints": [
                        "/health",
                        "/latest/api/token",
                        "/latest/meta-data/iam/credentials",
                    ],
                    "policy": {
                        "require_imdsv2_token": True,
                        "ttl_range_seconds": [MIN_TTL_SECONDS, MAX_TTL_SECONDS],
                        "block_x_forwarded_for": True,
                        "wildcard_actions_forbidden": True,
                    },
                },
            )
            return
        if path == "/latest/api/token":
            self._json(405, {"error": "method_not_allowed"})
            return
        if path == "/latest/meta-data/iam/credentials":
            if self._reject_proxy_hop():
                return
            token = self.headers.get("X-aws-ec2-metadata-token")
            try:
                claims = verify_imds_token(token)
            except ImdsAuthError as exc:
                self._json(401, {"error": str(exc)})
                return
            self._json(200, build_least_privilege_credentials(claims))
            return
        self._json(404, {"error": "not_found"})

    def do_PUT(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path != "/latest/api/token":
            self._json(404, {"error": "not_found"})
            return
        if self._reject_proxy_hop():
            return
        try:
            ttl = parse_ttl_header(self.headers.get("X-aws-ec2-metadata-token-ttl-seconds"))
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        token, expires_at = issue_imds_token(ttl_seconds=ttl)
        self._json(
            200,
            {
                "imds_version": "v2",
                "token": token,
                "ttl_seconds": ttl,
                "expires_at": expires_at,
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedPhuyuMetadataIAMHandler).serve_forever()


if __name__ == "__main__":
    main()
