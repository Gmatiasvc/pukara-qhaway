"""Chaski CI-OIDC endurecido — tokens OIDC efímeros firmados y aislamiento total de eventos PR/fork."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import time
from urllib.parse import urlsplit

OIDC_IDP_KEY = os.environ.get("CHASKI_OIDC_KEY", "pq_chaski_oidc_idp_key_2026").encode("utf-8")
STS_EPHEMERAL_KEY = os.environ.get("CHASKI_STS_KEY", "pq_chaski_sts_ephemeral_key_2026").encode("utf-8")

EXPECTED_ISSUER = "https://token.actions.pukara.local"
EXPECTED_AUDIENCE = "phuyu-deploy-sts"
EXPECTED_SUBJECT = "repo:pukara/core:ref:refs/heads/main"
EXPECTED_REF = "refs/heads/main"
MAX_OIDC_TTL_SECONDS = 300
PR_EVENTS = frozenset({"pull_request", "pull_request_target", "pull_request_review"})


class CiIsolationError(PermissionError):
    """Violación de aislamiento CI/CD o de verificación de reclamaciones OIDC."""


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


def issue_oidc_token(
    sub: str = EXPECTED_SUBJECT,
    event_type: str = "push",
    ref: str = EXPECTED_REF,
    fork_pr: bool = False,
    aud: str = EXPECTED_AUDIENCE,
    iss: str = EXPECTED_ISSUER,
    ttl_seconds: int = 120,
    now: int | None = None,
) -> str:
    """Emite un token OIDC efímero firmado con HS256 para pruebas deterministas."""
    issued_at = int(time.time()) if now is None else now
    header = _b64u_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    claims = {
        "iss": iss,
        "aud": aud,
        "sub": sub,
        "event_type": event_type,
        "ref": ref,
        "fork_pr": fork_pr,
        "iat": issued_at,
        "exp": issued_at + ttl_seconds,
        "jti": secrets.token_hex(8),
    }
    payload = _b64u_encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = _b64u_encode(hmac.new(OIDC_IDP_KEY, signing_input, hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def verify_oidc_token(token: str | None, now: int | None = None) -> dict[str, object]:
    """Verifica firma HS256, algoritmo, vigencia efímera y reclamaciones OIDC."""
    if not isinstance(token, str) or not token.strip():
        raise CiIsolationError("missing_signed_oidc_token")
    parts = token.strip().split(".")
    if len(parts) != 3 or any(not p for p in parts):
        raise CiIsolationError("invalid_oidc_token_format")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64u_decode(header_b64).decode("utf-8"))
    except Exception as exc:
        raise CiIsolationError("invalid_oidc_header") from exc

    if not isinstance(header, dict) or header.get("alg") != "HS256":
        raise CiIsolationError("unsupported_oidc_alg")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = _b64u_encode(hmac.new(OIDC_IDP_KEY, signing_input, hashlib.sha256).digest())
    if not hmac.compare_digest(expected_sig, sig_b64):
        raise CiIsolationError("invalid_oidc_signature")

    try:
        claims = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise CiIsolationError("invalid_oidc_payload") from exc

    if not isinstance(claims, dict):
        raise CiIsolationError("invalid_oidc_payload")

    iat = claims.get("iat")
    exp = claims.get("exp")
    if isinstance(iat, bool) or isinstance(exp, bool) or not isinstance(iat, int) or not isinstance(exp, int):
        raise CiIsolationError("invalid_oidc_timestamps")
    if exp <= iat or (exp - iat) > MAX_OIDC_TTL_SECONDS:
        raise CiIsolationError("oidc_token_not_ephemeral")

    current = int(time.time()) if now is None else now
    if iat > current + 5:
        raise CiIsolationError("invalid_oidc_timestamps")
    if current > exp:
        raise CiIsolationError("expired_oidc_token")

    if claims.get("iss") != EXPECTED_ISSUER:
        raise CiIsolationError("invalid_oidc_issuer")
    if claims.get("aud") != EXPECTED_AUDIENCE:
        raise CiIsolationError("invalid_oidc_audience")
    if claims.get("sub") != EXPECTED_SUBJECT:
        raise CiIsolationError("oidc_subject_mismatch")
    if claims.get("event_type") != "push" or claims.get("ref") != EXPECTED_REF or claims.get("fork_pr") is not False:
        raise CiIsolationError("oidc_context_claim_mismatch")

    return claims


def _mint_ephemeral_sts_token(sub: str, now: int | None = None) -> tuple[str, int]:
    issued_at = int(time.time()) if now is None else now
    expires_at = issued_at + MAX_OIDC_TTL_SECONDS
    body = {
        "sub": sub,
        "scope": "deploy:prod:core",
        "iat": issued_at,
        "exp": expires_at,
        "nonce": secrets.token_hex(8),
    }
    encoded = _b64u_encode(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(STS_EPHEMERAL_KEY, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return f"sts.{encoded}.{sig}", expires_at


def exchange_deploy_token_secure(payload: dict, auth_header: str | None = None) -> dict[str, object]:
    """Aísla PRs/forks y emite credenciales STS efímeras únicamente tras verificar OIDC firmado."""
    event_type = payload.get("event_type")
    ref = payload.get("ref")
    fork_pr = payload.get("fork_pr")
    oidc_claims = payload.get("oidc_claims")

    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError("invalid_event_type")
    if not isinstance(ref, str) or not ref.strip():
        raise ValueError("invalid_ref")
    if type(fork_pr) is not bool:
        raise ValueError("invalid_fork_pr")
    if oidc_claims is not None and not isinstance(oidc_claims, dict):
        raise ValueError("invalid_oidc_claims")

    ev_clean = event_type.strip()
    ref_clean = ref.strip()

    if ev_clean in PR_EVENTS:
        raise CiIsolationError("pr_event_isolated_no_secrets")
    if fork_pr is True:
        raise CiIsolationError("fork_pr_isolated_no_secrets")
    if ev_clean != "push":
        raise CiIsolationError("unsupported_event_for_deploy")
    if ref_clean != EXPECTED_REF:
        raise CiIsolationError("untrusted_ref_for_deploy")

    raw_token = payload.get("oidc_token")
    if raw_token is None and isinstance(auth_header, str) and auth_header.startswith("Bearer "):
        raw_token = auth_header[7:].strip()

    verified = verify_oidc_token(raw_token)

    if oidc_claims:
        for key in ("sub", "iss", "aud", "event_type", "ref", "fork_pr"):
            if key in oidc_claims and oidc_claims[key] != verified[key]:
                raise CiIsolationError("oidc_claims_mismatch")

    sts_token, expires_at = _mint_ephemeral_sts_token(str(verified["sub"]))
    return {
        "issued": True,
        "isolated": False,
        "secrets_access": "ephemeral-scoped",
        "token_type": "ephemeral-oidc-sts",
        "static_secret": False,
        "ttl_seconds": MAX_OIDC_TTL_SECONDS,
        "expires_at": expires_at,
        "oidc_sub": verified["sub"],
        "deploy_token": sts_token,
        "ci_mode": "ephemeral-oidc-pr-isolated",
    }


class PatchedChaskiCIOIDCHandler(BaseHTTPRequestHandler):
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
                    "ci_mode": "ephemeral-oidc-pr-isolated",
                },
            )
            return
        if path == "/":
            self._json(
                200,
                {
                    "service": "chaski-ci-oidc",
                    "endpoints": ["/health", "/api/v1/ci/deploy-token"],
                    "policy": {
                        "static_secrets_removed": True,
                        "required_event_type": "push",
                        "required_ref": EXPECTED_REF,
                        "required_oidc_sub": EXPECTED_SUBJECT,
                        "disallow_fork_pr": True,
                        "isolate_pr_events": sorted(PR_EVENTS),
                        "max_oidc_ttl_seconds": MAX_OIDC_TTL_SECONDS,
                    },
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
            result = exchange_deploy_token_secure(body, auth_header=self.headers.get("Authorization"))
        except CiIsolationError as exc:
            self._json(
                403,
                {
                    "issued": False,
                    "isolated": True,
                    "secrets_access": False,
                    "error": str(exc),
                },
            )
            return
        except ValueError as exc:
            self._json(400, {"issued": False, "error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedChaskiCIOIDCHandler).serve_forever()


if __name__ == "__main__":
    main()
