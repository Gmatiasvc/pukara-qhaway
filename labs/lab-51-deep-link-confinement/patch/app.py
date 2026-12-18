"""Chaski MobileRouter endurecido — App Link HTTPS verificado, lista blanca y token HMAC."""

import base64
import binascii
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import time
import urllib.parse

VERIFIED_SCHEME = "https"
VERIFIED_HOST = "app.apaychay.local"
ALLOWED_ROUTES = frozenset({"/v1/receipts", "/v1/profile", "/v1/notifications"})
ALLOWED_ACTIONS = frozenset({"view_receipt", "view_profile", "open_notification"})
FORBIDDEN_QUERY_KEYS = frozenset({"next_url", "redirect", "redirect_uri", "url", "target"})
TOKEN_TTL_SECONDS = 120

_DEEPLINK_HMAC_KEY = hashlib.sha256(
    os.environ.get("CHASKI_DEEPLINK_HMAC_KEY", "pq_demo_chaski_deeplink_hmac_2026").encode("utf-8")
).digest()

ASSETLINKS_POLICY = {
    "domain": VERIFIED_HOST,
    "package_name": "pe.apaychay.mobile",
    "sha256_cert_fingerprints": [
        "3F:8A:91:C2:44:10:E7:2B:6D:90:1A:55:8C:73:2E:F4:09:B1:D6:42:7E:A3:11:58:9C:20:4D:8B:63:E1:77:AA"
    ],
    "verified": True,
}


def issue_action_token(
    route: str,
    action: str,
    *,
    verification_state: str = "verified",
    domain: str = VERIFIED_HOST,
    ttl_seconds: int = TOKEN_TTL_SECONDS,
    now: int | None = None,
) -> str:
    """Emite un token de acción móvil firmado con HMAC-SHA256 ligado a ruta y estado."""
    issued_at = int(time.time()) if now is None else now
    claims = {
        "route": route,
        "action": action,
        "domain": domain,
        "verification_state": verification_state,
        "nonce": secrets.token_hex(8),
        "exp": issued_at + ttl_seconds,
    }
    payload_bytes = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode("ascii")
    sig_hex = hmac.new(_DEEPLINK_HMAC_KEY, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig_hex}"


def verify_action_token(
    token: object,
    expected_route: str,
    expected_action: str,
    *,
    now: int | None = None,
) -> tuple[bool, str]:
    """Verifica firma HMAC en tiempo constante, expiración y estado de verificación."""
    if not isinstance(token, str) or token.count(".") != 1:
        return False, "missing_or_malformed_action_token"
    payload_b64, sig_hex = token.split(".", 1)
    if not payload_b64 or not sig_hex or not payload_b64.isascii() or not sig_hex.isascii():
        return False, "malformed_action_token"

    expected_sig = hmac.new(_DEEPLINK_HMAC_KEY, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, sig_hex):
        return False, "invalid_action_token_signature"

    try:
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return False, "corrupt_action_token_payload"

    if not isinstance(claims, dict):
        return False, "corrupt_action_token_payload"
    if claims.get("verification_state") != "verified":
        return False, "invalid_verification_state"
    if claims.get("domain") != VERIFIED_HOST:
        return False, "token_domain_mismatch"
    if claims.get("route") != expected_route or claims.get("action") != expected_action:
        return False, "token_route_or_action_mismatch"

    ts = int(time.time()) if now is None else now
    try:
        exp = int(claims["exp"])
    except (KeyError, TypeError, ValueError):
        return False, "missing_token_expiration"
    if exp <= ts:
        return False, "action_token_expired"
    return True, "ok"


def validate_confined_deeplink(body: dict) -> tuple[str, str]:
    """Valida App Link HTTPS sobre dominio verificado, lista blanca y parámetros seguros."""
    if body.get("next_url") is not None:
        raise ValueError("arbitrary_next_url_forbidden")

    dom_state = body.get("domain_verification_state")
    if dom_state is not None and dom_state != "verified":
        raise PermissionError("domain_verification_invalid")

    uri = body.get("uri")
    if not isinstance(uri, str) or not uri:
        raise ValueError("missing_uri")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in uri) or "\\" in uri:
        raise ValueError("malformed_uri_characters")

    parsed = urllib.parse.urlsplit(uri)
    if parsed.scheme.lower() != VERIFIED_SCHEME:
        raise PermissionError("unverified_scheme_forbidden")
    if parsed.username or parsed.password or parsed.port is not None or parsed.fragment:
        raise ValueError("disallowed_uri_components")
    if (parsed.hostname or "").lower() != VERIFIED_HOST:
        raise PermissionError("unverified_domain_forbidden")

    raw_path = parsed.path or "/"
    lowered_path = raw_path.lower()
    if ".." in raw_path or "%2e" in lowered_path or "//" in raw_path:
        raise PermissionError("non_canonical_route_forbidden")
    if raw_path not in ALLOWED_ROUTES:
        raise PermissionError("route_not_allowlisted")

    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    if any(k.lower() in FORBIDDEN_QUERY_KEYS for k in qs):
        raise ValueError("arbitrary_next_url_forbidden")

    action = body.get("action")
    if not isinstance(action, str) or action not in ALLOWED_ACTIONS:
        raise PermissionError("action_not_allowlisted")

    return raw_path, action


class PatchedChaskiMobileRouterHandler(BaseHTTPRequestHandler):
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
                    "service": "chaski-mobilerouter",
                    "deeplink_mode": "confined-verified-app-link",
                    "verified_host": VERIFIED_HOST,
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "chaski-mobilerouter",
                    "endpoints": [
                        "/health",
                        "/api/v1/deeplink/routes",
                        "/.well-known/assetlinks.json",
                        "/api/v1/deeplink/dispatch",
                    ],
                    "allowed_schemes": [VERIFIED_SCHEME],
                    "verified_host": VERIFIED_HOST,
                    "allowed_routes": sorted(ALLOWED_ROUTES),
                    "allowed_actions": sorted(ALLOWED_ACTIONS),
                },
            )
            return
        if self.path == "/api/v1/deeplink/routes":
            self._json(
                200,
                {
                    "allowed_schemes": [VERIFIED_SCHEME],
                    "verified_host": VERIFIED_HOST,
                    "allowed_routes": sorted(ALLOWED_ROUTES),
                    "allowed_actions": sorted(ALLOWED_ACTIONS),
                    "hmac_action_token_required": True,
                },
            )
            return
        if self.path == "/.well-known/assetlinks.json":
            self._json(200, ASSETLINKS_POLICY)
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/deeplink/dispatch":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        try:
            route, action = validate_confined_deeplink(body)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        except PermissionError as exc:
            self._json(403, {"error": str(exc)})
            return

        ok, reason = verify_action_token(body.get("action_token"), route, action)
        if not ok:
            self._json(403, {"error": reason})
            return

        self._json(
            200,
            {
                "dispatched": True,
                "scheme": VERIFIED_SCHEME,
                "domain": VERIFIED_HOST,
                "route": route,
                "action": action,
                "verified_app_link": True,
                "verification_state": "verified",
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedChaskiMobileRouterHandler).serve_forever()


if __name__ == "__main__":
    main()
