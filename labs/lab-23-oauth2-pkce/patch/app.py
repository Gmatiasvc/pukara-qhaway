"""Inti SSO endurecido — allowlist exacta de redirect_uri, state obligatorio y PKCE S256."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import secrets
import threading
import time
import urllib.parse

STATE_LOCK = threading.Lock()
ALLOWED_REDIRECT_URIS = frozenset({"http://app.inti.local/callback"})
CLIENTS = {
    "inti-portal": {
        "allowed_redirect_uris": ALLOWED_REDIRECT_URIS,
        "subject": "analista@inti.local",
    }
}
AUTH_CODES: dict[str, dict] = {}
ACCESS_TOKENS: dict[str, dict] = {}
PKCE_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
CODE_TTL_SECONDS = 120


def compute_s256_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def verify_pkce_s256(code_verifier: str, expected_challenge: str) -> bool:
    if not PKCE_B64URL_RE.fullmatch(code_verifier):
        return False
    candidate = compute_s256_challenge(code_verifier)
    return hmac.compare_digest(candidate, expected_challenge)


class PatchedIntiSsoHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_params(self) -> dict[str, str] | None:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else ""
            ctype = self.headers.get("Content-Type", "")
            if "application/x-www-form-urlencoded" in ctype:
                parsed = urllib.parse.parse_qs(raw, keep_blank_values=True)
                return {k: v[0] for k, v in parsed.items()}
            data = json.loads(raw or "{}")
            return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else None
        except (ValueError, json.JSONDecodeError):
            return None

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/health":
            self._json(200, {"status": "ok", "oauth_mode": "exact-redirect-state-pkce-s256"})
            return

        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "inti-sso",
                    "registered_client": "inti-portal",
                    "allowed_redirect_uris": sorted(ALLOWED_REDIRECT_URIS),
                    "pkce_methods": ["S256"],
                    "endpoints": ["/oauth/authorize", "/oauth/token", "/api/v1/userinfo"],
                },
            )
            return

        if parsed.path == "/oauth/authorize":
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            client_id = qs.get("client_id", [""])[0]
            redirect_uri = qs.get("redirect_uri", [""])[0]
            response_type = qs.get("response_type", [""])[0]
            state = qs.get("state", [""])[0]
            challenge = qs.get("code_challenge", [""])[0]
            method = qs.get("code_challenge_method", [""])[0]

            client = CLIENTS.get(client_id)
            if response_type != "code" or not client:
                self._json(400, {"error": "invalid_client_or_response_type"})
                return
            if redirect_uri not in client["allowed_redirect_uris"]:
                self._json(400, {"error": "invalid_redirect_uri"})
                return
            if len(state) < 8:
                self._json(400, {"error": "state_required"})
                return
            if method != "S256" or not PKCE_B64URL_RE.fullmatch(challenge):
                self._json(400, {"error": "pkce_s256_required"})
                return

            code = secrets.token_urlsafe(32)
            with STATE_LOCK:
                AUTH_CODES[code] = {
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_challenge": challenge,
                    "state": state,
                    "sub": client["subject"],
                    "expires_at": time.time() + CODE_TTL_SECONDS,
                }
            redirect_to = f"{redirect_uri}?code={code}&state={urllib.parse.quote(state, safe='')}"
            self._json(200, {"code": code, "state": state, "redirect_to": redirect_to})
            return

        if parsed.path == "/api/v1/userinfo":
            tok = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            with STATE_LOCK:
                session = ACCESS_TOKENS.get(tok)
            if not session:
                self._json(401, {"error": "invalid_or_missing_token"})
                return
            self._json(200, {"sub": session["sub"], "client_id": session["client_id"], "org": "Inti Corp", "status": "pkce-verified"})
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/oauth/token":
            self._json(404, {"error": "not_found"})
            return
        params = self._read_params()
        if params is None:
            self._json(400, {"error": "invalid_request"})
            return

        if params.get("grant_type") != "authorization_code":
            self._json(400, {"error": "unsupported_grant_type"})
            return

        code = params.get("code", "")
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        code_verifier = params.get("code_verifier", "")

        with STATE_LOCK:
            entry = AUTH_CODES.pop(code, None)

        if not entry or time.time() >= entry["expires_at"]:
            self._json(400, {"error": "invalid_or_expired_grant"})
            return
        if entry["client_id"] != client_id or entry["redirect_uri"] != redirect_uri:
            self._json(400, {"error": "redirect_uri_or_client_mismatch"})
            return
        if not verify_pkce_s256(code_verifier, entry["code_challenge"]):
            self._json(400, {"error": "pkce_verification_failed"})
            return

        token = secrets.token_urlsafe(32)
        with STATE_LOCK:
            ACCESS_TOKENS[token] = {"sub": entry["sub"], "client_id": entry["client_id"]}
        self._json(200, {"access_token": token, "token_type": "Bearer", "scope": "openid profile"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedIntiSsoHandler).serve_forever()


if __name__ == "__main__":
    main()
