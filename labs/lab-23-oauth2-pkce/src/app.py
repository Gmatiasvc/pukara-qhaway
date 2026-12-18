"""Inti SSO — escenario vulnerable de OAuth 2.0 con redirect_uri por prefijo, sin state ni PKCE."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import threading
import urllib.parse

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_23_oauth2_pkce}")
STATE_LOCK = threading.Lock()
CLIENTS = {
    "inti-portal": {
        "redirect_prefix": "http://app.inti.local",
        "subject": "analista@inti.local",
    }
}
AUTH_CODES: dict[str, dict] = {}
ACCESS_TOKENS: dict[str, dict] = {}


class IntiSsoHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "oauth_mode": "lax-prefix-no-pkce"})
            return

        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "inti-sso",
                    "registered_client": "inti-portal",
                    "official_redirect_uri": "http://app.inti.local/callback",
                    "endpoints": ["/oauth/authorize", "/oauth/token", "/api/v1/userinfo"],
                },
            )
            return

        if parsed.path == "/oauth/authorize":
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            client_id = qs.get("client_id", [""])[0]
            redirect_uri = qs.get("redirect_uri", [""])[0]
            response_type = qs.get("response_type", ["code"])[0]
            state = qs.get("state", [""])[0]

            client = CLIENTS.get(client_id)
            if response_type != "code" or not client:
                self._json(400, {"error": "invalid_client_or_response_type"})
                return
            # Defecto 1: validación laxa por prefijo de redirect_uri
            if not redirect_uri.startswith(client["redirect_prefix"]):
                self._json(400, {"error": "invalid_redirect_uri"})
                return

            # Defecto 2: no exige state ni PKCE (code_challenge / S256)
            code = secrets.token_urlsafe(24)
            with STATE_LOCK:
                AUTH_CODES[code] = {"client_id": client_id, "redirect_uri": redirect_uri, "sub": client["subject"]}
            redirect_to = f"{redirect_uri}?code={code}" + (f"&state={state}" if state else "")
            self._json(200, {"code": code, "state": state or None, "redirect_to": redirect_to})
            return

        if parsed.path == "/api/v1/userinfo":
            tok = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            with STATE_LOCK:
                session = ACCESS_TOKENS.get(tok)
            if not session:
                self._json(401, {"error": "invalid_or_missing_token"})
                return
            self._json(200, {"sub": session["sub"], "client_id": session["client_id"], "org": "Inti Corp", "flag": FLAG})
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

        code = params.get("code", "")
        client_id = params.get("client_id", "")
        with STATE_LOCK:
            entry = AUTH_CODES.get(code)
        # Defecto 3: no valida code_verifier ni coincidencia exacta de redirect_uri
        if not entry or (client_id and entry["client_id"] != client_id):
            self._json(400, {"error": "invalid_grant"})
            return

        token = secrets.token_urlsafe(24)
        with STATE_LOCK:
            ACCESS_TOKENS[token] = {"sub": entry["sub"], "client_id": entry["client_id"]}
        self._json(200, {"access_token": token, "token_type": "Bearer", "scope": "openid profile"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), IntiSsoHandler).serve_forever()


if __name__ == "__main__":
    main()
