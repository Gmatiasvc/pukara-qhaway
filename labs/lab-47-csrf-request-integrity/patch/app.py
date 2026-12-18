"""Inti Settings endurecido — SameSite=Lax; HttpOnly, validación Origin y token CSRF vía hmac.compare_digest."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import threading

ALLOWED_ORIGIN = "https://app.inti.local"
SERVER_CSRF_KEY = secrets.token_bytes(32)

SESSIONS: dict[str, dict] = {}
SESSIONS_LOCK = threading.Lock()


def issue_csrf_token(sid: str) -> str:
    """Deriva un token CSRF vinculado criptográficamente al identificador de sesión."""
    return hmac.new(SERVER_CSRF_KEY, sid.encode("utf-8"), hashlib.sha256).hexdigest()


def parse_session_cookie(cookie_header: str) -> str:
    for part in cookie_header.split(";"):
        name, _, val = part.strip().partition("=")
        if name == "inti_session":
            return val.strip()
    return ""


class PatchedIntiSettingsHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict, set_cookie: str | None = None) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(raw)))
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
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

    def _get_session(self) -> tuple[str, dict | None]:
        sid = parse_session_cookie(self.headers.get("Cookie", ""))
        if not sid:
            return "", None
        with SESSIONS_LOCK:
            sess = SESSIONS.get(sid)
            return sid, dict(sess) if sess is not None else None

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "inti-settings", "csrf_mode": "samesite-origin-and-hmac-token"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "inti-settings",
                    "csrf_mode": "samesite-origin-and-hmac-token",
                    "allowed_origin": ALLOWED_ORIGIN,
                    "endpoints": [
                        "/health",
                        "/api/v1/auth/session",
                        "/api/v1/settings/email",
                        "/api/v1/settings/export",
                    ],
                },
            )
            return
        if self.path == "/api/v1/auth/session":
            _, sess = self._get_session()
            if sess is None:
                self._json(401, {"error": "session_required"})
                return
            self._json(
                200,
                {
                    "user": sess["user"],
                    "email": sess["email"],
                    "csrf_token": sess["csrf_token"],
                },
            )
            return
        if self.path == "/api/v1/settings/export":
            _, sess = self._get_session()
            if sess is None:
                self._json(401, {"error": "session_required"})
                return
            self._json(
                200,
                {
                    "user": sess["user"],
                    "email": sess["email"],
                    "csrf_protected": True,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/api/v1/auth/session":
            body = self._read_json() or {}
            user = str(body.get("user", "analista"))[:64] or "analista"
            sid = secrets.token_urlsafe(16)
            csrf_token = issue_csrf_token(sid)
            with SESSIONS_LOCK:
                SESSIONS[sid] = {
                    "user": user,
                    "email": f"{user}@inti.local",
                    "csrf_token": csrf_token,
                }
            self._json(
                200,
                {
                    "authenticated": True,
                    "user": user,
                    "email": f"{user}@inti.local",
                    "csrf_token": csrf_token,
                },
                set_cookie=f"inti_session={sid}; Path=/; SameSite=Lax; HttpOnly",
            )
            return

        if self.path == "/api/v1/settings/email":
            sid, sess = self._get_session()
            if sess is None:
                self._json(401, {"error": "session_required"})
                return

            origin = self.headers.get("Origin", "")
            if origin != ALLOWED_ORIGIN:
                self._json(403, {"error": "origin_forbidden"})
                return

            sec_fetch_site = self.headers.get("Sec-Fetch-Site")
            if sec_fetch_site is not None and sec_fetch_site.lower() not in {"same-origin", "same-site"}:
                self._json(403, {"error": "cross_site_fetch_forbidden"})
                return

            provided_token = self.headers.get("X-CSRF-Token", "")
            if not provided_token or not hmac.compare_digest(provided_token, sess["csrf_token"]):
                self._json(403, {"error": "invalid_csrf_token"})
                return

            body = self._read_json()
            if body is None or not isinstance(body.get("email"), str) or "@" not in body["email"]:
                self._json(400, {"error": "invalid_email"})
                return

            new_email = body["email"].strip()[:128]
            with SESSIONS_LOCK:
                if sid in SESSIONS:
                    SESSIONS[sid]["email"] = new_email
            self._json(
                200,
                {
                    "status": "updated",
                    "email": new_email,
                    "csrf_verified": True,
                },
            )
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedIntiSettingsHandler).serve_forever()


if __name__ == "__main__":
    main()
