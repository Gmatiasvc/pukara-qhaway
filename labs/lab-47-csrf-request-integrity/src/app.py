"""Inti Settings — escenario vulnerable a CSRF por cookie sin SameSite ni validación Origin/token."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import threading

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_47_csrf_request_integrity}")
AUDIT_ENABLED = os.environ.get("INTI_AUDIT_ENABLED", "true").lower() == "true"

SESSIONS: dict[str, dict] = {}
SESSIONS_LOCK = threading.Lock()


def parse_session_cookie(cookie_header: str) -> str:
    for part in cookie_header.split(";"):
        name, _, val = part.strip().partition("=")
        if name == "inti_session":
            return val.strip()
    return ""


class IntiSettingsHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict, set_cookie: str | None = None) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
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

    def _current_session(self) -> dict | None:
        sid = parse_session_cookie(self.headers.get("Cookie", ""))
        if not sid:
            return None
        with SESSIONS_LOCK:
            sess = SESSIONS.get(sid)
            return dict(sess) if sess is not None else None

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "inti-settings", "csrf_mode": "cookie-only-no-samesite"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "inti-settings",
                    "csrf_mode": "cookie-only-no-samesite",
                    "endpoints": [
                        "/health",
                        "/api/v1/auth/session",
                        "/api/v1/settings/email",
                        "/api/v1/settings/export",
                    ],
                },
            )
            return
        if self.path == "/api/v1/settings/export":
            sess = self._current_session()
            if sess is None:
                self._json(401, {"error": "session_required"})
                return
            payload = {
                "user": sess["user"],
                "email": sess["email"],
                "audit_enabled": sess["audit_enabled"],
                "csrf_protected": False,
            }
            if sess["audit_enabled"]:
                payload["flag"] = FLAG
            self._json(200, payload)
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/api/v1/auth/session":
            body = self._read_json() or {}
            user = str(body.get("user", "analista"))[:64] or "analista"
            sid = secrets.token_urlsafe(16)
            with SESSIONS_LOCK:
                SESSIONS[sid] = {
                    "user": user,
                    "email": f"{user}@inti.local",
                    "audit_enabled": AUDIT_ENABLED,
                }
            # Defecto: emite cookie de sesión sin SameSite ni HttpOnly
            self._json(
                200,
                {"authenticated": True, "user": user, "email": f"{user}@inti.local"},
                set_cookie=f"inti_session={sid}; Path=/",
            )
            return

        if self.path == "/api/v1/settings/email":
            sid = parse_session_cookie(self.headers.get("Cookie", ""))
            with SESSIONS_LOCK:
                sess = SESSIONS.get(sid)
                if sess is None:
                    self._json(401, {"error": "session_required"})
                    return
                body = self._read_json()
                if body is None or not isinstance(body.get("email"), str) or "@" not in body["email"]:
                    self._json(400, {"error": "invalid_email"})
                    return
                # Defecto: acepta mutación de estado sin validar Origin, Sec-Fetch-Site ni X-CSRF-Token
                new_email = body["email"].strip()[:128]
                sess["email"] = new_email
                updated = dict(sess)
            self._json(
                200,
                {
                    "status": "updated",
                    "email": updated["email"],
                    "csrf_checked": False,
                },
            )
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), IntiSettingsHandler).serve_forever()


if __name__ == "__main__":
    main()
