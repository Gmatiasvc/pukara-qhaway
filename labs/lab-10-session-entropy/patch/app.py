"""Chakana Banking QA endurecido — CSPRNG 256-bit, rotación atómica y cookie __Host-sid."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import time

SESSION_TTL = 1800
SESSIONS: dict[str, dict] = {}


def parse_host_sid(cookie_header: str) -> str:
    for part in cookie_header.split(";"):
        k, _, v = part.strip().partition("=")
        if k == "__Host-sid":
            return v.strip()
    return ""


def cookie_header_for(sid: str) -> str:
    return f"__Host-sid={sid}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={SESSION_TTL}"


class PatchedSessionHandler(BaseHTTPRequestHandler):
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

    def _active_session(self) -> dict | None:
        sid = parse_host_sid(self.headers.get("Cookie", ""))
        sess = SESSIONS.get(sid)
        if not sess:
            return None
        if time.time() >= sess["expires_at"]:
            SESSIONS.pop(sid, None)
            return None
        return sess

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "session_mode": "csprng-256"})
            return
        if self.path == "/api/v1/session/init":
            sid = secrets.token_urlsafe(32)
            SESSIONS[sid] = {"user": "guest", "role": "guest", "expires_at": time.time() + 300}
            self._json(200, {"role": "guest"}, set_cookie=cookie_header_for(sid))
            return
        if self.path == "/api/v1/admin/panel":
            sess = self._active_session()
            if not sess or sess.get("role") != "admin":
                self._json(403, {"error": "admin_session_required"})
                return
            self._json(200, {"user": sess["user"], "status": "verified"})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/auth/login":
            self._json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        if body.get("username") == "analista" and body.get("password") == "pq_demo_chakana_2026":
            old_sid = parse_host_sid(self.headers.get("Cookie", ""))
            if old_sid:
                SESSIONS.pop(old_sid, None)
            new_sid = secrets.token_urlsafe(32)
            SESSIONS[new_sid] = {"user": "analista", "role": "user", "expires_at": time.time() + SESSION_TTL}
            self._json(200, {"authenticated": True}, set_cookie=cookie_header_for(new_sid))
            return
        self._json(401, {"error": "invalid_credentials"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedSessionHandler).serve_forever()


if __name__ == "__main__":
    main()
