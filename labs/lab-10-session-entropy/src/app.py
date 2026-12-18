"""Chakana Banking QA — escenario vulnerable de sesiones secuenciales y fijación."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_10_predictable_sequential_sid}")

SESSIONS: dict[str, dict] = {
    "SID-0001001": {"user": "chakana_admin", "role": "admin"},
}
NEXT_SEQ = 1002


def issue_sequential_sid() -> str:
    global NEXT_SEQ
    sid = f"SID-{NEXT_SEQ:07d}"
    NEXT_SEQ += 1
    return sid


def parse_sid_cookie(cookie_header: str) -> str:
    for part in cookie_header.split(";"):
        k, _, v = part.strip().partition("=")
        if k == "session_id":
            return v.strip()
    return ""


class SessionHandler(BaseHTTPRequestHandler):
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

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "session_mode": "sequential-prng"})
            return
        if self.path == "/":
            self._json(200, {"service": "chakana-session-mgr", "endpoints": ["/api/v1/session/init", "/api/v1/auth/login", "/api/v1/admin/panel"]})
            return
        if self.path == "/api/v1/session/init":
            sid = issue_sequential_sid()
            SESSIONS[sid] = {"user": "guest", "role": "guest"}
            self._json(200, {"session_id": sid, "role": "guest"}, set_cookie=f"session_id={sid}; Path=/")
            return
        if self.path == "/api/v1/admin/panel":
            sid = parse_sid_cookie(self.headers.get("Cookie", ""))
            sess = SESSIONS.get(sid)
            if not sess or sess.get("role") != "admin":
                self._json(403, {"error": "admin_session_required"})
                return
            self._json(200, {"user": sess["user"], "flag": FLAG})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/auth/login":
            self._json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        if body.get("username") == "analista" and body.get("password") == "pq_demo_chakana_2026":
            # Defecto: reutiliza cookie session_id suministrada por el cliente sin rotar
            existing_sid = parse_sid_cookie(self.headers.get("Cookie", ""))
            sid = existing_sid or issue_sequential_sid()
            SESSIONS[sid] = {"user": "analista", "role": "user"}
            self._json(200, {"authenticated": True, "session_id": sid}, set_cookie=f"session_id={sid}; Path=/")
            return
        self._json(401, {"error": "invalid_credentials"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), SessionHandler).serve_forever()


if __name__ == "__main__":
    main()
