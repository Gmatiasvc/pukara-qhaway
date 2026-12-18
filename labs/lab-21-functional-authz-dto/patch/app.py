"""Chaski Workspace endurecido — DTO filtrado por lista blanca y verificación RBAC estricta."""

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import sqlite3
import threading

DB_LOCK = threading.Lock()
DB = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
DB.row_factory = sqlite3.Row

SESSIONS: dict[str, str] = {}
EDITABLE_PROFILE_FIELDS = frozenset({"display_name", "locale"})


def init_db(conn: sqlite3.Connection) -> None:
    with DB_LOCK:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password TEXT NOT NULL,
                display_name TEXT NOT NULL,
                locale TEXT NOT NULL,
                role TEXT NOT NULL
            )
            """
        )
        conn.execute("DELETE FROM users")
        rows = [
            ("colaborador", "pq_demo_21_chaski_member", "Ana Quispe", "es-PE", "member"),
            ("admin_chaski", "pq_demo_21_chaski_admin_priv", "Admin Chaski", "es-PE", "admin"),
        ]
        conn.executemany("INSERT INTO users VALUES (?, ?, ?, ?, ?)", rows)


init_db(DB)


def filter_profile_patch_dto(payload: dict) -> dict[str, str]:
    """Valida y proyecta estrictamente el DTO editable (display_name, locale)."""
    extra = sorted(set(payload.keys()) - EDITABLE_PROFILE_FIELDS)
    if extra:
        raise ValueError(f"disallowed_dto_fields:{','.join(extra)}")
    dto: dict[str, str] = {}
    for field in EDITABLE_PROFILE_FIELDS:
        if field in payload:
            val = payload[field]
            if not isinstance(val, str) or not val.strip() or len(val.strip()) > 80:
                raise ValueError(f"invalid_field_value:{field}")
            dto[field] = val.strip()
    if not dto:
        raise ValueError("empty_profile_dto")
    return dto


class PatchedWorkspaceHandler(BaseHTTPRequestHandler):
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

    def _current_user(self) -> dict | None:
        token = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        username = SESSIONS.get(token)
        if not username:
            return None
        with DB_LOCK:
            row = DB.execute(
                "SELECT username, display_name, locale, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        return dict(row) if row else None

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "authz_mode": "strict-dto-and-rbac"})
            return

        if self.path == "/":
            self._json(
                200,
                {
                    "service": "chaski-workspace",
                    "endpoints": ["/api/v1/auth/login", "/api/v1/profile", "/api/v1/admin/audit-export"],
                },
            )
            return

        user = self._current_user()
        if self.path == "/api/v1/profile":
            if not user:
                self._json(401, {"error": "authentication_required"})
                return
            self._json(200, {"profile": user})
            return

        if self.path == "/api/v1/admin/audit-export":
            if not user:
                self._json(401, {"error": "authentication_required"})
                return
            if user["role"] != "admin":
                self._json(403, {"error": "admin_role_required"})
                return
            self._json(
                200,
                {
                    "exported_by": user["username"],
                    "effective_role": user["role"],
                    "audit_bundle": "chaski-2026-q4",
                    "status": "rbac-verified",
                },
            )
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/auth/login":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        username = str(body.get("username", ""))
        password = str(body.get("password", ""))
        with DB_LOCK:
            row = DB.execute(
                "SELECT username, password, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if not row or not hmac.compare_digest(password.encode("utf-8"), row["password"].encode("utf-8")):
            self._json(401, {"error": "invalid_credentials"})
            return
        token = secrets.token_urlsafe(32)
        SESSIONS[token] = row["username"]
        self._json(200, {"token": token, "username": row["username"], "role": row["role"]})

    def do_PATCH(self) -> None:  # noqa: N802
        if self.path != "/api/v1/profile":
            self._json(404, {"error": "not_found"})
            return
        user = self._current_user()
        if not user:
            self._json(401, {"error": "authentication_required"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            dto = filter_profile_patch_dto(body)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return

        with DB_LOCK:
            DB.execute(
                "UPDATE users "
                "SET display_name = COALESCE(?, display_name), locale = COALESCE(?, locale) "
                "WHERE username = ?",
                (dto.get("display_name"), dto.get("locale"), user["username"]),
            )
            updated = DB.execute(
                "SELECT username, display_name, locale, role FROM users WHERE username = ?",
                (user["username"],),
            ).fetchone()
        self._json(200, {"profile": dict(updated)})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedWorkspaceHandler).serve_forever()


if __name__ == "__main__":
    main()
