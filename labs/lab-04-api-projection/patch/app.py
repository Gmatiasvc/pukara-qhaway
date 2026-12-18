"""Chasqui Identity API endurecida — proyección SQL explícita, DTO estricto y OpenAPI apagado en prod."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import sqlite3

APP_ENV = os.environ.get("APP_ENV", "production")
PUBLIC_FIELDS = ("id", "username", "display_name")
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.row_factory = sqlite3.Row


def init_db(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            display_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            mfa_secret TEXT NOT NULL,
            role_flags TEXT NOT NULL,
            internal_notes TEXT NOT NULL
        )
        """
    )
    conn.execute("DELETE FROM users")
    rows = [
        (1, "mquispe", "Mateo Quispe", "scrypt$pq_demo_salt_01$8e4a1f9c", "JBSWY3DPEHPK3PXP_TEST1", "employee", "Nota"),
        (2, "svc_breakglass", "Cuenta Auditoría Interna", "scrypt$pq_demo_salt_02$44b0c912", "JBSWY3DPEHPK3PXP_TEST2", "admin", "Nota privada"),
    ]
    conn.executemany("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
    conn.commit()


init_db(DB)


def to_public_dto(row: sqlite3.Row) -> dict:
    """Contrato estricto DTO que rechaza cualquier atributo fuera de PUBLIC_FIELDS."""
    raw = dict(row)
    extra = set(raw.keys()) - set(PUBLIC_FIELDS)
    if extra:
        raise ValueError(f"Atributos no autorizados en DTO: {sorted(extra)}")
    return {k: raw[k] for k in PUBLIC_FIELDS}


def create_handler(app_env: str = APP_ENV, db: sqlite3.Connection = DB):
    is_dev = app_env == "development"

    class PatchedIdentityHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _json(self, status: int, data: dict) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._json(200, {"status": "ok", "env": app_env})
                return

            if self.path in ("/openapi.json", "/docs", "/redoc"):
                if not is_dev:
                    self._json(404, {"detail": "No encontrado"})
                    return
                self._json(200, {"openapi": "3.1.0", "env": "development"})
                return

            m = re.fullmatch(r"/api/v1/users/(\d+)", self.path)
            if m:
                row = db.execute(
                    "SELECT id, username, display_name FROM users WHERE id = ?",
                    (int(m.group(1)),),
                ).fetchone()
                if not row:
                    self._json(404, {"detail": "Usuario no encontrado"})
                    return
                self._json(200, to_public_dto(row))
                return

            self._json(404, {"detail": "No encontrado"})

    return PatchedIdentityHandler


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), create_handler()).serve_forever()


if __name__ == "__main__":
    main()
