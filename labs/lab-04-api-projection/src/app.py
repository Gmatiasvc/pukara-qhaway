"""Chasqui Identity API — escenario vulnerable a Excessive Data Exposure y OpenAPI abierto."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import sqlite3

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_04_excessive_data_exposure_orm}")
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
        (
            1,
            "mquispe",
            "Mateo Quispe",
            "scrypt$pq_demo_salt_01$8e4a1f9c",
            "JBSWY3DPEHPK3PXP_TEST1",
            "employee",
            "Cuenta estándar de directorio.",
        ),
        (
            2,
            "svc_breakglass",
            "Cuenta Auditoría Interna",
            "scrypt$pq_demo_salt_02$44b0c912",
            "JBSWY3DPEHPK3PXP_TEST2",
            "admin,security_audit",
            f"Token de verificación Lab 04: {FLAG}",
        ),
    ]
    conn.executemany("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
    conn.commit()


init_db(DB)

OPENAPI_SPEC = {
    "openapi": "3.1.0",
    "info": {"title": "Chasqui Identity API", "version": "1.0.0"},
    "paths": {
        "/api/v1/users/{user_id}": {
            "get": {"summary": "Obtener perfil completo desde tabla users (ORM sin DTO)"}
        },
        "/health": {"get": {"summary": "Healthcheck"}},
    },
}


class IdentityHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok"})
            return

        if self.path == "/openapi.json":
            self._json(200, OPENAPI_SPEC)
            return

        if self.path in ("/", "/docs"):
            html = (
                "<!doctype html><html><body style='font-family:sans-serif;max-width:680px;margin:2rem auto'>"
                "<h1>Chasqui Identity API · Docs (Expuesto en Prod)</h1>"
                "<p>Especificación completa: <a href='/openapi.json'>/openapi.json</a></p>"
                "<p>Ruta de perfil: <code>GET /api/v1/users/1</code></p></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        m = re.fullmatch(r"/api/v1/users/(\d+)", self.path)
        if m:
            # Defecto: SELECT * serializando atributos internos sin DTO
            row = DB.execute("SELECT * FROM users WHERE id = ?", (int(m.group(1)),)).fetchone()
            if not row:
                self._json(404, {"detail": "Usuario no encontrado"})
                return
            self._json(200, dict(row))
            return

        self._json(404, {"detail": "No encontrado"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), IdentityHandler).serve_forever()


if __name__ == "__main__":
    main()
