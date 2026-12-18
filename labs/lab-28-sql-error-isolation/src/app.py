"""Mayu Inventory — escenario vulnerable por interpolación SQL y fuga de trazas de error."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sqlite3
import threading
from urllib.parse import parse_qs, urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_28_sql_error_isolation}")

SEED_ITEMS = [
    ("MAYU-100", 42),
    ("MAYU-200", 15),
    ("KUNTUR-01", 8),
    ("CHASKI-09", 0),
]


def init_db() -> sqlite3.Connection:
    """Inicializa la base SQLite en memoria con la tabla items(sku, stock)."""
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute(
        "CREATE TABLE items ("
        "sku TEXT PRIMARY KEY, "
        "stock INTEGER NOT NULL)"
    )
    conn.executemany(
        "INSERT INTO items (sku, stock) VALUES (?, ?)",
        SEED_ITEMS,
    )
    conn.commit()
    return conn


DB_CONN = init_db()
DB_LOCK = threading.Lock()


class MayuInventoryHandler(BaseHTTPRequestHandler):
    db_conn = DB_CONN
    db_lock = DB_LOCK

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
        parsed = urlsplit(self.path)
        if parsed.path == "/health":
            self._json(200, {"status": "ok", "service": "mayu-inventory", "error_mode": "verbose-sqlite-trace"})
            return
        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "mayu-inventory",
                    "endpoints": ["/health", "/api/v1/items/lookup"],
                    "sample_skus": ["MAYU-100", "MAYU-200", "KUNTUR-01"],
                    "example": "/api/v1/items/lookup?sku=MAYU-100",
                },
            )
            return
        if parsed.path == "/api/v1/items/lookup":
            params = parse_qs(parsed.query, keep_blank_values=True)
            skus = params.get("sku")
            if not skus or not skus[0]:
                self._json(400, {"error": "missing_sku"})
                return
            sku = skus[0]
            # Defecto: interpola sku directamente y filtra trazas SQL internas en HTTP 500
            sql = f"SELECT sku, stock FROM items WHERE sku = '{sku}'"
            try:
                with self.db_lock:
                    row = self.db_conn.execute(sql).fetchone()
            except sqlite3.Error as exc:
                self._json(
                    500,
                    {
                        "error": "database_error",
                        "sqlite_error": str(exc),
                        "raw_sql": sql,
                        "debug_flag": FLAG,
                    },
                )
                return
            if row is None:
                self._json(404, {"error": "sku_not_found", "sku": sku})
                return
            self._json(200, {"sku": row[0], "stock": row[1], "found": True})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), MayuInventoryHandler).serve_forever()


if __name__ == "__main__":
    main()
