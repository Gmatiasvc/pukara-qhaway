"""Qollqa Catalog — escenario vulnerable por interpolación directa en consultas SQLite."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sqlite3
import threading
from urllib.parse import parse_qs, urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_27_parameterized_sql}")

SEED_PRODUCTS = [
    (1, "textiles", "Poncho de Alpaca", 1),
    (2, "textiles", "Chullo Tradicional", 1),
    (3, "ceramica", "Vasija Qollqa", 1),
    (4, "sensores", "Nodo LoRa Kuntur", 1),
    (5, "interno", "Lote Reservado Qollqa", 0),
]


def init_db(flag: str = FLAG) -> sqlite3.Connection:
    """Inicializa la base SQLite en memoria con productos y metadatos internos."""
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute(
        "CREATE TABLE products ("
        "id INTEGER PRIMARY KEY, "
        "category TEXT NOT NULL, "
        "name TEXT NOT NULL, "
        "public INTEGER NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE service_metadata ("
        "key TEXT PRIMARY KEY, "
        "val TEXT NOT NULL)"
    )
    conn.executemany(
        "INSERT INTO products (id, category, name, public) VALUES (?, ?, ?, ?)",
        SEED_PRODUCTS,
    )
    conn.executemany(
        "INSERT INTO service_metadata (key, val) VALUES (?, ?)",
        [
            ("service", "qollqa-catalog"),
            ("schema_version", "1.0"),
            ("flag", flag),
        ],
    )
    conn.commit()
    return conn


DB_CONN = init_db()
DB_LOCK = threading.Lock()


def query_products_unsafe(
    conn: sqlite3.Connection,
    lock: threading.Lock,
    category: str,
) -> list[dict]:
    """Ejecuta búsqueda por categoría interpolando el dato en la sentencia SQL."""
    # Defecto: mezcla código SQL y datos del cliente sin parametrización
    sql = f"SELECT id, category, name FROM products WHERE public = 1 AND category = '{category}'"
    with lock:
        rows = conn.execute(sql).fetchall()
    return [{"id": row[0], "category": row[1], "name": row[2]} for row in rows]


class QollqaCatalogHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "qollqa-catalog", "query_mode": "string-format"})
            return
        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "qollqa-catalog",
                    "endpoints": ["/health", "/api/v1/products"],
                    "categories": ["ceramica", "sensores", "textiles"],
                    "example": "/api/v1/products?category=textiles",
                },
            )
            return
        if parsed.path == "/api/v1/products":
            params = parse_qs(parsed.query, keep_blank_values=True)
            categories = params.get("category")
            if not categories or not categories[0]:
                self._json(400, {"error": "missing_category"})
                return
            category = categories[0]
            try:
                items = query_products_unsafe(self.db_conn, self.db_lock, category)
            except sqlite3.Error as exc:
                self._json(500, {"error": "query_failed", "detail": str(exc)})
                return
            self._json(
                200,
                {
                    "category": category,
                    "items": items,
                    "count": len(items),
                    "query_mode": "string-format",
                },
            )
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), QollqaCatalogHandler).serve_forever()


if __name__ == "__main__":
    main()
