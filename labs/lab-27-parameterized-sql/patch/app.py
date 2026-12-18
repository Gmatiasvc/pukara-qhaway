"""Qollqa Catalog endurecido — validación estricta de formato y consultas parametrizadas."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import sqlite3
import threading
from urllib.parse import parse_qs, urlsplit

CATEGORY_RE = re.compile(r"^[a-z0-9_-]{1,32}$")

SEED_PRODUCTS = [
    (1, "textiles", "Poncho de Alpaca", 1),
    (2, "textiles", "Chullo Tradicional", 1),
    (3, "ceramica", "Vasija Qollqa", 1),
    (4, "sensores", "Nodo LoRa Kuntur", 1),
    (5, "interno", "Lote Reservado Qollqa", 0),
]


def init_db() -> sqlite3.Connection:
    """Inicializa la base SQLite en memoria sin almacenar secretos en tablas consultables."""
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
        ],
    )
    conn.commit()
    return conn


DB_CONN = init_db()
DB_LOCK = threading.Lock()


def validate_category(raw_category: object) -> str:
    """Exige estrictamente el patrón ^[a-z0-9_-]{1,32}$ sin saltos de línea."""
    if not isinstance(raw_category, str) or not CATEGORY_RE.fullmatch(raw_category):
        raise ValueError("invalid_category_format")
    return raw_category


def query_products(
    conn: sqlite3.Connection,
    lock: threading.Lock,
    raw_category: object,
) -> list[dict]:
    """Consulta productos públicos mediante enlace parametrizado con marcador '?'."""
    category = validate_category(raw_category)
    with lock:
        rows = conn.execute(
            "SELECT id, category, name FROM products WHERE public = 1 AND category = ?",
            (category,),
        ).fetchall()
    return [{"id": row[0], "category": row[1], "name": row[2]} for row in rows]


class PatchedQollqaCatalogHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "qollqa-catalog", "query_mode": "parameterized-binding"})
            return
        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "qollqa-catalog",
                    "endpoints": ["/health", "/api/v1/products"],
                    "categories": ["ceramica", "sensores", "textiles"],
                    "category_pattern": CATEGORY_RE.pattern,
                    "query_mode": "parameterized-binding",
                },
            )
            return
        if parsed.path == "/api/v1/products":
            params = parse_qs(parsed.query, keep_blank_values=True)
            categories = params.get("category")
            if categories is None:
                self._json(400, {"error": "missing_category"})
                return
            if len(categories) != 1:
                self._json(400, {"error": "invalid_category_format"})
                return
            try:
                items = query_products(self.db_conn, self.db_lock, categories[0])
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
                return
            except sqlite3.Error:
                self._json(500, {"error": "storage_unavailable"})
                return
            self._json(
                200,
                {
                    "category": categories[0],
                    "items": items,
                    "count": len(items),
                    "query_mode": "parameterized-binding",
                },
            )
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedQollqaCatalogHandler).serve_forever()


if __name__ == "__main__":
    main()
