"""Mayu Inventory endurecido — validación estricta de SKU, SQL parametrizado y errores opacos."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import secrets
import sqlite3
import threading
from urllib.parse import parse_qs, urlsplit

SKU_RE = re.compile(r"^[A-Z0-9-]{3,24}$")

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


def validate_sku(raw_sku: object) -> str:
    """Exige estrictamente el formato ^[A-Z0-9-]{3,24}$ sin saltos de línea."""
    if not isinstance(raw_sku, str) or not SKU_RE.fullmatch(raw_sku):
        raise ValueError("invalid_sku_format")
    return raw_sku


def lookup_item(
    conn: sqlite3.Connection,
    lock: threading.Lock,
    raw_sku: object,
) -> tuple[str, int] | None:
    """Consulta existencias por SKU usando validación previa y parámetro enlazado '?'."""
    sku = validate_sku(raw_sku)
    with lock:
        row = conn.execute(
            "SELECT sku, stock FROM items WHERE sku = ?",
            (sku,),
        ).fetchone()
    if row is None:
        return None
    return row[0], row[1]


class PatchedMayuInventoryHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "mayu-inventory", "error_mode": "opaque-isolated"})
            return
        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "mayu-inventory",
                    "endpoints": ["/health", "/api/v1/items/lookup"],
                    "sku_pattern": SKU_RE.pattern,
                    "error_mode": "opaque-isolated",
                },
            )
            return
        if parsed.path == "/api/v1/items/lookup":
            params = parse_qs(parsed.query, keep_blank_values=True)
            skus = params.get("sku")
            if skus is None:
                self._json(400, {"error": "missing_sku"})
                return
            if len(skus) != 1:
                self._json(400, {"error": "invalid_sku_format"})
                return
            try:
                item = lookup_item(self.db_conn, self.db_lock, skus[0])
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
                return
            except Exception:
                # Aislamiento estricto: nunca expone excepciones SQL ni detalles de esquema
                self._json(500, {"error": "storage_unavailable", "trace_id": secrets.token_hex(8)})
                return
            if item is None:
                self._json(404, {"error": "sku_not_found"})
                return
            self._json(200, {"sku": item[0], "stock": item[1], "found": True})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedMayuInventoryHandler).serve_forever()


if __name__ == "__main__":
    main()
