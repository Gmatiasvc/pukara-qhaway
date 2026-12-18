"""Suyay Audit — escenario vulnerable a canales laterales temporales en SQLite."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sqlite3
import threading
import time
from urllib.parse import parse_qs, urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_30_sql_timing_mitigation}")

DB_LOCK = threading.Lock()
DB = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
DB.row_factory = sqlite3.Row


def compute_weight(n: object) -> int:
    """Función personalizada SQLite que aplica una pausa sintética acotada."""
    try:
        delay_ms = max(0, min(int(n), 40))
    except (TypeError, ValueError):
        delay_ms = 0
    time.sleep(delay_ms / 1000.0)
    return delay_ms


def init_db(conn: sqlite3.Connection) -> None:
    """Inicializa la tabla audit_records y registra COMPUTE_WEIGHT(n)."""
    with DB_LOCK:
        conn.create_function("COMPUTE_WEIGHT", 1, compute_weight)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_records (
                ref TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                note TEXT NOT NULL
            )
            """
        )
        conn.execute("DELETE FROM audit_records")
        rows = [
            ("AUD-100", "quarterly-review", "Revisión trimestral de controles internos."),
            ("AUD-200", "access-baseline", "Línea base de accesos aprobada."),
            ("AUD-999", "sealed-vault", FLAG),
        ]
        conn.executemany("INSERT INTO audit_records (ref, label, note) VALUES (?, ?, ?)", rows)


init_db(DB)


class SuyayAuditHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "suyay-audit", "timing_mode": "unparameterized-with-compute-weight"})
            return

        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "suyay-audit",
                    "endpoints": ["/health", "/api/v1/records/lookup?ref=..."],
                    "sample_refs": ["AUD-100", "AUD-200"],
                },
            )
            return

        if parsed.path == "/api/v1/records/lookup":
            qs = parse_qs(parsed.query, keep_blank_values=True)
            ref_values = qs.get("ref")
            if not ref_values or not ref_values[0]:
                self._json(400, {"error": "missing_ref"})
                return

            ref = ref_values[0]
            start = time.perf_counter()
            # Defecto: SQL sin parametrizar combinada con UDF de pausa y telemetría elapsed_ms
            sql = f"SELECT ref, label FROM audit_records WHERE ref = '{ref}'"
            try:
                with DB_LOCK:
                    row = DB.execute(sql).fetchone()
            except sqlite3.Error:
                row = None
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)

            if row is not None:
                self._json(
                    200,
                    {
                        "found": True,
                        "record": {"ref": row["ref"], "label": row["label"]},
                        "elapsed_ms": elapsed_ms,
                    },
                )
                return

            self._json(200, {"found": False, "record": None, "elapsed_ms": elapsed_ms})
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), SuyayAuditHandler).serve_forever()


if __name__ == "__main__":
    main()
