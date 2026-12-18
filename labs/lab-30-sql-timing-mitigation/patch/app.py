"""Suyay Audit endurecido — sin UDF de pausa, consulta parametrizada y cuota de opcodes VM."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import sqlite3
import threading
from urllib.parse import parse_qs, urlsplit

REF_RE = re.compile(r"^[A-Z0-9-]{3,24}$")
MAX_VM_OPCODES = 250
VM_PROGRESS_STEP = 1

DB_LOCK = threading.Lock()
DB = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
DB.row_factory = sqlite3.Row


class QueryOpcodeLimiter:
    """Controlador de progreso que interrumpe consultas si superan el límite de opcodes VM."""

    def __init__(self, max_opcodes: int = MAX_VM_OPCODES, step: int = VM_PROGRESS_STEP) -> None:
        self.max_opcodes = max_opcodes
        self.step = step
        self.executed_opcodes = 0

    def reset(self, max_opcodes: int | None = None) -> None:
        if max_opcodes is not None:
            self.max_opcodes = max_opcodes
        self.executed_opcodes = 0

    def __call__(self) -> int:
        self.executed_opcodes += self.step
        return 1 if self.executed_opcodes > self.max_opcodes else 0


LIMITER = QueryOpcodeLimiter()


def init_db(conn: sqlite3.Connection) -> None:
    """Inicializa audit_records sin funciones de pausa e instala el progress handler."""
    with DB_LOCK:
        conn.set_progress_handler(None, 0)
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
            ("AUD-999", "sealed-vault", "Registro sellado de auditoría."),
        ]
        conn.executemany("INSERT INTO audit_records (ref, label, note) VALUES (?, ?, ?)", rows)
        conn.set_progress_handler(LIMITER, VM_PROGRESS_STEP)


init_db(DB)


def validate_ref(raw_ref: object) -> str:
    """Valida que ref cumpla estrictamente con ^[A-Z0-9-]{3,24}$."""
    if not isinstance(raw_ref, str) or not REF_RE.fullmatch(raw_ref):
        raise ValueError("invalid_ref")
    return raw_ref


def lookup_record_bounded(
    raw_ref: object,
    conn: sqlite3.Connection = DB,
    limiter: QueryOpcodeLimiter = LIMITER,
) -> dict:
    """Ejecuta búsqueda parametrizada bajo presupuesto estricto de opcodes VM sin telemetría temporal."""
    ref = validate_ref(raw_ref)
    with DB_LOCK:
        limiter.reset()
        conn.set_progress_handler(limiter, limiter.step)
        row = conn.execute(
            "SELECT ref, label FROM audit_records WHERE ref = ?",
            (ref,),
        ).fetchone()

    if row is not None:
        return {
            "found": True,
            "record": {"ref": row["ref"], "label": row["label"]},
            "policy": "parameterized-opcode-bounded",
        }
    return {
        "found": False,
        "record": None,
        "policy": "parameterized-opcode-bounded",
    }


class PatchedSuyayAuditHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "suyay-audit", "timing_mode": "parameterized-opcode-bounded"})
            return

        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "suyay-audit",
                    "endpoints": ["/health", "/api/v1/records/lookup?ref=..."],
                    "ref_pattern": REF_RE.pattern,
                    "max_vm_opcodes": MAX_VM_OPCODES,
                    "policy": "parameterized-opcode-bounded",
                },
            )
            return

        if parsed.path == "/api/v1/records/lookup":
            qs = parse_qs(parsed.query, keep_blank_values=True)
            ref_values = qs.get("ref")
            if not ref_values or len(ref_values) != 1:
                self._json(400, {"error": "invalid_ref"})
                return
            try:
                payload = lookup_record_bounded(ref_values[0])
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
                return
            except sqlite3.OperationalError:
                self._json(400, {"error": "query_opcode_budget_exceeded"})
                return
            self._json(200, payload)
            return

        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedSuyayAuditHandler).serve_forever()


if __name__ == "__main__":
    main()
