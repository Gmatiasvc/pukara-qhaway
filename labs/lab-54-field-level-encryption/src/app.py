"""Waqaychay PatientVault — escenario base con almacenamiento PII en texto plano."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sqlite3
import threading
from urllib.parse import parse_qs, urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_54_field_level_encryption}")


def init_db(flag: str = FLAG) -> sqlite3.Connection:
    """Inicializa la base SQLite en memoria con registros clínicos sintéticos en texto plano."""
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute(
        "CREATE TABLE patients ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "record_code TEXT UNIQUE NOT NULL, "
        "patient_alias TEXT NOT NULL, "
        "national_id TEXT NOT NULL, "
        "diagnosis TEXT NOT NULL, "
        "tier TEXT NOT NULL)"
    )
    seed_rows = [
        ("PAT-101", "Paciente Demo A", "000112233", "Control metabólico anual", "standard"),
        ("PAT-102", "Paciente Demo B", "000445566", "Seguimiento respiratorio leve", "standard"),
        ("PAT-999", "Paciente Reservado", "000999001", f"Diagnóstico reservado: {flag}", "restricted"),
    ]
    conn.executemany(
        "INSERT INTO patients (record_code, patient_alias, national_id, diagnosis, tier) "
        "VALUES (?, ?, ?, ?, ?)",
        seed_rows,
    )
    conn.commit()
    return conn


DB_CONN = init_db()
DB_LOCK = threading.Lock()


class PatientVaultHandler(BaseHTTPRequestHandler):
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

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path == "/health":
            self._json(200, {"status": "ok", "service": "waqaychay-patientvault", "storage_mode": "plaintext-sqlite"})
            return
        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "waqaychay-patientvault",
                    "endpoints": [
                        "/health",
                        "/api/v1/records/dump",
                        "/api/v1/records/search",
                        "/api/v1/records",
                    ],
                },
            )
            return
        if parsed.path == "/api/v1/records/dump":
            # Defecto: expone todos los registros PII sin cifrado ni autorización
            with DB_LOCK:
                rows = DB_CONN.execute(
                    "SELECT record_code, patient_alias, national_id, diagnosis, tier "
                    "FROM patients ORDER BY id"
                ).fetchall()
            records = [
                {
                    "record_code": row[0],
                    "patient_alias": row[1],
                    "national_id": row[2],
                    "diagnosis": row[3],
                    "tier": row[4],
                }
                for row in rows
            ]
            self._json(200, {"records": records, "count": len(records)})
            return
        if parsed.path == "/api/v1/records/search":
            params = parse_qs(parsed.query)
            national_id = (params.get("national_id") or [""])[0].strip()
            if not national_id:
                self._json(400, {"error": "missing_national_id"})
                return
            with DB_LOCK:
                rows = DB_CONN.execute(
                    "SELECT record_code, patient_alias, national_id, diagnosis, tier "
                    "FROM patients WHERE national_id = ?",
                    (national_id,),
                ).fetchall()
            matches = [
                {
                    "record_code": row[0],
                    "patient_alias": row[1],
                    "national_id": row[2],
                    "diagnosis": row[3],
                    "tier": row[4],
                }
                for row in rows
            ]
            self._json(200, {"matches": matches, "count": len(matches)})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path != "/api/v1/records":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        record_code = str(body.get("record_code", "")).strip()
        patient_alias = str(body.get("patient_alias", "")).strip()
        national_id = str(body.get("national_id", "")).strip()
        diagnosis = str(body.get("diagnosis", "")).strip()
        if not all([record_code, patient_alias, national_id, diagnosis]):
            self._json(400, {"error": "missing_required_fields"})
            return
        try:
            with DB_LOCK:
                DB_CONN.execute(
                    "INSERT INTO patients (record_code, patient_alias, national_id, diagnosis, tier) "
                    "VALUES (?, ?, ?, ?, 'standard')",
                    (record_code, patient_alias, national_id, diagnosis),
                )
                DB_CONN.commit()
        except sqlite3.IntegrityError:
            self._json(409, {"error": "duplicate_record_code"})
            return
        self._json(201, {"record_code": record_code, "stored": "plaintext"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatientVaultHandler).serve_forever()


if __name__ == "__main__":
    main()
