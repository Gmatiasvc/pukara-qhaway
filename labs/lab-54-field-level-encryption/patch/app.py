"""Waqaychay PatientVault endurecido — cifrado AEAD por campo e índice ciego HMAC-SHA256."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sqlite3
import threading
from urllib.parse import parse_qs, urlsplit

MASTER_SECRET = os.environ.get(
    "WAQAYCHAY_MASTER_KEY", "pq_demo_waqaychay_master_key_2026_v1"
).encode("utf-8")
BLIND_SECRET = os.environ.get(
    "WAQAYCHAY_BLIND_KEY", "pq_demo_waqaychay_blind_key_2026_v1"
).encode("utf-8")
AUTHORIZED_READ_TOKEN = os.environ.get(
    "WAQAYCHAY_VAULT_TOKEN", "pq_demo_vault_analyst_token_2026"
)

BLIND_KEY = hmac.new(BLIND_SECRET, b"blind-index:national_id:v1", hashlib.sha256).digest()
SENSITIVE_FIELDS = {"national_id", "diagnosis"}


def derive_field_key(field_name: str, purpose: str) -> bytes:
    """Deriva claves independientes por campo y propósito (cifrado vs autenticación)."""
    if field_name not in SENSITIVE_FIELDS:
        raise ValueError(f"unsupported_field:{field_name}")
    info = f"waqaychay:field:{field_name}:purpose:{purpose}:v1".encode("utf-8")
    return hmac.new(MASTER_SECRET, info, hashlib.sha256).digest()


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    counter = 0
    while sum(len(chunk) for chunk in blocks) < length:
        blocks.append(hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    return b"".join(blocks)[:length]


def _build_aad(field_name: str, record_code: str) -> bytes:
    return f"table=patients|field={field_name}|record_code={record_code}".encode("utf-8")


def compute_blind_index(national_id: str) -> str:
    """Genera un índice ciego determinista HMAC-SHA256 para búsquedas exactas sin claro."""
    normalized = national_id.strip()
    if not normalized:
        raise ValueError("empty_national_id")
    return hmac.new(BLIND_KEY, normalized.encode("utf-8"), hashlib.sha256).hexdigest()


def seal_field(field_name: str, plaintext: str, record_code: str) -> str:
    """Cifra un campo sensible con sobre AEAD simulado (clave derivada + nonce + HMAC-SHA256)."""
    enc_key = derive_field_key(field_name, "enc")
    mac_key = derive_field_key(field_name, "mac")
    aad = _build_aad(field_name, record_code)
    nonce = os.urandom(12)
    pt_bytes = plaintext.encode("utf-8")
    ks = _keystream(enc_key, nonce, len(pt_bytes))
    ct = bytes(a ^ b for a, b in zip(pt_bytes, ks))
    tag = hmac.new(mac_key, aad + nonce + ct, hashlib.sha256).digest()
    envelope = {
        "v": 1,
        "alg": "SHA256-CTR-HMAC-EtM",
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ct_b64": base64.b64encode(ct).decode("ascii"),
        "tag_b64": base64.b64encode(tag).decode("ascii"),
    }
    return json.dumps(envelope, separators=(",", ":"), sort_keys=True)


def unseal_field(field_name: str, envelope_json: str, record_code: str) -> str:
    """Verifica etiqueta HMAC-SHA256 en tiempo constante antes de descifrar el campo."""
    enc_key = derive_field_key(field_name, "enc")
    mac_key = derive_field_key(field_name, "mac")
    aad = _build_aad(field_name, record_code)
    try:
        envelope = json.loads(envelope_json)
        nonce = base64.b64decode(envelope["nonce_b64"], validate=True)
        ct = base64.b64decode(envelope["ct_b64"], validate=True)
        tag = base64.b64decode(envelope["tag_b64"], validate=True)
    except Exception as exc:
        raise ValueError("malformed_aead_envelope") from exc

    if len(nonce) != 12 or len(tag) != 32:
        raise ValueError("invalid_envelope_lengths")

    expected_tag = hmac.new(mac_key, aad + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("aead_tag_mismatch")

    ks = _keystream(enc_key, nonce, len(ct))
    pt_bytes = bytes(a ^ b for a, b in zip(ct, ks))
    return pt_bytes.decode("utf-8")


def init_db() -> sqlite3.Connection:
    """Inicializa la base SQLite cifrando todos los campos PII desde el arranque."""
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute(
        "CREATE TABLE patients ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "record_code TEXT UNIQUE NOT NULL, "
        "patient_alias TEXT NOT NULL, "
        "national_id_bidx TEXT NOT NULL, "
        "national_id_enc TEXT NOT NULL, "
        "diagnosis_enc TEXT NOT NULL, "
        "tier TEXT NOT NULL)"
    )
    conn.execute("CREATE INDEX idx_patients_bidx ON patients(national_id_bidx)")
    seed_records = [
        ("PAT-101", "Paciente Demo A", "000112233", "Control metabólico anual", "standard"),
        ("PAT-102", "Paciente Demo B", "000445566", "Seguimiento respiratorio leve", "standard"),
        ("PAT-999", "Paciente Reservado", "000999001", "Diagnóstico reservado confidencial", "restricted"),
    ]
    for record_code, alias, national_id, diagnosis, tier in seed_records:
        conn.execute(
            "INSERT INTO patients "
            "(record_code, patient_alias, national_id_bidx, national_id_enc, diagnosis_enc, tier) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                record_code,
                alias,
                compute_blind_index(national_id),
                seal_field("national_id", national_id, record_code),
                seal_field("diagnosis", diagnosis, record_code),
                tier,
            ),
        )
    conn.commit()
    return conn


DB_CONN = init_db()
DB_LOCK = threading.Lock()


class PatchedPatientVaultHandler(BaseHTTPRequestHandler):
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

    def _is_authorized(self) -> bool:
        auth = self.headers.get("Authorization", "")
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return False
        return hmac.compare_digest(token.strip(), AUTHORIZED_READ_TOKEN)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path == "/health":
            self._json(200, {"status": "ok", "service": "waqaychay-patientvault", "storage_mode": "field-aead-blind-index"})
            return
        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "waqaychay-patientvault",
                    "auth_required": True,
                    "endpoints": [
                        "/health",
                        "/api/v1/records/dump",
                        "/api/v1/records/search",
                        "/api/v1/records",
                    ],
                },
            )
            return

        if not self._is_authorized():
            self._json(401, {"error": "authorization_required"})
            return

        if parsed.path == "/api/v1/records/dump":
            # El volcado proyecta exclusivamente metadatos y sobres cifrados, nunca texto plano
            with DB_LOCK:
                rows = DB_CONN.execute(
                    "SELECT record_code, patient_alias, national_id_bidx, national_id_enc, diagnosis_enc, tier "
                    "FROM patients ORDER BY id"
                ).fetchall()
            records = [
                {
                    "record_code": row[0],
                    "patient_alias": row[1],
                    "national_id_bidx": row[2],
                    "national_id_envelope": json.loads(row[3]),
                    "diagnosis_envelope": json.loads(row[4]),
                    "tier": row[5],
                }
                for row in rows
            ]
            self._json(200, {"records": records, "count": len(records), "projection": "encrypted-envelopes-only"})
            return

        if parsed.path == "/api/v1/records/search":
            params = parse_qs(parsed.query)
            national_id = (params.get("national_id") or [""])[0].strip()
            if not national_id:
                self._json(400, {"error": "missing_national_id"})
                return
            bidx = compute_blind_index(national_id)
            with DB_LOCK:
                rows = DB_CONN.execute(
                    "SELECT record_code, patient_alias, national_id_enc, diagnosis_enc, tier "
                    "FROM patients WHERE national_id_bidx = ?",
                    (bidx,),
                ).fetchall()
            matches = []
            for record_code, alias, nid_enc, diag_enc, tier in rows:
                if tier != "standard":
                    self._json(403, {"error": "restricted_tier_denied"})
                    return
                try:
                    matches.append(
                        {
                            "record_code": record_code,
                            "patient_alias": alias,
                            "national_id": unseal_field("national_id", nid_enc, record_code),
                            "diagnosis": unseal_field("diagnosis", diag_enc, record_code),
                            "tier": tier,
                        }
                    )
                except ValueError:
                    self._json(500, {"error": "integrity_verification_failed"})
                    return
            self._json(200, {"matches": matches, "count": len(matches), "blind_index": bidx})
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path != "/api/v1/records":
            self._json(404, {"error": "not_found"})
            return
        if not self._is_authorized():
            self._json(401, {"error": "authorization_required"})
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
        if len(record_code) > 32 or len(patient_alias) > 120 or len(national_id) > 32 or len(diagnosis) > 512:
            self._json(400, {"error": "field_length_exceeded"})
            return

        bidx = compute_blind_index(national_id)
        nid_enc = seal_field("national_id", national_id, record_code)
        diag_enc = seal_field("diagnosis", diagnosis, record_code)
        try:
            with DB_LOCK:
                DB_CONN.execute(
                    "INSERT INTO patients "
                    "(record_code, patient_alias, national_id_bidx, national_id_enc, diagnosis_enc, tier) "
                    "VALUES (?, ?, ?, ?, ?, 'standard')",
                    (record_code, patient_alias, bidx, nid_enc, diag_enc),
                )
                DB_CONN.commit()
        except sqlite3.IntegrityError:
            self._json(409, {"error": "duplicate_record_code"})
            return
        self._json(201, {"record_code": record_code, "national_id_bidx": bidx, "sealed": True})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedPatientVaultHandler).serve_forever()


if __name__ == "__main__":
    main()
