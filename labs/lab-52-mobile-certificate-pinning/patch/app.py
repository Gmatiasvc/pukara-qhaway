"""Pukara PinGuard endurecido — fijación estricta SPKI (primario + respaldo) en tiempo constante."""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import time

TARGET_HOST = "api.pukara.local"

PRIMARY_SPKI_PIN = base64.b64encode(hashlib.sha256(b"pukara-api-spki-primary-2026").digest()).decode("ascii")
BACKUP_SPKI_PIN = base64.b64encode(hashlib.sha256(b"pukara-api-spki-backup-2026").digest()).decode("ascii")
CORPORATE_SPKI_PINS = frozenset({PRIMARY_SPKI_PIN, BACKUP_SPKI_PIN})

SYSTEM_TRUST_ANCHORS = frozenset({"Pukara Corporate Root CA"})


def build_cert_chain(
    spki_sha256: str,
    *,
    issuer: str = "Pukara Corporate Root CA",
    trust_store: str = "system",
    subject: str = TARGET_HOST,
    ttl_seconds: int = 86400,
) -> list[dict]:
    """Construye una cadena de certificados simulada para validación estricta de pinning."""
    not_after = int(time.time()) + ttl_seconds
    return [
        {
            "subject": subject,
            "issuer": issuer,
            "spki_sha256": spki_sha256,
            "is_ca": False,
            "not_after": not_after,
        },
        {
            "subject": issuer,
            "issuer": issuer,
            "spki_sha256": base64.b64encode(hashlib.sha256(issuer.encode("utf-8")).digest()).decode("ascii"),
            "is_ca": True,
            "trust_store": trust_store,
            "not_after": not_after,
        },
    ]


def verify_pinned_chain(
    chain: object,
    *,
    expected_host: str = TARGET_HOST,
    now: int | None = None,
) -> tuple[bool, str]:
    """Valida ancla del sistema, vigencia y coincidencia SPKI en tiempo constante."""
    if not isinstance(chain, list) or len(chain) < 2 or not all(isinstance(c, dict) for c in chain):
        return False, "incomplete_or_malformed_chain"

    ts = int(time.time()) if now is None else now
    leaf = chain[0]
    if leaf.get("subject") != expected_host:
        return False, "subject_mismatch"
    if leaf.get("is_ca") is not False:
        return False, "leaf_cannot_be_ca"

    for idx, cert in enumerate(chain):
        try:
            exp = int(cert.get("not_after", 0))
        except (TypeError, ValueError):
            return False, "invalid_expiry"
        if exp <= ts:
            return False, "cert_expired"
        if idx + 1 < len(chain):
            if cert.get("issuer") != chain[idx + 1].get("subject"):
                return False, "broken_issuer_chain"
            if chain[idx + 1].get("is_ca") is not True:
                return False, "issuer_not_ca"

    root = chain[-1]
    if root.get("trust_store") != "system" or root.get("subject") not in SYSTEM_TRUST_ANCHORS:
        return False, "untrusted_root_anchor"

    presented_pin = leaf.get("spki_sha256")
    if not isinstance(presented_pin, str) or not presented_pin:
        return False, "missing_spki_pin"

    matched_primary = hmac.compare_digest(presented_pin, PRIMARY_SPKI_PIN)
    matched_backup = hmac.compare_digest(presented_pin, BACKUP_SPKI_PIN)
    if not (matched_primary or matched_backup):
        return False, "spki_pin_mismatch"

    return True, "primary" if matched_primary else "backup"


class PatchedPukaraPinGuardHandler(BaseHTTPRequestHandler):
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
        if self.path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "pukara-pinguard",
                    "pinning_mode": "strict-spki-pinning",
                    "pinning_enforced": True,
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "pukara-pinguard",
                    "target_host": TARGET_HOST,
                    "endpoints": ["/health", "/api/v1/tls/pins", "/api/v1/tls/pin-verify"],
                    "pinning_enforced": True,
                    "allowed_trust_stores": ["system"],
                },
            )
            return
        if self.path == "/api/v1/tls/pins":
            self._json(
                200,
                {
                    "host": TARGET_HOST,
                    "primary_spki_pin": PRIMARY_SPKI_PIN,
                    "backup_spki_pin": BACKUP_SPKI_PIN,
                    "accepted_trust_stores": ["system"],
                    "pinning_enforced": True,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/tls/pin-verify":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        host = body.get("host", TARGET_HOST)
        if not isinstance(host, str) or host != TARGET_HOST:
            self._json(403, {"error": "unexpected_target_host"})
            return

        ok, detail = verify_pinned_chain(body.get("chain"), expected_host=host)
        if not ok:
            self._json(403, {"error": detail})
            return

        self._json(
            200,
            {
                "verified": True,
                "host": host,
                "pinning_enforced": True,
                "pin_matched": True,
                "pin_slot": detail,
                "session_released": True,
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedPukaraPinGuardHandler).serve_forever()


if __name__ == "__main__":
    main()
