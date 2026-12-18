"""Suyay BootGuard endurecido — SHA-256 canónico, manifiesto HMAC y cuarentena de unidades."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import threading

BOOT_MANIFEST_HMAC_KEY = os.environ.get(
    "SUYAY_BOOT_MANIFEST_KEY", "pq_demo_suyay_bootguard_hmac_2026_v1"
).encode("utf-8")

UNIT_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,64}\.(service|timer)$")
REQUIRED_UNIT_KEYS = frozenset({"unit_name", "exec_start", "user", "wanted_by", "restart"})
MAX_FIELD_LEN = 256

APPROVED_UNITS: dict[str, dict[str, str]] = {
    "suyay-telemetry.service": {
        "unit_name": "suyay-telemetry.service",
        "exec_start": "/usr/local/bin/suyay-telemetry --mode=standard",
        "user": "suyay-svc",
        "wanted_by": "multi-user.target",
        "restart": "on-failure",
    },
    "suyay-auditd.service": {
        "unit_name": "suyay-auditd.service",
        "exec_start": "/usr/local/bin/suyay-auditd --foreground",
        "user": "suyay-audit",
        "wanted_by": "multi-user.target",
        "restart": "always",
    },
}


def validate_unit_descriptor(unit: object) -> dict[str, str]:
    """Valida el esquema estricto de un descriptor de unidad de arranque."""
    if not isinstance(unit, dict) or set(unit.keys()) != REQUIRED_UNIT_KEYS:
        raise ValueError("invalid_unit_descriptor")

    cleaned: dict[str, str] = {}
    for key in REQUIRED_UNIT_KEYS:
        val = unit[key]
        if not isinstance(val, str) or not val.strip() or len(val) > MAX_FIELD_LEN:
            raise ValueError(f"invalid_unit_field:{key}")
        if "\x00" in val or "\r" in val or "\n" in val:
            raise ValueError(f"disallowed_control_chars:{key}")
        cleaned[key] = val.strip()

    if not UNIT_NAME_RE.fullmatch(cleaned["unit_name"]):
        raise ValueError("invalid_unit_name")
    return cleaned


def canonical_unit_sha256(unit: dict[str, str]) -> str:
    """Calcula el resumen SHA-256 sobre la serialización JSON canónica de la unidad."""
    canonical = json.dumps(unit, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def sign_boot_manifest(unit_name: str, unit_sha256: str) -> str:
    """Genera la firma HMAC-SHA256 que vincula el nombre de unidad con su hash canónico."""
    message = f"{unit_name}:{unit_sha256}".encode("utf-8")
    return hmac.new(BOOT_MANIFEST_HMAC_KEY, message, hashlib.sha256).hexdigest()


SIGNED_BOOT_MANIFEST: dict[str, dict[str, str]] = {
    name: {
        "unit_name": name,
        "sha256": (digest := canonical_unit_sha256(desc)),
        "hmac": sign_boot_manifest(name, digest),
    }
    for name, desc in APPROVED_UNITS.items()
}

BOOT_LOCK = threading.Lock()
QUARANTINED_UNITS: list[dict[str, str]] = []


def _record_quarantine(unit_name: str, computed_sha256: str, reason: str) -> None:
    with BOOT_LOCK:
        QUARANTINED_UNITS.append(
            {
                "unit_name": unit_name,
                "computed_sha256": computed_sha256,
                "reason": reason,
            }
        )


def verify_boot_unit(body: dict) -> dict:
    """Verifica SHA-256 canónico y manifiesto HMAC-SHA256; pone en cuarentena unidades no válidas."""
    cleaned_unit = validate_unit_descriptor(body.get("unit"))
    unit_name = cleaned_unit["unit_name"]
    computed_sha256 = canonical_unit_sha256(cleaned_unit)

    manifest_sha256 = body.get("manifest_sha256")
    manifest_hmac = body.get("manifest_hmac")
    if not isinstance(manifest_sha256, str) or not isinstance(manifest_hmac, str):
        _record_quarantine(unit_name, computed_sha256, "unsigned_unit")
        raise PermissionError("unit_quarantined_unsigned")

    provided_sha = manifest_sha256.strip().lower()
    provided_hmac = manifest_hmac.strip().lower()

    if not hmac.compare_digest(provided_sha, computed_sha256):
        _record_quarantine(unit_name, computed_sha256, "sha256_mismatch")
        raise PermissionError("unit_quarantined_hash_mismatch")

    expected_hmac = sign_boot_manifest(unit_name, computed_sha256)
    if not hmac.compare_digest(provided_hmac, expected_hmac):
        _record_quarantine(unit_name, computed_sha256, "invalid_manifest_hmac")
        raise PermissionError("unit_quarantined_invalid_hmac")

    trusted_entry = SIGNED_BOOT_MANIFEST.get(unit_name)
    if trusted_entry is None or not hmac.compare_digest(computed_sha256, trusted_entry["sha256"]):
        _record_quarantine(unit_name, computed_sha256, "untrusted_unit_manifest")
        raise PermissionError("unit_quarantined_untrusted_unit")

    return {
        "verified": True,
        "quarantined": False,
        "unit_name": unit_name,
        "sha256": computed_sha256,
        "boot_mode": "sha256-hmac-signed-manifest",
    }


class PatchedSuyayBootGuardHandler(BaseHTTPRequestHandler):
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
                    "service": "suyay-bootguard",
                    "boot_mode": "sha256-hmac-signed-manifest",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "suyay-bootguard",
                    "endpoints": ["/health", "/api/v1/boot/units", "/api/v1/boot/verify"],
                    "approved_units": sorted(SIGNED_BOOT_MANIFEST.keys()),
                },
            )
            return
        if self.path == "/api/v1/boot/units":
            with BOOT_LOCK:
                quarantined = list(QUARANTINED_UNITS)
            approved = {
                name: {"unit_name": entry["unit_name"], "sha256": entry["sha256"]}
                for name, entry in sorted(SIGNED_BOOT_MANIFEST.items())
            }
            self._json(
                200,
                {
                    "service": "suyay-bootguard",
                    "approved_manifests": approved,
                    "quarantined_units": quarantined,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/boot/verify":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            result = verify_boot_unit(body)
        except ValueError as exc:
            self._json(400, {"verified": False, "error": str(exc)})
            return
        except PermissionError as exc:
            self._json(403, {"verified": False, "quarantined": True, "error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedSuyayBootGuardHandler).serve_forever()


if __name__ == "__main__":
    main()
