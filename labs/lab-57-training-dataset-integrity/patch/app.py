"""Suyay MLRegistry endurecido — manifiesto HMAC-SHA256, esquema acotado y cuarentena."""

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
import re
import threading

MANIFEST_HMAC_KEY = os.environ.get(
    "SUYAY_MANIFEST_KEY", "pq_demo_suyay_mlregistry_hmac_2026_v1"
).encode("utf-8")

BATCH_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{3,48}$")
MAX_OUTLIER_RATIO = 0.20
MAX_SAMPLES_PER_BATCH = 500
DECISION_THRESHOLD = 0.50

FEATURE_BOUNDS: dict[str, tuple[float, float]] = {
    "tx_norm": (0.0, 1.0),
    "velocity_score": (0.0, 10.0),
    "geo_drift": (0.0, 5.0),
}
ALLOWED_LABELS = {0, 1}
REQUIRED_SAMPLE_KEYS = set(FEATURE_BOUNDS.keys()) | {"label"}


def canonical_batch_sha256(batch_id: str, samples: list[dict]) -> str:
    """Calcula el hash SHA-256 sobre la serialización JSON canónica del lote."""
    payload = {"batch_id": batch_id, "samples": samples}
    canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def sign_manifest(manifest_sha256: str) -> str:
    """Firma con HMAC-SHA256 el resumen SHA-256 canónico del lote."""
    return hmac.new(MANIFEST_HMAC_KEY, manifest_sha256.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_manifest_signature(batch_id: str, samples: list[dict], manifest_sha256: object, signature: object) -> str:
    """Verifica la integridad canónica y autenticidad HMAC-SHA256 del manifiesto."""
    if not isinstance(manifest_sha256, str) or not isinstance(signature, str):
        raise ValueError("missing_manifest_signature")
    expected_hash = canonical_batch_sha256(batch_id, samples)
    if not hmac.compare_digest(manifest_sha256.strip().lower(), expected_hash):
        raise ValueError("manifest_hash_mismatch")
    expected_sig = sign_manifest(expected_hash)
    if not hmac.compare_digest(signature.strip().lower(), expected_sig):
        raise ValueError("invalid_manifest_signature")
    return expected_hash


def validate_sample_schema(sample: object) -> dict:
    """Valida esquema estricto, tipos numéricos finitos y cotas permitidas por característica."""
    if not isinstance(sample, dict):
        raise ValueError("sample_must_be_object")
    if set(sample.keys()) != REQUIRED_SAMPLE_KEYS:
        raise ValueError("invalid_sample_keys")

    cleaned: dict[str, float | int] = {}
    for feature, (low, high) in FEATURE_BOUNDS.items():
        raw_val = sample[feature]
        if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
            raise ValueError(f"invalid_feature_type:{feature}")
        val = float(raw_val)
        if not math.isfinite(val) or val < low or val > high:
            raise ValueError(f"feature_out_of_bounds:{feature}")
        cleaned[feature] = val

    raw_label = sample["label"]
    if isinstance(raw_label, bool) or not isinstance(raw_label, int) or raw_label not in ALLOWED_LABELS:
        raise ValueError("invalid_label")
    cleaned["label"] = raw_label
    return cleaned


def compute_label_outlier_ratio(samples: list[dict]) -> float:
    """Calcula la proporción de registros cuyas etiquetas divergen de la referencia estadística."""
    mismatches = 0
    for sample in samples:
        risk_score = (
            0.5 * sample["tx_norm"]
            + 0.3 * (sample["velocity_score"] / 10.0)
            + 0.2 * (sample["geo_drift"] / 5.0)
        )
        expected_label = 1 if risk_score >= DECISION_THRESHOLD else 0
        if sample["label"] != expected_label:
            mismatches += 1
    return mismatches / len(samples)


_SEED_SAMPLES = [
    {"tx_norm": 0.12, "velocity_score": 1.2, "geo_drift": 0.3, "label": 0},
    {"tx_norm": 0.25, "velocity_score": 2.0, "geo_drift": 0.5, "label": 0},
    {"tx_norm": 0.85, "velocity_score": 8.4, "geo_drift": 4.1, "label": 1},
    {"tx_norm": 0.91, "velocity_score": 9.0, "geo_drift": 4.5, "label": 1},
]
_SEED_HASH = canonical_batch_sha256("batch-seed-001", _SEED_SAMPLES)

REGISTRY_LOCK = threading.Lock()
ACCEPTED_BATCHES: list[dict] = [
    {
        "batch_id": "batch-seed-001",
        "manifest_sha256": _SEED_HASH,
        "sample_count": len(_SEED_SAMPLES),
        "outlier_ratio": compute_label_outlier_ratio(_SEED_SAMPLES),
        "samples": _SEED_SAMPLES,
    }
]
QUARANTINED_BATCHES: list[dict] = []


class PatchedMLRegistryHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "suyay-mlregistry", "integrity_mode": "hmac-manifest-outlier-guard"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "suyay-mlregistry",
                    "endpoints": ["/health", "/api/v1/datasets/status", "/api/v1/datasets/submit"],
                    "feature_bounds": FEATURE_BOUNDS,
                    "max_outlier_ratio": MAX_OUTLIER_RATIO,
                },
            )
            return
        if self.path == "/api/v1/datasets/status":
            with REGISTRY_LOCK:
                accepted = [
                    {
                        "batch_id": b["batch_id"],
                        "manifest_sha256": b["manifest_sha256"],
                        "sample_count": b["sample_count"],
                        "outlier_ratio": b["outlier_ratio"],
                    }
                    for b in ACCEPTED_BATCHES
                ]
                quarantined = list(QUARANTINED_BATCHES)
                total_samples = sum(b["sample_count"] for b in ACCEPTED_BATCHES)
            self._json(
                200,
                {
                    "service": "suyay-mlregistry",
                    "verification_mode": "hmac-sha256-manifest+schema+quarantine",
                    "max_outlier_ratio": MAX_OUTLIER_RATIO,
                    "accepted_batches": accepted,
                    "quarantined_batches": quarantined,
                    "total_accepted_samples": total_samples,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/datasets/submit":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        batch_id = body.get("batch_id")
        samples = body.get("samples")
        if not isinstance(batch_id, str) or not BATCH_ID_RE.match(batch_id):
            self._json(400, {"error": "invalid_batch_id"})
            return
        if not isinstance(samples, list) or not samples or len(samples) > MAX_SAMPLES_PER_BATCH:
            self._json(400, {"error": "invalid_samples_container"})
            return

        # 1. Validar esquema numérico acotado antes o después? Primero validar esquema de dict para canonicalización segura
        try:
            validated_samples = [validate_sample_schema(item) for item in samples]
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return

        # 2. Verificar hash canónico SHA-256 y firma HMAC-SHA256 sobre los datos recibidos
        try:
            manifest_hash = verify_manifest_signature(
                batch_id,
                samples,
                body.get("manifest_sha256"),
                body.get("signature"),
            )
        except ValueError as exc:
            self._json(403, {"error": str(exc)})
            return

        # 3. Evaluar proporción de etiquetas inconsistentes y poner en cuarentena si supera MAX_OUTLIER_RATIO
        outlier_ratio = round(compute_label_outlier_ratio(validated_samples), 4)
        if outlier_ratio > MAX_OUTLIER_RATIO:
            with REGISTRY_LOCK:
                QUARANTINED_BATCHES.append(
                    {
                        "batch_id": batch_id,
                        "manifest_sha256": manifest_hash,
                        "sample_count": len(validated_samples),
                        "outlier_ratio": outlier_ratio,
                        "reason": "label_flip_ratio_exceeded",
                    }
                )
            self._json(
                422,
                {
                    "accepted": False,
                    "quarantined": True,
                    "error": "outlier_ratio_exceeded",
                    "outlier_ratio": outlier_ratio,
                    "max_outlier_ratio": MAX_OUTLIER_RATIO,
                },
            )
            return

        with REGISTRY_LOCK:
            if any(b["batch_id"] == batch_id for b in ACCEPTED_BATCHES):
                self._json(409, {"error": "duplicate_batch_id"})
                return
            ACCEPTED_BATCHES.append(
                {
                    "batch_id": batch_id,
                    "manifest_sha256": manifest_hash,
                    "sample_count": len(validated_samples),
                    "outlier_ratio": outlier_ratio,
                    "samples": validated_samples,
                }
            )
        self._json(
            201,
            {
                "accepted": True,
                "quarantined": False,
                "batch_id": batch_id,
                "manifest_sha256": manifest_hash,
                "sample_count": len(validated_samples),
                "outlier_ratio": outlier_ratio,
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedMLRegistryHandler).serve_forever()


if __name__ == "__main__":
    main()
