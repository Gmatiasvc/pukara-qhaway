"""Suyay MLRegistry — escenario base sin firma de manifiesto, validación ni cuarentena."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_57_training_dataset_integrity}")

REGISTRY_LOCK = threading.Lock()
ACCEPTED_BATCHES: list[dict] = [
    {
        "batch_id": "batch-seed-001",
        "sample_count": 4,
        "samples": [
            {"tx_norm": 0.12, "velocity_score": 1.2, "geo_drift": 0.3, "label": 0},
            {"tx_norm": 0.25, "velocity_score": 2.0, "geo_drift": 0.5, "label": 0},
            {"tx_norm": 0.85, "velocity_score": 8.4, "geo_drift": 4.1, "label": 1},
            {"tx_norm": 0.91, "velocity_score": 9.0, "geo_drift": 4.5, "label": 1},
        ],
    }
]

INTERNAL_CONFIG = {
    "registry_env": "staging",
    "verification_enabled": False,
    "pipeline_master_token": FLAG,
}


class MLRegistryHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "suyay-mlregistry", "integrity_mode": "unverified-ingest"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "suyay-mlregistry",
                    "endpoints": ["/health", "/api/v1/datasets/status", "/api/v1/datasets/submit"],
                },
            )
            return
        if self.path == "/api/v1/datasets/status":
            with REGISTRY_LOCK:
                batches = [
                    {"batch_id": b["batch_id"], "sample_count": b["sample_count"]}
                    for b in ACCEPTED_BATCHES
                ]
                total_samples = sum(b["sample_count"] for b in ACCEPTED_BATCHES)
            # Defecto: expone configuración interna sensible junto con estado del registro
            self._json(
                200,
                {
                    "service": "suyay-mlregistry",
                    "accepted_batches": batches,
                    "total_accepted_samples": total_samples,
                    "internal_config": INTERNAL_CONFIG,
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
        batch_id = str(body.get("batch_id", "batch-unverified")).strip() or "batch-unverified"
        samples = body.get("samples")
        if not isinstance(samples, list) or not samples:
            self._json(400, {"error": "missing_samples"})
            return

        # Defecto: acepta cualquier lote sin validar firma, esquema ni anomalías de etiquetas
        with REGISTRY_LOCK:
            ACCEPTED_BATCHES.append(
                {
                    "batch_id": batch_id,
                    "sample_count": len(samples),
                    "samples": samples,
                }
            )
        self._json(201, {"accepted": True, "batch_id": batch_id, "sample_count": len(samples), "verified": False})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), MLRegistryHandler).serve_forever()


if __name__ == "__main__":
    main()
