"""Kuntur OpenStats — escenario base con microdatos y cuasi-identificadores exactos (k=1)."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_55_formal_anonymization}")


def build_dataset(flag: str = FLAG) -> list[dict]:
    """Construye un conjunto tabular sintético con cuasi-identificadores sin generalizar."""
    return [
        {"zip_code": "15001", "exact_age": 22, "role": "analista", "condition": "hipertension_leve"},
        {"zip_code": "15002", "exact_age": 24, "role": "analista", "condition": "asma_estacional"},
        {"zip_code": "15005", "exact_age": 27, "role": "analista", "condition": "hipertension_leve"},
        {"zip_code": "15008", "exact_age": 29, "role": "analista", "condition": "control_sano"},
        {"zip_code": "15011", "exact_age": 31, "role": "tecnico", "condition": "migrana_cronica"},
        {"zip_code": "15014", "exact_age": 33, "role": "tecnico", "condition": "control_sano"},
        {"zip_code": "15017", "exact_age": 36, "role": "tecnico", "condition": "asma_estacional"},
        {"zip_code": "15019", "exact_age": 38, "role": "tecnico", "condition": "migrana_cronica"},
        {"zip_code": "08002", "exact_age": 41, "role": "operador", "condition": "diabetes_tipo2"},
        {"zip_code": "08005", "exact_age": 44, "role": "operador", "condition": "diabetes_tipo2"},
        {"zip_code": "08008", "exact_age": 48, "role": "operador", "condition": "diabetes_tipo2"},
        {"zip_code": "08021", "exact_age": 52, "role": "auditor", "condition": "hipertension_leve"},
        {"zip_code": "08024", "exact_age": 55, "role": "auditor", "condition": "control_sano"},
        {"zip_code": "04001", "exact_age": 51, "role": "coordinador", "condition": "control_sano"},
        {"zip_code": "04003", "exact_age": 54, "role": "coordinador", "condition": "asma_estacional"},
        {"zip_code": "04007", "exact_age": 58, "role": "coordinador", "condition": "control_sano"},
        # Defecto: registro singleton (k = 1) con cuasi-identificadores exactos que revelan el atributo sensible
        {"zip_code": "15049", "exact_age": 47, "role": "director_general", "condition": flag},
    ]


SYNTHETIC_DATASET = build_dataset()


class OpenStatsHandler(BaseHTTPRequestHandler):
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
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "kuntur-openstats", "anonymization_mode": "raw-quasi-identifiers"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "kuntur-openstats",
                    "endpoints": ["/health", "/api/v1/dataset/export"],
                    "quasi_identifiers": ["zip_code", "exact_age", "role"],
                },
            )
            return
        if self.path == "/api/v1/dataset/export":
            self._json(
                200,
                {
                    "dataset": "kuntur_clinical_summary_v1",
                    "count": len(SYNTHETIC_DATASET),
                    "rows": SYNTHETIC_DATASET,
                },
            )
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), OpenStatsHandler).serve_forever()


if __name__ == "__main__":
    main()
