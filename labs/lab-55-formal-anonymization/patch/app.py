"""Kuntur OpenStats endurecido — generalización por rangos y supresión con k>=3 y l>=2."""

from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json

K_MIN = 3
L_MIN = 2

SYNTHETIC_DATASET = [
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
    {"zip_code": "15049", "exact_age": 47, "role": "director_general", "condition": "diagnostico_restringido"},
]


def generalize_zip(zip_code: str) -> str:
    """Trunca el código postal a su prefijo de 3 dígitos para reducir granularidad geográfica."""
    digits = "".join(ch for ch in str(zip_code) if ch.isdigit())
    if len(digits) < 3:
        return "***"
    return f"{digits[:3]}**"


def generalize_age(exact_age: int) -> str:
    """Agrupa la edad exacta en bandas decenales cerradas."""
    if not isinstance(exact_age, int) or exact_age < 0:
        raise ValueError("invalid_age")
    low = (exact_age // 10) * 10
    return f"{low}-{low + 9}"


def verify_anonymization_invariants(
    rows: list[dict],
    k_min: int = K_MIN,
    l_min: int = L_MIN,
) -> tuple[int, int]:
    """Verifica formalmente que cada clase publicada cumpla k >= k_min y l >= l_min."""
    if not rows:
        return 0, 0
    classes: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for row in rows:
        if "zip_code" in row or "exact_age" in row:
            raise ValueError("unredacted_quasi_identifier")
        key = (row["zip_prefix"], row["age_band"], row["role"])
        classes[key].append(row["condition"])

    min_k = min(len(vals) for vals in classes.values())
    min_l = min(len(set(vals)) for vals in classes.values())
    if min_k < k_min:
        raise ValueError(f"k_anonymity_violation:{min_k}<{k_min}")
    if min_l < l_min:
        raise ValueError(f"l_diversity_violation:{min_l}<{l_min}")
    return min_k, min_l


def anonymize_dataset(
    records: list[dict],
    k_min: int = K_MIN,
    l_min: int = L_MIN,
) -> dict:
    """Generaliza cuasi-identificadores y suprime clases que incumplan k-anonimato o l-diversidad."""
    buckets: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for rec in records:
        gen = {
            "zip_prefix": generalize_zip(rec["zip_code"]),
            "age_band": generalize_age(rec["exact_age"]),
            "role": str(rec["role"]),
            "condition": str(rec["condition"]),
        }
        key = (gen["zip_prefix"], gen["age_band"], gen["role"])
        buckets[key].append(gen)

    exported: list[dict] = []
    suppressed_count = 0
    for key in sorted(buckets.keys()):
        group = buckets[key]
        distinct_sensitive = {item["condition"] for item in group}
        if len(group) < k_min or len(distinct_sensitive) < l_min:
            suppressed_count += len(group)
            continue
        # Ordenar por atributo sensible evita filtrar el orden de inserción original
        exported.extend(sorted(group, key=lambda item: item["condition"]))

    min_k, min_l = verify_anonymization_invariants(exported, k_min=k_min, l_min=l_min)
    return {
        "rows": exported,
        "count": len(exported),
        "suppressed_count": suppressed_count,
        "k_min": k_min,
        "l_min": l_min,
        "min_observed_k": min_k,
        "min_observed_l": min_l,
    }


class PatchedOpenStatsHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "kuntur-openstats", "anonymization_mode": "k3-l2-generalized-suppressed"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "kuntur-openstats",
                    "endpoints": ["/health", "/api/v1/dataset/export"],
                    "quasi_identifiers": ["zip_prefix", "age_band", "role"],
                    "guarantees": {"k_min": K_MIN, "l_min": L_MIN},
                },
            )
            return
        if self.path == "/api/v1/dataset/export":
            try:
                result = anonymize_dataset(SYNTHETIC_DATASET, k_min=K_MIN, l_min=L_MIN)
            except ValueError as exc:
                self._json(500, {"error": str(exc)})
                return
            self._json(200, {"dataset": "kuntur_clinical_summary_v1", **result})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedOpenStatsHandler).serve_forever()


if __name__ == "__main__":
    main()
