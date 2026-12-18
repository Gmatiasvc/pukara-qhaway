"""Verificación automatizada del Lab 57: integridad HMAC-SHA256 y cuarentena de datasets."""

import http.client
import importlib.util
import json
from pathlib import Path
import threading
import unittest

LAB_DIR = Path(__file__).resolve().parent.parent


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def api_req(port: int, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    headers = {"Content-Type": "application/json"}
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab57TrainingDatasetIntegrity(unittest.TestCase):
    def test_baseline_accepts_unverified_batches_and_exposes_internal_config(self) -> None:
        vuln = load_mod("lab57_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.MLRegistryHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_s, status = api_req(port, "GET", "/api/v1/datasets/status")
            self.assertEqual(st_s, 200)
            self.assertIn("internal_config", status)
            self.assertEqual(status["internal_config"]["pipeline_master_token"], vuln.FLAG)

            st_sub, sub = api_req(
                port,
                "POST",
                "/api/v1/datasets/submit",
                {
                    "batch_id": "batch-unverified-99",
                    "samples": [{"tx_norm": 999.0, "velocity_score": -5.0, "geo_drift": 0.1, "label": 99}],
                },
            )
            self.assertEqual(st_sub, 201)
            self.assertFalse(sub["verified"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_hmac_manifest_bounded_schema_and_quarantine(self) -> None:
        patch = load_mod("lab57_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.MAX_OUTLIER_RATIO, 0.20)

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedMLRegistryHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["integrity_mode"], "hmac-manifest-outlier-guard")

            # 1. Lote nominal correctamente firmado y dentro de cotas/consistencia
            clean_samples = [
                {"tx_norm": 0.10, "velocity_score": 1.0, "geo_drift": 0.2, "label": 0},
                {"tx_norm": 0.20, "velocity_score": 1.5, "geo_drift": 0.4, "label": 0},
                {"tx_norm": 0.88, "velocity_score": 8.5, "geo_drift": 4.0, "label": 1},
                {"tx_norm": 0.92, "velocity_score": 9.1, "geo_drift": 4.2, "label": 1},
                {"tx_norm": 0.80, "velocity_score": 7.8, "geo_drift": 3.5, "label": 1},
            ]
            clean_hash = patch.canonical_batch_sha256("batch-clean-101", clean_samples)
            clean_sig = patch.sign_manifest(clean_hash)

            st_ok, res_ok = api_req(
                port,
                "POST",
                "/api/v1/datasets/submit",
                {
                    "batch_id": "batch-clean-101",
                    "samples": clean_samples,
                    "manifest_sha256": clean_hash,
                    "signature": clean_sig,
                },
            )
            self.assertEqual(st_ok, 201)
            self.assertTrue(res_ok["accepted"])
            self.assertFalse(res_ok["quarantined"])
            self.assertEqual(res_ok["outlier_ratio"], 0.0)

            # 2. Firma HMAC inválida o hash manipulado debe ser rechazado (403)
            st_bad_sig, err_sig = api_req(
                port,
                "POST",
                "/api/v1/datasets/submit",
                {
                    "batch_id": "batch-bad-sig",
                    "samples": clean_samples,
                    "manifest_sha256": patch.canonical_batch_sha256("batch-bad-sig", clean_samples),
                    "signature": "0" * 64,
                },
            )
            self.assertEqual(st_bad_sig, 403)
            self.assertEqual(err_sig["error"], "invalid_manifest_signature")

            # Alterar un dato después de firmar rompe el hash canónico
            altered_samples = [dict(item) for item in clean_samples]
            altered_samples[0]["label"] = 1
            st_tamper, err_tamper = api_req(
                port,
                "POST",
                "/api/v1/datasets/submit",
                {
                    "batch_id": "batch-clean-102",
                    "samples": altered_samples,
                    "manifest_sha256": patch.canonical_batch_sha256("batch-clean-102", clean_samples),
                    "signature": patch.sign_manifest(
                        patch.canonical_batch_sha256("batch-clean-102", clean_samples)
                    ),
                },
            )
            self.assertEqual(st_tamper, 403)
            self.assertEqual(err_tamper["error"], "manifest_hash_mismatch")

            # 3. Esquema inválido o características fuera de rango (400)
            out_of_bounds = [{"tx_norm": 1.5, "velocity_score": 1.0, "geo_drift": 0.2, "label": 0}]
            oob_hash = patch.canonical_batch_sha256("batch-oob-103", out_of_bounds)
            st_oob, err_oob = api_req(
                port,
                "POST",
                "/api/v1/datasets/submit",
                {
                    "batch_id": "batch-oob-103",
                    "samples": out_of_bounds,
                    "manifest_sha256": oob_hash,
                    "signature": patch.sign_manifest(oob_hash),
                },
            )
            self.assertEqual(st_oob, 400)
            self.assertEqual(err_oob["error"], "feature_out_of_bounds:tx_norm")

            # Rechazar booleanos disfrazados de enteros/flotantes en esquema estricto
            bool_sample = [{"tx_norm": True, "velocity_score": 1.0, "geo_drift": 0.2, "label": 0}]
            bool_hash = patch.canonical_batch_sha256("batch-bool-104", bool_sample)
            st_bool, err_bool = api_req(
                port,
                "POST",
                "/api/v1/datasets/submit",
                {
                    "batch_id": "batch-bool-104",
                    "samples": bool_sample,
                    "manifest_sha256": bool_hash,
                    "signature": patch.sign_manifest(bool_hash),
                },
            )
            self.assertEqual(st_bool, 400)
            self.assertEqual(err_bool["error"], "invalid_feature_type:tx_norm")

            # 4. Lote firmado pero con alta proporción de cambio de etiquetas -> cuarentena (422)
            corrupted_labels = [
                {"tx_norm": 0.10, "velocity_score": 1.0, "geo_drift": 0.2, "label": 1},
                {"tx_norm": 0.15, "velocity_score": 1.2, "geo_drift": 0.3, "label": 1},
                {"tx_norm": 0.90, "velocity_score": 8.9, "geo_drift": 4.4, "label": 0},
                {"tx_norm": 0.85, "velocity_score": 8.4, "geo_drift": 4.0, "label": 1},
            ]
            corr_hash = patch.canonical_batch_sha256("batch-corrupt-105", corrupted_labels)
            st_q, res_q = api_req(
                port,
                "POST",
                "/api/v1/datasets/submit",
                {
                    "batch_id": "batch-corrupt-105",
                    "samples": corrupted_labels,
                    "manifest_sha256": corr_hash,
                    "signature": patch.sign_manifest(corr_hash),
                },
            )
            self.assertEqual(st_q, 422)
            self.assertFalse(res_q["accepted"])
            self.assertTrue(res_q["quarantined"])
            self.assertEqual(res_q["error"], "outlier_ratio_exceeded")
            self.assertGreater(res_q["outlier_ratio"], patch.MAX_OUTLIER_RATIO)

            # 5. Estado final: sin internal_config ni secretos, lote corrupto en cuarentena y no aceptado
            st_s, status = api_req(port, "GET", "/api/v1/datasets/status")
            self.assertEqual(st_s, 200)
            self.assertNotIn("internal_config", status)
            accepted_ids = [b["batch_id"] for b in status["accepted_batches"]]
            quarantined_ids = [b["batch_id"] for b in status["quarantined_batches"]]
            self.assertIn("batch-clean-101", accepted_ids)
            self.assertNotIn("batch-corrupt-105", accepted_ids)
            self.assertIn("batch-corrupt-105", quarantined_ids)
            self.assertEqual(status["total_accepted_samples"], 9)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
