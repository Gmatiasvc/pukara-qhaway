"""Verificación automatizada del Lab 76: detección estadística de tráfico periódico por CV."""

import http.client
import importlib.util
import json
from pathlib import Path
import statistics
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


class TestLab76PeriodicTrafficDetection(unittest.TestCase):
    def test_baseline_checks_only_volume_for_nominal_and_irregular_egress(self) -> None:
        vuln = load_mod("lab76_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.QhawariyFlowAnalyzerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["detector_mode"], "volume-threshold-only")

            st_ok, res_ok = api_req(
                port,
                "POST",
                "/api/v1/telemetry/egress",
                {
                    "destination_host": "telemetry.pukara.local",
                    "timestamps": [1000, 1060, 1120, 1180],
                    "total_bytes": 1024,
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["allowed"])
            self.assertFalse(res_ok["alert"])
            self.assertNotIn("detection_gap_diagnostic", res_ok)

            st_irreg, res_irreg = api_req(
                port,
                "POST",
                "/api/v1/telemetry/egress",
                {
                    "destination_host": "cdn.partner.example",
                    "timestamps": [1000, 1005, 1110, 1125, 1450],
                    "total_bytes": 2048,
                },
            )
            self.assertEqual(st_irreg, 200)
            self.assertTrue(res_irreg["allowed"])
            self.assertNotIn("detection_gap_diagnostic", res_irreg)

            st_vol, err_vol = api_req(
                port,
                "POST",
                "/api/v1/telemetry/egress",
                {
                    "destination_host": "cdn.partner.example",
                    "timestamps": [1000, 1005, 1110, 1125],
                    "total_bytes": vuln.VOLUME_LIMIT_BYTES + 1,
                },
            )
            self.assertEqual(st_vol, 403)
            self.assertEqual(err_vol["error"], "volume_threshold_exceeded")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_computes_cv_and_blocks_periodic_unapproved_egress(self) -> None:
        patch = load_mod("lab76_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))
        self.assertEqual(patch.CV_THRESHOLD, 0.15)

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedQhawariyFlowAnalyzerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["detector_mode"], "cv-periodic-egress-guard")

            # 1. Servicio periódico aprobado (NTP) -> permitido sin alerta
            ntp_ts = [1000, 1060, 1121, 1180, 1240]
            st_ntp, res_ntp = api_req(
                port,
                "POST",
                "/api/v1/telemetry/egress",
                {
                    "destination_host": "ntp.pukara.local",
                    "timestamps": ntp_ts,
                    "bytes_per_event": [96, 96, 96, 96, 96],
                },
            )
            self.assertEqual(st_ntp, 200)
            self.assertTrue(res_ntp["allowed"])
            self.assertFalse(res_ntp["alert"])
            self.assertEqual(res_ntp["classification"], "approved_periodic_service")
            self.assertLess(res_ntp["cv"], patch.CV_THRESHOLD)

            # 2. Destino externo no periódico (CV >= 0.15) dentro de volumen -> permitido
            irreg_ts = [1000, 1004, 1095, 1110, 1380]
            st_irreg, res_irreg = api_req(
                port,
                "POST",
                "/api/v1/telemetry/egress",
                {
                    "destination_host": "api.partner.example",
                    "timestamps": irreg_ts,
                    "total_bytes": 4096,
                },
            )
            self.assertEqual(st_irreg, 200)
            self.assertTrue(res_irreg["allowed"])
            self.assertFalse(res_irreg["alert"])
            self.assertEqual(res_irreg["classification"], "non_periodic_egress")
            self.assertGreaterEqual(res_irreg["cv"], patch.CV_THRESHOLD)

            # 3. Tráfico periódico de bajo CV (< 0.15) hacia host fuera de ALLOWED_EGRESS_HOSTS -> 403 y alerta
            periodic_ts = [1000, 1060, 1120, 1182, 1241]
            expected_intervals = [60, 60, 62, 59]
            expected_mean = statistics.mean(expected_intervals)
            expected_stdev = statistics.stdev(expected_intervals)
            expected_cv = expected_stdev / expected_mean

            st_blk, err_blk = api_req(
                port,
                "POST",
                "/api/v1/telemetry/egress",
                {
                    "destination_host": "sync-node.example",
                    "timestamps": periodic_ts,
                    "total_bytes": 640,
                },
            )
            self.assertEqual(st_blk, 403)
            self.assertFalse(err_blk["allowed"])
            self.assertTrue(err_blk["alert"])
            self.assertEqual(err_blk["reason"], "anomalous_periodic_egress")
            self.assertAlmostEqual(err_blk["mean_interval_s"], expected_mean, places=5)
            self.assertAlmostEqual(err_blk["stdev_interval_s"], expected_stdev, places=5)
            self.assertAlmostEqual(err_blk["cv"], expected_cv, places=5)
            self.assertLess(err_blk["cv"], patch.CV_THRESHOLD)

            # 4. Exceso de volumen también bloquea -> 403
            st_vol, err_vol = api_req(
                port,
                "POST",
                "/api/v1/telemetry/egress",
                {
                    "destination_host": "api.partner.example",
                    "timestamps": irreg_ts,
                    "total_bytes": patch.VOLUME_LIMIT_BYTES + 100,
                },
            )
            self.assertEqual(st_vol, 403)
            self.assertEqual(err_vol["reason"], "egress_volume_exceeded")

            # 5. Series inválidas o insuficientes -> 400
            for bad_body in (
                {"destination_host": "api.partner.example", "timestamps": [10, 20], "total_bytes": 100},
                {"destination_host": "api.partner.example", "timestamps": [10, 10, 10], "total_bytes": 100},
                {"destination_host": "api.partner.example", "timestamps": [True, 20, 30], "total_bytes": 100},
                {"destination_host": "", "timestamps": [10, 20, 30], "total_bytes": 100},
            ):
                st_bad, _ = api_req(port, "POST", "/api/v1/telemetry/egress", bad_body)
                self.assertEqual(st_bad, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
