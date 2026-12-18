"""Verificación automatizada del Lab 91: ingeniería de telemetría y detección."""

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


def raw_req(
    port: int,
    method: str,
    path: str,
    raw_body: str | None = None,
    content_type: str = "application/json",
) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    headers = {"Content-Type": content_type}
    conn.request(method, path, body=raw_body, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


def api_req(port: int, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    raw_body = json.dumps(body) if body is not None else None
    return raw_req(port, method, path, raw_body=raw_body, content_type="application/json")


class TestLab91TelemetryDetectionEngineering(unittest.TestCase):
    def test_baseline_accepts_freetext_without_redaction_and_ignores_failure_burst(self) -> None:
        vuln = load_mod("lab91_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.QhawariySIEMHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["telemetry_mode"], "unstructured-plaintext-only")

            # Evento nominal en texto libre no activa diagnóstico de brecha
            st_ok, res_ok = raw_req(
                port,
                "POST",
                "/api/v1/siem/ingest",
                "INFO user=analyst-01 action=login_success",
                content_type="text/plain",
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(res_ok["format"], "free-text")
            st_a0, alerts0 = api_req(port, "GET", "/api/v1/siem/alerts")
            self.assertEqual(st_a0, 200)
            self.assertEqual(alerts0["count"], 0)
            self.assertNotIn("detection_gap_diagnostic", alerts0)

            # Ráfaga de 5 eventos fallidos en texto libre con credencial expuesta -> 0 alertas y FLAG en diagnóstico
            for idx in range(5):
                st_f, _ = raw_req(
                    port,
                    "POST",
                    "/api/v1/siem/ingest",
                    f"WARN actor=svc-api attempt={idx} status=401 auth_failed password=pq_demo_secret_{idx}",
                    content_type="text/plain",
                )
                self.assertEqual(st_f, 200)

            st_a1, alerts1 = api_req(port, "GET", "/api/v1/siem/alerts")
            self.assertEqual(st_a1, 200)
            self.assertEqual(alerts1["count"], 0)
            self.assertEqual(alerts1["detection_gap_diagnostic"]["audit_marker"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_strict_json_correlation_id_sliding_window_and_redaction(self) -> None:
        patch = load_mod("lab91_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedQhawariySIEMHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["telemetry_mode"], "structured-sliding-window-siem")

            # 1. Texto libre rechazado con 400
            st_txt, err_txt = raw_req(
                port,
                "POST",
                "/api/v1/siem/ingest",
                "WARN plaintext event without schema",
                content_type="text/plain",
            )
            self.assertEqual(st_txt, 400)
            self.assertEqual(err_txt["error"], "strict_json_required")

            # 2. Ausencia de correlation_id, timestamp sin zona horaria o campos extra -> 422
            for bad_event in (
                {
                    "timestamp": "2026-12-18T10:00:00Z",
                    "actor": "analyst-01",
                    "event_type": "auth_login",
                    "outcome": "failure",
                },
                {
                    "correlation_id": "corr-000001",
                    "timestamp": "2026-12-18T10:00:00",
                    "actor": "analyst-01",
                    "event_type": "auth_login",
                    "outcome": "failure",
                },
                {
                    "correlation_id": "corr-000002",
                    "timestamp": "2026-12-18T10:00:00Z",
                    "actor": "analyst-01",
                    "event_type": "auth_login",
                    "outcome": "success",
                    "unexpected": "nope",
                },
            ):
                st_bad, _ = api_req(port, "POST", "/api/v1/siem/ingest", bad_event)
                self.assertEqual(st_bad, 422)

            # 3. Redacción de credenciales en headers, details y path
            st_red, res_red = api_req(
                port,
                "POST",
                "/api/v1/siem/ingest",
                {
                    "correlation_id": "corr-redact-01",
                    "timestamp": "2026-12-18T10:00:00Z",
                    "actor": "svc-billing",
                    "event_type": "api_request",
                    "outcome": "success",
                    "path": "/api/v1/login?token=pq_demo_inline_tok",
                    "headers": {
                        "Authorization": "Bearer eyJhbGciOiJFZERTQSJ9.cGF5bG9hZA.c2ln",
                        "Cookie": "sid=pq_demo_cookie",
                        "X-Trace": "ok",
                    },
                    "details": {
                        "password": "pq_demo_password_val",
                        "api_key": "pq_demo_api_key_val",
                        "note": "Authorization: Bearer pq_demo_raw_bearer",
                    },
                },
            )
            self.assertEqual(st_red, 200)
            ev = res_red["normalized_event"]
            self.assertEqual(ev["headers"]["Authorization"], "[REDACTED]")
            self.assertEqual(ev["headers"]["Cookie"], "[REDACTED]")
            self.assertEqual(ev["headers"]["X-Trace"], "ok")
            self.assertEqual(ev["details"]["password"], "[REDACTED]")
            self.assertEqual(ev["details"]["api_key"], "[REDACTED]")
            self.assertIn("Bearer [REDACTED]", ev["details"]["note"])
            self.assertIn("token=[REDACTED]", ev["path"])
            self.assertIsNone(res_red["alert_triggered"])

            # 4. Eventos fallidos dispersos fuera de la ventana de 60s NO disparan alerta
            spread_timestamps = [
                "2026-12-18T10:00:00Z",
                "2026-12-18T10:00:35Z",
                "2026-12-18T10:01:10Z",
                "2026-12-18T10:01:45Z",
                "2026-12-18T10:02:20Z",
            ]
            for idx, ts in enumerate(spread_timestamps):
                st_sp, res_sp = api_req(
                    port,
                    "POST",
                    "/api/v1/siem/ingest",
                    {
                        "correlation_id": f"corr-spread-{idx:02d}",
                        "timestamp": ts,
                        "actor": "actor-spread",
                        "event_type": "auth_login",
                        "outcome": "failure",
                        "status_code": 401,
                    },
                )
                self.assertEqual(st_sp, 200)
                self.assertIsNone(res_sp["alert_triggered"])

            # 5. Ráfaga de 5 fallos para actor-burst dentro de 60s -> alerta estructurada al 5to evento
            for idx in range(4):
                st_b, res_b = api_req(
                    port,
                    "POST",
                    "/api/v1/siem/ingest",
                    {
                        "correlation_id": f"corr-burst-{idx:02d}",
                        "timestamp": f"2026-12-18T11:00:{idx * 10:02d}Z",
                        "actor": "actor-burst",
                        "event_type": "auth_login",
                        "outcome": "failure",
                        "status_code": 401,
                    },
                )
                self.assertEqual(st_b, 200)
                self.assertIsNone(res_b["alert_triggered"])

            st_b5, res_b5 = api_req(
                port,
                "POST",
                "/api/v1/siem/ingest",
                {
                    "correlation_id": "corr-burst-04",
                    "timestamp": "2026-12-18T11:00:45Z",
                    "actor": "actor-burst",
                    "event_type": "auth_login",
                    "outcome": "failure",
                    "status_code": 401,
                },
            )
            self.assertEqual(st_b5, 200)
            alert = res_b5["alert_triggered"]
            self.assertIsNotNone(alert)
            self.assertEqual(alert["rule"], "sliding_window_failure_burst")
            self.assertEqual(alert["actor"], "actor-burst")
            self.assertEqual(alert["failure_count"], 5)
            self.assertEqual(
                alert["correlation_ids"],
                ["corr-burst-00", "corr-burst-01", "corr-burst-02", "corr-burst-03", "corr-burst-04"],
            )

            st_alerts, alerts_res = api_req(port, "GET", "/api/v1/siem/alerts?actor=actor-burst")
            self.assertEqual(st_alerts, 200)
            self.assertEqual(alerts_res["count"], 1)

            st_logs, logs_res = api_req(port, "GET", "/api/v1/siem/logs")
            self.assertEqual(st_logs, 200)
            self.assertTrue(logs_res["redacted"])
            serialized_logs = json.dumps(logs_res["logs"])
            self.assertNotIn("pq_demo_password_val", serialized_logs)
            self.assertNotIn("pq_demo_api_key_val", serialized_logs)
            self.assertNotIn("pq_demo_cookie", serialized_logs)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
