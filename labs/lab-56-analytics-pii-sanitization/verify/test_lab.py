"""Verificación automatizada del Lab 56: saneamiento PII y seudonimización HMAC en telemetría."""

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


def api_req(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=req_headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab56AnalyticsPiiSanitization(unittest.TestCase):
    def test_baseline_persists_and_exposes_raw_pii_and_tokens(self) -> None:
        vuln = load_mod("lab56_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.TelemetryHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st, data = api_req(port, "GET", "/api/v1/telemetry/events")
            self.assertEqual(st, 200)
            serialized = json.dumps(data)
            self.assertIn("ana.quispe@mayu.example", serialized)
            self.assertIn("DNI-00012345", serialized)
            self.assertIn(vuln.FLAG, serialized)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_sanitizes_before_persistence_and_drops_forbidden_fields(self) -> None:
        patch = load_mod("lab56_patch", LAB_DIR / "patch" / "app.py")

        # Verificar determinismo del seudónimo HMAC e idempotencia del saneamiento
        tok_a = patch.pseudonymize("email", "demo.user@mayu.example")
        tok_b = patch.pseudonymize("email", "demo.user@mayu.example")
        self.assertEqual(tok_a, tok_b)
        self.assertRegex(tok_a, r"^tok_[0-9a-f]{16}$")

        once = patch.sanitize_text("user demo.user@mayu.example con DNI-00055443")
        twice = patch.sanitize_text(once)
        self.assertEqual(once, twice)
        self.assertIn(tok_a, once)

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedTelemetryHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["sanitization_mode"], "hmac-pseudonymized-pipeline")

            # Ingerir evento con correo, documento, token embebido y cabeceras/campos prohibidos
            st_in, ack = api_req(
                port,
                "POST",
                "/api/v1/telemetry/ingest",
                {
                    "service": "checkout-api",
                    "action": "payment_check",
                    "message": "Cliente lucia.paz@mayu.example DNI-00077665 uso Bearer secret_demo_token_abc123",
                    "raw_token": "sk_live_secret_999111",
                    "cookie": "session=abc123xyz",
                    "headers": {
                        "Authorization": "Bearer header_secret_xyz987",
                        "X-Api-Key": "key_secret_123",
                        "X-Trace-Id": "trace-204",
                    },
                },
                headers={"Authorization": "Bearer http_header_secret_456"},
            )
            self.assertEqual(st_in, 202)
            self.assertTrue(ack["sanitized"])

            # Verificar tanto almacenamiento en memoria como respuesta HTTP
            st_ev, events_resp = api_req(port, "GET", "/api/v1/telemetry/events")
            self.assertEqual(st_ev, 200)
            self.assertTrue(events_resp["sanitized"])

            for source in (patch.EVENTS, events_resp["events"]):
                serialized = json.dumps(source, ensure_ascii=False)
                for forbidden_val in (
                    "ana.quispe@mayu.example",
                    "carlos.mendoza@mayu.example",
                    "lucia.paz@mayu.example",
                    "DNI-00012345",
                    "00098765",
                    "DNI-00077665",
                    "pq_demo_synthetic_secret_token",
                    "tok_live_demo_99887766",
                    "secret_demo_token_abc123",
                    "sk_live_secret_999111",
                    "session=abc123xyz",
                    "header_secret_xyz987",
                    "key_secret_123",
                    "http_header_secret_456",
                ):
                    self.assertNotIn(forbidden_val, serialized)

                self.assertIn("tok_", serialized)
                last_ev = source[-1]
                self.assertNotIn("raw_token", last_ev)
                self.assertNotIn("cookie", last_ev)
                self.assertNotIn("Authorization", last_ev.get("headers", {}))
                self.assertNotIn("X-Api-Key", last_ev.get("headers", {}))
                self.assertEqual(last_ev["headers"]["X-Trace-Id"], "trace-204")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
