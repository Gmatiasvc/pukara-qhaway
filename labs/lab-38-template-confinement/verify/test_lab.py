"""Verificación automatizada del Lab 38: confinamiento de plantillas y escape HTML."""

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


class TestLab38TemplateConfinement(unittest.TestCase):
    def test_baseline_renders_client_template_and_dotted_context(self) -> None:
        vuln = load_mod("lab38_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.ChaskiMailerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["template_mode"], "unconfined-client-template")

            st_r, res = api_req(
                port,
                "POST",
                "/api/v1/notifications/render",
                {
                    "template": "<p>{{recipient_name}} ({{ctx.service}})</p>",
                    "recipient_name": "Ana",
                    "ticket_id": "TCK-101",
                },
            )
            self.assertEqual(st_r, 200)
            self.assertEqual(res["rendered"], "<p>Ana (Chaski Mailer)</p>")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_fixed_templates_allowlist_and_html_escape(self) -> None:
        patch = load_mod("lab38_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.ALLOWED_FIELDS, {"recipient_name", "ticket_id"})
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedChaskiMailerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_bad, err_bad = api_req(
                port,
                "POST",
                "/api/v1/notifications/render",
                {
                    "template": "<p>{{recipient_name}}</p>",
                    "template_id": "ticket_created",
                    "recipient_name": "Ana",
                },
            )
            self.assertEqual(st_bad, 400)
            self.assertEqual(err_bad["error"], "client_templates_forbidden")

            st_unk, err_unk = api_req(
                port,
                "POST",
                "/api/v1/notifications/render",
                {"template_id": "unknown_tpl", "recipient_name": "Ana"},
            )
            self.assertEqual(st_unk, 400)
            self.assertEqual(err_unk["error"], "invalid_template_id")

            st_ok, ok_data = api_req(
                port,
                "POST",
                "/api/v1/notifications/render",
                {
                    "template_id": "ticket_created",
                    "recipient_name": "<script>alert(1)</script>",
                    "ticket_id": "{{placeholder}}",
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", ok_data["rendered"])
            self.assertIn("{{placeholder}}", ok_data["rendered"])
            self.assertNotIn("<script>", ok_data["rendered"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
