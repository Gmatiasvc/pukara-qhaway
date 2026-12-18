"""Verificación automatizada del Lab 45: codificación contextual y validación de esquema URL."""

import http.client
import importlib.util
import json
from pathlib import Path
import re
import threading
import unittest
import urllib.parse

LAB_DIR = Path(__file__).resolve().parent.parent


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def http_get(port: int, path: str) -> tuple[int, str, dict[str, str]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    conn.request("GET", path)
    resp = conn.getresponse()
    body = resp.read().decode("utf-8")
    headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, body, headers


class TestLab45ContextualOutputEncoding(unittest.TestCase):
    def test_baseline_renders_raw_html_attribute_and_unsafe_scheme(self) -> None:
        vuln = load_mod("lab45_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.QhawariyViewerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_cfg, raw_cfg, _ = http_get(port, "/api/v1/config/debug")
            self.assertEqual(st_cfg, 200)
            cfg = json.loads(raw_cfg)
            self.assertEqual(cfg["policy_mode"], "raw-interpolation")
            self.assertIn("PQ{", cfg["flag"])

            q = urllib.parse.urlencode(
                {
                    "title": '<img src=x onerror="test">"</script>',
                    "link": "javascript:void(0)",
                }
            )
            st_card, html_body, _ = http_get(port, f"/api/v1/card?{q}")
            self.assertEqual(st_card, 200)
            self.assertIn('<h2><img src=x onerror="test">"</script></h2>', html_body)
            self.assertIn('href="javascript:void(0)"', html_body)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_encodes_contexts_and_enforces_http_https_schemes(self) -> None:
        patch = load_mod("lab45_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.ALLOWED_SCHEMES, {"https", "http"})
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedQhawariyViewerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_cfg, raw_cfg, _ = http_get(port, "/api/v1/config/debug")
            self.assertEqual(st_cfg, 200)
            cfg = json.loads(raw_cfg)
            self.assertEqual(cfg["policy_mode"], "contextual-encoding")
            self.assertNotIn("flag", cfg)

            raw_title = 'Informe "Qhawariy" </script><svg onload=x>'
            q_ok = urllib.parse.urlencode(
                {
                    "title": raw_title,
                    "link": "https://viewer.qhawariy.local/item?id=7&v=1",
                }
            )
            st_ok, html_body, _ = http_get(port, f"/api/v1/card?{q_ok}")
            self.assertEqual(st_ok, 200)
            self.assertNotIn("<svg", html_body)
            self.assertIn("&lt;svg onload=x&gt;", html_body)
            self.assertIn("data-title=\"Informe &quot;Qhawariy&quot;", html_body)

            match = re.search(
                r'<script id="card-state" type="application/json">(.*?)</script>',
                html_body,
                re.DOTALL,
            )
            self.assertIsNotNone(match)
            embedded_raw = match.group(1)
            self.assertNotIn("</script>", embedded_raw)
            self.assertIn("\\u003c", embedded_raw)
            parsed_embedded = json.loads(embedded_raw)
            self.assertEqual(parsed_embedded["title"], raw_title)

            for bad_link in (
                "javascript:alert(1)",
                "data:text/html,demo",
                "vbscript:msgbox(1)",
                "/relative/only",
            ):
                q_bad = urllib.parse.urlencode({"title": "Normal", "link": bad_link})
                st_bad, err_raw, _ = http_get(port, f"/api/v1/card?{q_bad}")
                self.assertEqual(st_bad, 400)
                self.assertEqual(json.loads(err_raw)["error"], "disallowed_url_scheme")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
