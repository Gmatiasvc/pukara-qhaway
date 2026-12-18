"""Verificación automatizada del Lab 34: ejecución aislada con argv estructurado."""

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


def api_req(port: int, method: str, path: str, body: object = None) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    headers = {"Content-Type": "application/json"}
    raw_body = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw_body, headers=headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab34IsolatedSubprocessArgs(unittest.TestCase):
    def test_baseline_dispatches_nominal_command_and_splits_segments(self) -> None:
        vuln = load_mod("lab34_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.PukaNetCheckHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["exec_mode"], "unconfined-shell-string")

            st_ok, ok_data = api_req(
                port,
                "POST",
                "/api/v1/diag/run",
                {"command": "ping-check api.pukara.local"},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_data["mode"], "shell-string-dispatch")
            self.assertIn("PING api.pukara.local", ok_data["output"])

            st_multi, multi_data = api_req(
                port,
                "POST",
                "/api/v1/diag/run",
                {"command": "ping-check node1.pukara.local; dns-check node2.pukara.local"},
            )
            self.assertEqual(st_multi, 200)
            self.assertEqual(len(multi_data["segments"]), 2)
            self.assertEqual([s["tool"] for s in multi_data["segments"]], ["ping-check", "dns-check"])

            st_empty, _ = api_req(port, "POST", "/api/v1/diag/run", {"command": "   "})
            self.assertEqual(st_empty, 400)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_structured_argv_allowlist_and_host_regex(self) -> None:
        patch = load_mod("lab34_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.ALLOWED_TOOLS, {"ping-check", "dns-check"})
        self.assertFalse(hasattr(patch, "FLAG"))
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedPukaNetCheckHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["exec_mode"], "isolated-structured-argv")

            st_ping, ping_data = api_req(
                port,
                "POST",
                "/api/v1/diag/run",
                {"argv": ["ping-check", "api-01.pukara.local"]},
            )
            self.assertEqual(st_ping, 200)
            self.assertEqual(ping_data["mode"], "structured-argv")
            self.assertIn("PING api-01.pukara.local", ping_data["output"])

            st_dns, dns_data = api_req(
                port,
                "POST",
                "/api/v1/diag/run",
                {"argv": ["dns-check", "db.pukara.local"]},
            )
            self.assertEqual(st_dns, 200)
            self.assertIn("DNS A db.pukara.local", dns_data["output"])

            invalid_payloads: tuple[object, ...] = (
                {"command": "ping-check api.pukara.local"},
                {},
                {"argv": ["ping-check", "api.pukara.local"], "extra": "x"},
                ["ping-check", "api.pukara.local"],
                {"argv": "ping-check api.pukara.local"},
                {"argv": ["ping-check"]},
                {"argv": ["ping-check", "api.pukara.local", "extra"]},
                {"argv": ["ping-check", 123]},
                {"argv": [123, "api.pukara.local"]},
                {"argv": ["<conceptual_placeholder>", "api.pukara.local"]},
                {"argv": ["ping-check", "<conceptual_placeholder>"]},
                {"argv": ["ping-check", "host with space"]},
                {"argv": ["ping-check", "api.pukara.local\n"]},
                {"argv": ["ping-check", "api/local"]},
                {"argv": ["ping-check", ""]},
                {"argv": ["ping-check", "a" * 65]},
            )
            for payload in invalid_payloads:
                st_bad, _ = api_req(port, "POST", "/api/v1/diag/run", payload)
                self.assertEqual(st_bad, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
