"""Verificación automatizada del Lab 71: endurecimiento ACL y enlace privado de caché."""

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


class TestLab71DataServiceHardening(unittest.TestCase):
    def test_baseline_executes_unauthenticated_admin_commands_and_exposes_config(self) -> None:
        vuln = load_mod("lab71_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.CacheGuardHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["acl_mode"], "unauthenticated-protected-mode-no")

            st_cfg, cfg = api_req(
                port,
                "POST",
                "/api/v1/cache/exec",
                {"command": "CONFIG_GET", "args": ["*"]},
            )
            self.assertEqual(st_cfg, 200)
            self.assertEqual(cfg["result"]["acl_master_secret"], vuln.FLAG)

            st_flush, flushed = api_req(
                port,
                "POST",
                "/api/v1/cache/exec",
                {"command": "FLUSHALL", "args": []},
            )
            self.assertEqual(st_flush, 200)
            self.assertEqual(flushed["result"], "OK")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_acl_auth_blocks_dangerous_commands_and_validates_bind(self) -> None:
        patch = load_mod("lab71_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.DANGEROUS_COMMANDS, {"CONFIG_GET", "CONFIG_SET", "FLUSHALL", "DEBUG"})

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedCacheGuardHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["acl_mode"], "strict-acl-private-bind")

            auth_headers = {"Authorization": f"Bearer {patch.DEMO_ACL_TOKEN}"}

            # Sin token -> 401
            st_noauth, err_noauth = api_req(
                port,
                "POST",
                "/api/v1/cache/exec",
                {"command": "PING", "args": []},
            )
            self.assertEqual(st_noauth, 401)
            self.assertEqual(err_noauth["error"], "authentication_required")

            # Token inválido -> 401
            st_badtok, err_badtok = api_req(
                port,
                "POST",
                "/api/v1/cache/exec",
                {"command": "PING", "args": []},
                headers={"Authorization": "Bearer wrong-token"},
            )
            self.assertEqual(st_badtok, 401)
            self.assertEqual(err_badtok["error"], "invalid_acl_credentials")

            # Usuario default deshabilitado -> 403
            st_def, err_def = api_req(
                port,
                "POST",
                "/api/v1/cache/exec",
                {"acl_user": "default", "command": "PING", "args": []},
                headers=auth_headers,
            )
            self.assertEqual(st_def, 403)
            self.assertEqual(err_def["error"], "default_user_disabled")

            # Nominal con token ACL válido y loopback / red privada
            st_ping, res_ping = api_req(
                port,
                "POST",
                "/api/v1/cache/exec",
                {"command": "PING", "args": [], "bind_ip": "127.0.0.1"},
                headers=auth_headers,
            )
            self.assertEqual(st_ping, 200)
            self.assertEqual(res_ping["result"], "PONG")

            st_set, res_set = api_req(
                port,
                "POST",
                "/api/v1/cache/exec",
                {"command": "SET", "args": ["session:pukara", "verified"], "bind_ip": "10.24.0.12"},
                headers=auth_headers,
            )
            self.assertEqual(st_set, 200)
            self.assertEqual(res_set["result"], "OK")

            st_get, res_get = api_req(
                port,
                "POST",
                "/api/v1/cache/exec",
                {"command": "GET", "args": ["session:pukara"], "bind_ip": "192.168.10.5"},
                headers=auth_headers,
            )
            self.assertEqual(st_get, 200)
            self.assertEqual(res_get["result"], "verified")

            # Bloquear comandos administrativos peligrosos con 403
            for admin_cmd in ("CONFIG_GET", "CONFIG_SET", "FLUSHALL", "DEBUG"):
                st_adm, err_adm = api_req(
                    port,
                    "POST",
                    "/api/v1/cache/exec",
                    {"command": admin_cmd, "args": ["*"]},
                    headers=auth_headers,
                )
                self.assertEqual(st_adm, 403)
                self.assertEqual(err_adm["error"], f"dangerous_admin_command_forbidden:{admin_cmd}")

            # Bloquear direcciones de enlace no controladas (0.0.0.0, IP pública, link-local)
            for bad_ip in ("0.0.0.0", "8.8.8.8", "169.254.169.254"):
                st_ip, err_ip = api_req(
                    port,
                    "POST",
                    "/api/v1/cache/exec",
                    {"command": "PING", "args": [], "bind_ip": bad_ip},
                    headers=auth_headers,
                )
                self.assertEqual(st_ip, 403)
                self.assertEqual(err_ip["error"], "uncontrolled_bind_address_forbidden")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
