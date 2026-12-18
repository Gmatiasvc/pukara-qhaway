"""Verificación automatizada del Lab 67: identidades POSIX, AT_SECURE y directorios confiables."""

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


class TestLab67PosixIdentityLinker(unittest.TestCase):
    def test_baseline_resolves_custom_preload_and_relative_rpath(self) -> None:
        vuln = load_mod("lab67_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.LinkerAuditHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["linker_mode"], "unsecured-preload-rpath")

            st_nom, nom = api_req(
                port,
                "POST",
                "/api/v1/linker/resolve",
                {"euid": 1000, "ruid": 1000, "rpath": "/usr/lib/x86_64-linux-gnu", "library": "libaudit.so"},
            )
            self.assertEqual(st_nom, 200)
            self.assertNotIn("runtime_secret", nom)

            st_p, res_p = api_req(
                port,
                "POST",
                "/api/v1/linker/resolve",
                {"euid": 0, "ruid": 1000, "ld_preload": "/tmp/custom_hook.so", "rpath": "./lib"},
            )
            self.assertEqual(st_p, 200)
            self.assertTrue(res_p["privileged_context"])
            self.assertEqual(res_p["runtime_secret"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_at_secure_and_trusted_root_directories(self) -> None:
        patch = load_mod("lab67_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.TRUSTED_LIB_DIRS, {"/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu"})

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedLinkerAuditHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["linker_mode"], "at-secure-trusted-dirs")

            # Nominal: transición de privilegio sin ld_preload y en directorio confiable
            st_ok, ok_data = api_req(
                port,
                "POST",
                "/api/v1/linker/resolve",
                {"euid": 0, "ruid": 1000, "ld_preload": "", "rpath": "/usr/lib/x86_64-linux-gnu", "library": "libaudit.so"},
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(ok_data["at_secure"])
            self.assertEqual(ok_data["resolved_path"], "/usr/lib/x86_64-linux-gnu/libaudit.so")
            self.assertNotIn("runtime_secret", ok_data)

            # Nominal sin cambio de privilegio usando /lib/x86_64-linux-gnu
            st_eq, eq_data = api_req(
                port,
                "POST",
                "/api/v1/linker/resolve",
                {"euid": 1000, "ruid": 1000, "rpath": "/lib/x86_64-linux-gnu", "library": "libc.so.6"},
            )
            self.assertEqual(st_eq, 200)
            self.assertFalse(eq_data["at_secure"])

            # Rechazar ld_preload cuando AT_SECURE = True (incluso en ruta confiable)
            st_pre, err_pre = api_req(
                port,
                "POST",
                "/api/v1/linker/resolve",
                {"euid": 0, "ruid": 1000, "ld_preload": "/usr/lib/x86_64-linux-gnu/libaudit.so"},
            )
            self.assertEqual(st_pre, 403)
            self.assertEqual(err_pre["error"], "ld_preload_forbidden_under_at_secure")

            # Rechazar rutas relativas o con segmentos no canónicos / $ORIGIN
            for bad_rpath in ("./lib", "$ORIGIN/../lib", "/usr/lib/x86_64-linux-gnu/../tmp", "/usr/lib/x86_64-linux-gnu/"):
                st_rel, _ = api_req(
                    port,
                    "POST",
                    "/api/v1/linker/resolve",
                    {"euid": 0, "ruid": 1000, "rpath": bad_rpath},
                )
                self.assertEqual(st_rel, 403)

            # Rechazar directorios fuera de la lista blanca confiable
            st_untrusted, err_untrusted = api_req(
                port,
                "POST",
                "/api/v1/linker/resolve",
                {"euid": 0, "ruid": 1000, "rpath": "/tmp/custom"},
            )
            self.assertEqual(st_untrusted, 403)
            self.assertEqual(err_untrusted["error"], "untrusted_rpath_directory")

            # Rechazar directorio cuyo propietario no sea root
            st_owner, err_owner = api_req(
                port,
                "POST",
                "/api/v1/linker/resolve",
                {"euid": 0, "ruid": 1000, "rpath": "/usr/lib/x86_64-linux-gnu", "dir_owner": "operator"},
            )
            self.assertEqual(st_owner, 403)
            self.assertEqual(err_owner["error"], "untrusted_dir_owner")

            # Rechazar tipos booleanos en UIDs
            st_bool, err_bool = api_req(
                port,
                "POST",
                "/api/v1/linker/resolve",
                {"euid": True, "ruid": 1000},
            )
            self.assertEqual(st_bool, 400)
            self.assertEqual(err_bool["error"], "invalid_uid_values")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
