"""Verificación automatizada del Lab 68: gobierno sudoers/cron, NOEXEC y permisos estrictos."""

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


class TestLab68PrivilegeEscalationGovernance(unittest.TestCase):
    def test_baseline_allows_wildcards_relative_paths_and_writable_modes(self) -> None:
        vuln = load_mod("lab68_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.PolicyEvaluatorHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["policy_mode"], "permissive-wildcards-writable")

            st_nom, nom = api_req(
                port,
                "POST",
                "/api/v1/sudoers/evaluate",
                {
                    "executable": "/usr/local/sbin/ops-sync-backup",
                    "args": "",
                    "noexec": True,
                    "owner": "root",
                    "mode": "0750",
                },
            )
            self.assertEqual(st_nom, 200)
            self.assertNotIn("elevated_secret", nom)

            st_wild, wild = api_req(
                port,
                "POST",
                "/api/v1/sudoers/evaluate",
                {
                    "executable": "cleanup_logs.sh",
                    "args": "/var/log/app/*",
                    "noexec": False,
                    "owner": "ops",
                    "mode": "0777",
                },
            )
            self.assertEqual(st_wild, 200)
            self.assertTrue(wild["unsafe_rule"])
            self.assertEqual(wild["elevated_secret"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_exact_allowlist_noexec_root_and_strict_mode(self) -> None:
        patch = load_mod("lab68_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedPolicyEvaluatorHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["policy_mode"], "strict-sudoers-allowlist")

            # Nominal: binario exacto en lista blanca, sin comodines, noexec=True, root y 0750
            st_ok, ok_data = api_req(
                port,
                "POST",
                "/api/v1/sudoers/evaluate",
                {
                    "executable": "/usr/local/sbin/ops-sync-backup",
                    "args": ["--verify"],
                    "noexec": True,
                    "owner": "root",
                    "mode": 0o750,
                },
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(ok_data["authorized"])
            self.assertEqual(ok_data["mode_octal"], "0750")
            self.assertNotIn("elevated_secret", ok_data)

            # Rechazar comodines en argumentos
            st_wc, err_wc = api_req(
                port,
                "POST",
                "/api/v1/sudoers/evaluate",
                {
                    "executable": "/usr/local/sbin/cleanup-logs",
                    "args": "*",
                    "noexec": True,
                    "owner": "root",
                    "mode": "0750",
                },
            )
            self.assertEqual(st_wc, 403)
            self.assertEqual(err_wc["error"], "wildcards_or_shell_metachars_forbidden")

            # Rechazar ejecutables relativos o fuera de lista blanca
            for bad_exe in ("cleanup-logs", "/usr/bin/rsync", "/usr/local/sbin/../bin/sh"):
                st_exe, _ = api_req(
                    port,
                    "POST",
                    "/api/v1/sudoers/evaluate",
                    {
                        "executable": bad_exe,
                        "args": "",
                        "noexec": True,
                        "owner": "root",
                        "mode": "0750",
                    },
                )
                self.assertEqual(st_exe, 403)

            # Rechazar noexec == False
            st_noexec, err_noexec = api_req(
                port,
                "POST",
                "/api/v1/sudoers/evaluate",
                {
                    "executable": "/usr/local/sbin/rotate-logs",
                    "args": "",
                    "noexec": False,
                    "owner": "root",
                    "mode": "0750",
                },
            )
            self.assertEqual(st_noexec, 403)
            self.assertEqual(err_noexec["error"], "noexec_required")

            # Rechazar propietario distinto de root
            st_own, err_own = api_req(
                port,
                "POST",
                "/api/v1/sudoers/evaluate",
                {
                    "executable": "/usr/local/sbin/rotate-logs",
                    "args": "",
                    "noexec": True,
                    "owner": "ops",
                    "mode": "0750",
                },
            )
            self.assertEqual(st_own, 403)
            self.assertEqual(err_own["error"], "root_owner_required")

            # Rechazar permisos escribibles por grupo u otros (mode & 0o022 != 0)
            for bad_mode in ("0777", "0775", 0o770, 0o752):
                st_m, err_m = api_req(
                    port,
                    "POST",
                    "/api/v1/sudoers/evaluate",
                    {
                        "executable": "/usr/local/sbin/rotate-logs",
                        "args": "",
                        "noexec": True,
                        "owner": "root",
                        "mode": bad_mode,
                    },
                )
                self.assertEqual(st_m, 403)
                self.assertEqual(err_m["error"], "insecure_writable_permissions")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
