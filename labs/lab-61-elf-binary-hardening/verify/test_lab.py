"""Verificación automatizada del Lab 61: endurecimiento obligatorio de descriptores ELF."""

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


class TestLab61ElfBinaryHardening(unittest.TestCase):
    def test_baseline_verifies_nominal_descriptor_without_policy(self) -> None:
        vuln = load_mod("lab61_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.ReleaseGateHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["gate_mode"], "permissive-no-elf-checks")

            st_p, pol = api_req(port, "GET", "/api/v1/artifacts/policy")
            self.assertEqual(st_p, 200)
            self.assertFalse(pol["verification_enforced"])

            st_v, res = api_req(
                port,
                "POST",
                "/api/v1/artifacts/verify",
                {
                    "artifact_name": "telemetry-agent",
                    "arch": "x86_64",
                    "nx": True,
                    "pie": True,
                    "relro": "full",
                    "canary": True,
                },
            )
            self.assertEqual(st_v, 200)
            self.assertTrue(res["approved"])
            self.assertFalse(res["verification_enforced"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_nx_pie_full_relro_canary_and_x86_64(self) -> None:
        patch = load_mod("lab61_patch", LAB_DIR / "patch" / "app.py")
        self.assertEqual(patch.ALLOWED_ARCHES, frozenset({"x86_64"}))
        self.assertEqual(patch.REQUIRED_RELRO, "full")

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedReleaseGateHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["gate_mode"], "strict-elf-hardening-gate")

            hardened = {
                "artifact_name": "qhawariy-worker",
                "arch": "x86_64",
                "nx": True,
                "pie": True,
                "relro": "full",
                "canary": True,
            }
            st_ok, ok_res = api_req(port, "POST", "/api/v1/artifacts/verify", hardened)
            self.assertEqual(st_ok, 200)
            self.assertTrue(ok_res["approved"])
            self.assertEqual(ok_res["arch"], "x86_64")
            self.assertNotIn("PQ{", json.dumps(ok_res))

            # Cualquier propiedad débil, faltante o de tipo entero disfrazado debe fallar con 422
            weak_variants = [
                ({**hardened, "nx": False}, "nx_required"),
                ({**hardened, "nx": 1}, "nx_required"),
                ({**hardened, "pie": False}, "pie_required"),
                ({**hardened, "relro": "partial"}, "full_relro_required"),
                ({**hardened, "relro": "none"}, "full_relro_required"),
                ({**hardened, "canary": False}, "stack_canary_required"),
                ({**hardened, "arch": "i386"}, "disallowed_arch"),
                ({"artifact_name": "missing-flags", "arch": "x86_64"}, "nx_required"),
            ]
            for desc, expected_violation in weak_variants:
                st_rej, rej_res = api_req(port, "POST", "/api/v1/artifacts/verify", desc)
                self.assertEqual(st_rej, 422, msg=f"No rechazó {desc}: {rej_res}")
                self.assertFalse(rej_res["approved"])
                self.assertEqual(rej_res["error"], "elf_hardening_policy_failed")
                self.assertIn(expected_violation, rej_res["violations"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
