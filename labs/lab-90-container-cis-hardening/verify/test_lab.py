"""Verificación automatizada del Lab 90: endurecimiento de contenedores CIS Benchmark."""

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


def compliant_spec() -> dict:
    return {
        "service_name": "pukara-worker",
        "user_uid": 10001,
        "read_only_rootfs": True,
        "capabilities_drop": ["ALL"],
        "capabilities_add": [],
        "no_new_privs": True,
        "seccomp_profile": "RuntimeDefault",
        "cpu_limit": 1.0,
        "memory_mb": 512,
    }


class TestLab90ContainerCISHardening(unittest.TestCase):
    def test_baseline_permits_non_compliant_cis_specs_and_exposes_gap_flag(self) -> None:
        vuln = load_mod("lab90_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.PukaraCISValidatorHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["policy_mode"], "permissive-baseline")

            # Especificación conforme: permitida sin marcador de brecha
            st_ok, res_ok = api_req(port, "POST", "/api/v1/cis/evaluate", compliant_spec())
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["deploy_allowed"])
            self.assertNotIn("cis_gap_diagnostic", res_ok)

            # Especificación insegura: admitida igualmente con FLAG en diagnóstico
            st_bad, res_bad = api_req(
                port,
                "POST",
                "/api/v1/cis/evaluate",
                {
                    "service_name": "legacy-worker",
                    "user_uid": 0,
                    "read_only_rootfs": False,
                    "seccomp_enabled": False,
                    "capabilities_add": ["NET_RAW"],
                },
            )
            self.assertEqual(st_bad, 200)
            self.assertTrue(res_bad["deploy_allowed"])
            self.assertEqual(res_bad["cis_gap_diagnostic"]["audit_marker"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_all_cis_controls_with_422_per_control_report(self) -> None:
        patch = load_mod("lab90_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedPukaraCISValidatorHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["policy_mode"], "cis-benchmark-strict")

            # 1. Especificación totalmente conforme -> 200 con informe completo en True
            st_ok, res_ok = api_req(port, "POST", "/api/v1/cis/evaluate", compliant_spec())
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["deploy_allowed"])
            self.assertTrue(res_ok["compliant"])
            self.assertEqual(res_ok["failed_controls"], [])
            self.assertEqual(len(res_ok["report"]), 6)
            self.assertTrue(all(item["passed"] for item in res_ok["report"]))

            # 2. Cada incumplimiento individual debe devolver 422 identificando el control exacto
            mutations = [
                ({"user_uid": 0}, "CIS-4.1"),
                ({"user_uid": 999}, "CIS-4.1"),
                ({"read_only_rootfs": False}, "CIS-5.12"),
                ({"capabilities_drop": []}, "CIS-5.3"),
                ({"capabilities_add": ["NET_RAW"]}, "CIS-5.3"),
                ({"no_new_privs": False}, "CIS-5.25"),
                ({"privileged": True}, "CIS-5.25"),
                ({"seccomp_profile": "Unconfined"}, "CIS-5.21"),
                ({"seccomp_enabled": False}, "CIS-5.21"),
                ({"cpu_limit": 8.0}, "CIS-5.10"),
                ({"memory_mb": 4096}, "CIS-5.10"),
            ]
            for override, expected_control in mutations:
                bad = compliant_spec()
                bad.update(override)
                st_fail, res_fail = api_req(port, "POST", "/api/v1/cis/evaluate", bad)
                self.assertEqual(st_fail, 422, f"Expected 422 for override={override!r}")
                self.assertFalse(res_fail["deploy_allowed"])
                self.assertFalse(res_fail["compliant"])
                self.assertEqual(res_fail["error"], "cis_benchmark_violation")
                self.assertIn(expected_control, res_fail["failed_controls"])
                by_ctl = {entry["control"]: entry for entry in res_fail["report"]}
                self.assertFalse(by_ctl[expected_control]["passed"])

            # 3. Múltiples incumplimientos simultáneos reportan todos los controles fallidos
            multi_bad = {
                "service_name": "legacy-worker",
                "user_uid": 0,
                "read_only_rootfs": False,
                "capabilities_drop": [],
                "capabilities_add": ["SYS_ADMIN"],
                "no_new_privs": False,
                "seccomp_enabled": False,
                "seccomp_profile": "Unconfined",
            }
            st_multi, res_multi = api_req(port, "POST", "/api/v1/cis/evaluate", multi_bad)
            self.assertEqual(st_multi, 422)
            self.assertEqual(
                set(res_multi["failed_controls"]),
                {"CIS-4.1", "CIS-5.3", "CIS-5.10", "CIS-5.12", "CIS-5.21", "CIS-5.25"},
            )
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
