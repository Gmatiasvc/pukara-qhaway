"""Verificación automatizada del Lab 70: aislamiento rootless del daemon de contenedores."""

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


class TestLab70ContainerDaemonIsolation(unittest.TestCase):
    def test_baseline_accepts_privileged_host_pid_and_host_mounts(self) -> None:
        vuln = load_mod("lab70_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.RuntimeGuardHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["guard_mode"], "unconfined-privileged-mounts")

            st_nom, nom = api_req(
                port,
                "POST",
                "/api/v1/containers/validate",
                {
                    "container_name": "telemetry-worker",
                    "privileged": False,
                    "user_ns": True,
                    "uid": 10001,
                    "read_only_rootfs": True,
                    "host_pid": False,
                    "mounts": [],
                },
            )
            self.assertEqual(st_nom, 200)
            self.assertFalse(nom["host_exposure"])
            self.assertNotIn("daemon_secrets", nom)

            st_exp, exp = api_req(
                port,
                "POST",
                "/api/v1/containers/validate",
                {
                    "container_name": "telemetry-worker",
                    "privileged": True,
                    "host_pid": True,
                    "mounts": ["/:/hostfs:ro", "/var/run/docker.sock:/var/run/docker.sock:ro"],
                },
            )
            self.assertEqual(st_exp, 200)
            self.assertTrue(exp["host_exposure"])
            self.assertEqual(exp["daemon_secrets"]["orchestrator_token"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_rootless_readonly_and_blocks_host_ns_and_mounts(self) -> None:
        patch = load_mod("lab70_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedRuntimeGuardHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["guard_mode"], "rootless-namespace-confined")

            base_manifest = {
                "container_name": "telemetry-worker",
                "privileged": False,
                "user_ns": True,
                "uid": 65534,
                "read_only_rootfs": True,
                "host_pid": False,
                "host_network": False,
                "host_ipc": False,
                "mounts": ["/var/lib/wamani/telemetry:/data:ro"],
            }
            st_ok, ok_data = api_req(port, "POST", "/api/v1/containers/validate", base_manifest)
            self.assertEqual(st_ok, 200)
            self.assertTrue(ok_data["accepted"])
            self.assertTrue(ok_data["user_ns"])
            self.assertTrue(ok_data["read_only_rootfs"])
            self.assertFalse(ok_data["privileged"])

            # Rechazar privileged=True
            st_priv, err_priv = api_req(
                port, "POST", "/api/v1/containers/validate", {**base_manifest, "privileged": True}
            )
            self.assertEqual(st_priv, 403)
            self.assertEqual(err_priv["error"], "privileged_container_forbidden")

            # Rechazar ausencia de user_ns o uid=0
            st_uns, err_uns = api_req(
                port, "POST", "/api/v1/containers/validate", {**base_manifest, "user_ns": False}
            )
            self.assertEqual(st_uns, 403)
            self.assertEqual(err_uns["error"], "user_namespace_required")

            st_uid0, err_uid0 = api_req(
                port, "POST", "/api/v1/containers/validate", {**base_manifest, "uid": 0}
            )
            self.assertEqual(st_uid0, 403)
            self.assertEqual(err_uid0["error"], "root_uid_forbidden")

            # Rechazar read_only_rootfs=False
            st_ro, err_ro = api_req(
                port, "POST", "/api/v1/containers/validate", {**base_manifest, "read_only_rootfs": False}
            )
            self.assertEqual(st_ro, 403)
            self.assertEqual(err_ro["error"], "read_only_rootfs_required")

            # Rechazar namespaces del anfitrión
            for ns_field in ("host_pid", "host_network", "host_ipc"):
                st_ns, err_ns = api_req(
                    port, "POST", "/api/v1/containers/validate", {**base_manifest, ns_field: True}
                )
                self.assertEqual(st_ns, 403)
                self.assertEqual(err_ns["error"], "host_namespace_forbidden")

            # Rechazar montajes de socket o ruta raíz / sensible del anfitrión
            bad_mounts = [
                ["/:/hostfs:ro"],
                ["/var/run/docker.sock:/var/run/docker.sock:ro"],
                [{"source": "/run/docker.sock", "target": "/run/docker.sock"}],
                ["/etc/shadow:/etc/shadow:ro"],
                ["/var/lib/wamani/../../etc:/mnt:ro"],
            ]
            for mounts in bad_mounts:
                st_m, _ = api_req(
                    port, "POST", "/api/v1/containers/validate", {**base_manifest, "mounts": mounts}
                )
                self.assertEqual(st_m, 403)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
