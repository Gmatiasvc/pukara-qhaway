"""Verificación automatizada del Lab 87: correlación de políticas eBPF y redacción."""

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
    raw = json.dumps(body) if body is not None else None
    conn.request(method, path, body=raw, headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab87EbpfKernelObservability(unittest.TestCase):
    def test_baseline_runs_passive_without_alerts(self) -> None:
        vuln = load_mod("lab87_vuln", LAB_DIR / "src" / "app.py")

        class Handler(vuln.SyscallTapHandler):
            stream = vuln.PassiveSyscallStream()

        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st, ev = api_req(
                port,
                "POST",
                "/api/v1/ebpf/event",
                {"workload_profile": "web-api", "syscall": "read", "target": "/var/www/app/config.json"},
            )
            self.assertEqual(st, 200)
            self.assertTrue(ev["accepted"])
            st_a, alerts = api_req(port, "GET", "/api/v1/ebpf/alerts")
            self.assertEqual(st_a, 200)
            self.assertEqual(alerts["blind_spot_diag"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_profile_allowlist_and_redacts_alerts(self) -> None:
        patch = load_mod("lab87_patch", LAB_DIR / "patch" / "app.py")

        class Handler(patch.PatchedSyscallTapHandler):
            monitor = patch.EbpfPolicyMonitor()

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_ok, ok_res = api_req(
                port,
                "POST",
                "/api/v1/ebpf/event",
                {"workload_profile": "web-api", "syscall": "read", "target": "/var/www/app/catalog.json"},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(ok_res["decision"], "allow")

            st_net, net_res = api_req(
                port,
                "POST",
                "/api/v1/ebpf/event",
                {"workload_profile": "web-api", "syscall": "connect", "target": "10.0.2.15"},
            )
            self.assertEqual(st_net, 200)
            self.assertEqual(net_res["decision"], "allow")

            st_deny_path, deny_res = api_req(
                port,
                "POST",
                "/api/v1/ebpf/event",
                {"workload_profile": "web-api", "syscall": "read", "target": "/etc/app_secret?token=pq_demo_secret"},
            )
            self.assertEqual(st_deny_path, 403)
            self.assertEqual(deny_res["decision"], "deny")
            self.assertNotIn("pq_demo_secret", deny_res["target"])
            self.assertIn("[REDACTED]", deny_res["target"])

            st_deny_exec, _ = api_req(
                port,
                "POST",
                "/api/v1/ebpf/event",
                {"workload_profile": "web-api", "syscall": "execve", "target": "/bin/sh"},
            )
            self.assertEqual(st_deny_exec, 403)

            st_a, alerts = api_req(port, "GET", "/api/v1/ebpf/alerts")
            self.assertEqual(st_a, 200)
            self.assertEqual(len(alerts["alerts"]), 2)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
