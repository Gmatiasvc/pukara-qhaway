"""Pruebas unitarias y HTTP del Control Plane de Laboratorios."""

import http.client
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

from portal.engine import LabControlPlane, PortalError, validate_private_bind_ip
from portal.server import create_server


class FakeRunner:
    def __init__(self, docker_ok: bool = True) -> None:
        self.docker_ok = docker_ok
        self.calls: list[dict] = []
        self.running_projects: set[str] = set()

    def __call__(self, cmd, *, cwd=None, env=None, timeout=120):
        self.calls.append({"cmd": cmd, "cwd": cwd, "env": env or {}})
        if cmd[:2] == ["docker", "info"]:
            if not self.docker_ok:
                return subprocess.CompletedProcess(cmd, 1, "", "Cannot connect to Docker daemon")
            return subprocess.CompletedProcess(cmd, 0, "27.5.1\n", "")

        if "up" in cmd:
            proj = cmd[cmd.index("-p") + 1]
            self.running_projects.add(proj)
            return subprocess.CompletedProcess(cmd, 0, "Started", "")

        if "down" in cmd:
            proj = cmd[cmd.index("-p") + 1]
            self.running_projects.discard(proj)
            return subprocess.CompletedProcess(cmd, 0, "Removed", "")

        if "ps" in cmd:
            proj = cmd[cmd.index("-p") + 1]
            if proj in self.running_projects:
                out = json.dumps([{"Service": "nginx", "State": "running", "Status": "Up 2s"}])
                return subprocess.CompletedProcess(cmd, 0, out, "")
            return subprocess.CompletedProcess(cmd, 0, "[]", "")

        if "logs" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "api | listening on 8000", "")

        return subprocess.CompletedProcess(cmd, 0, "", "")


class TestPortalControlPlane(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.state_file = Path(self.tmp.name) / "state.json"
        self.runner = FakeRunner(docker_ok=True)
        self.plane = LabControlPlane(state_file=self.state_file, runner=self.runner)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_discovers_both_chapter1_labs_without_leaking_flags(self) -> None:
        labs = self.plane.list_labs()
        ids = [l["id"] for l in labs]
        self.assertIn("lab-01-transport-isolation", ids)
        self.assertIn("lab-02-vhost-confinement", ids)
        for item in labs:
            self.assertNotIn("default_flag", item)
            self.assertNotIn("hints", item)
            self.assertIn("briefing", item)

    def test_rejects_public_or_invalid_bind_ip(self) -> None:
        self.assertEqual(validate_private_bind_ip("192.168.1.50"), "192.168.1.50")
        self.assertEqual(validate_private_bind_ip("127.0.0.1"), "127.0.0.1")
        with self.assertRaises(PortalError):
            validate_private_bind_ip("8.8.8.8")
        with self.assertRaises(PortalError):
            validate_private_bind_ip("0.0.0.0")
        with self.assertRaises(PortalError):
            validate_private_bind_ip("127.0.0.1; rm -rf /")

    def test_deploy_generates_dynamic_flag_and_stop_others_works(self) -> None:
        res1 = self.plane.deploy_lab("lab-01-transport-isolation", mode="vulnerable", bind_ip="192.168.1.50")
        self.assertTrue(res1["ok"])
        spoiler1 = self.plane.get_spoiler("lab-01-transport-isolation")
        dyn_flag = spoiler1["active_flag"]
        self.assertTrue(dyn_flag.startswith("PQ{transport_isolation_"))

        # Wrong flag fails; active dynamic flag passes and marks completed
        bad = self.plane.verify_flag("lab-01-transport-isolation", "PQ{wrong}")
        self.assertFalse(bad["valid"])
        good = self.plane.verify_flag("lab-01-transport-isolation", dyn_flag)
        self.assertTrue(good["valid"])

        # Deploying lab 02 with stop_others=True tears down lab 01 first
        self.plane.deploy_lab("lab-02-vhost-confinement", mode="patched", bind_ip="127.0.0.1", stop_others=True)
        down_calls = [c for c in self.runner.calls if "down" in c["cmd"]]
        self.assertTrue(any("pq-lab-01-transport-isolation" in c["cmd"] for c in down_calls))
        labs = {l["id"]: l for l in self.plane.list_labs()}
        self.assertTrue(labs["lab-01-transport-isolation"]["completed"])
        self.assertEqual(labs["lab-01-transport-isolation"]["deployment"]["status"], "stopped")
        self.assertEqual(labs["lab-02-vhost-confinement"]["deployment"]["status"], "running")
        self.assertEqual(labs["lab-02-vhost-confinement"]["deployment"]["mode"], "patched")

    def test_http_endpoints_and_path_traversal_guard(self) -> None:
        srv = create_server(host="127.0.0.1", port=0, plane=self.plane)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)

            conn.request("GET", "/")
            r_idx = conn.getresponse()
            html = r_idx.read().decode("utf-8")
            self.assertEqual(r_idx.status, 200)
            self.assertIn("Control Plane de Laboratorios", html)

            conn.request("GET", "/api/labs")
            r_labs = conn.getresponse()
            payload = json.loads(r_labs.read().decode("utf-8"))
            self.assertEqual(r_labs.status, 200)
            self.assertGreaterEqual(len(payload["labs"]), 2)

            conn.request("GET", "/static/js/app.js")
            r_js = conn.getresponse()
            r_js.read()
            self.assertEqual(r_js.status, 200)
            self.assertIn("text/javascript", r_js.getheader("Content-Type", ""))

            conn.request("GET", "/static/fonts/FiraCode-Regular.woff2")
            r_font = conn.getresponse()
            r_font.read()
            self.assertEqual(r_font.status, 200)
            self.assertEqual(r_font.getheader("Content-Type", ""), "font/woff2")

            conn.request("GET", "/static/../../etc/passwd")
            r_trav = conn.getresponse()
            r_trav.read()
            self.assertEqual(r_trav.status, 404)

            conn.request(
                "POST",
                "/api/labs/lab-01-transport-isolation/deploy",
                body=json.dumps({"mode": "vulnerable", "bind_ip": "127.0.0.1"}),
                headers={"Content-Type": "application/json"},
            )
            r_dep = conn.getresponse()
            dep_data = json.loads(r_dep.read().decode("utf-8"))
            self.assertEqual(r_dep.status, 200)
            self.assertTrue(dep_data["ok"])
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
