"""Verificación automatizada del Lab 82: endurecimiento Kubernetes (PodSecurity restricted y RBAC)."""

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


def nominal_manifest() -> dict:
    return {
        "namespace": "payments-prod",
        "service_account": "payments-worker-sa",
        "automount_service_account_token": False,
        "role_bindings": [
            {"role": "payments-config-reader", "kind": "Role", "scope": "namespace", "verbs": ["get"], "resources": ["configmaps"]}
        ],
        "security_context": {
            "privileged": False,
            "run_as_non_root": True,
            "run_as_user": 10001,
            "allow_privilege_escalation": False,
            "capabilities_drop": ["ALL"],
            "seccomp_profile": "RuntimeDefault",
        },
    }


class TestLab82KubernetesPlaneHardening(unittest.TestCase):
    def test_baseline_admits_nominal_and_exposes_permissive_cluster_admin(self) -> None:
        vuln = load_mod("lab82_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.KunturK8sAdmissionHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["admission_mode"], "permissive-cluster-admin")

            st_nom, res_nom = api_req(port, "POST", "/api/v1/k8s/admit", nominal_manifest())
            self.assertEqual(st_nom, 200)
            self.assertTrue(res_nom["admitted"])
            self.assertFalse(res_nom["cluster_exposure"])
            self.assertNotIn("cluster_secret", res_nom)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_enforces_podsecurity_restricted_and_rejects_default_sa_and_cluster_bindings(self) -> None:
        patch = load_mod("lab82_patch", LAB_DIR / "patch" / "app.py")
        self.assertFalse(hasattr(patch, "FLAG"))

        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedKunturK8sAdmissionHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            st_h, health = api_req(port, "GET", "/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(health["admission_mode"], "podsecurity-restricted-least-privilege")

            # 1. Manifiesto nominal endurecido (incluso omitiendo automount explícito) -> 200
            clean = nominal_manifest()
            del clean["automount_service_account_token"]
            st_ok, res_ok = api_req(port, "POST", "/api/v1/k8s/admit", clean)
            self.assertEqual(st_ok, 200)
            self.assertTrue(res_ok["admitted"])
            self.assertFalse(res_ok["automount_service_account_token"])
            self.assertEqual(res_ok["pod_security_profile"], "restricted")

            # 2. Rechazos 403 por ServiceAccount default, automount y vinculaciones de clúster
            rejected_403 = [
                ({**nominal_manifest(), "service_account": "default"}, "default_service_account_forbidden"),
                ({**nominal_manifest(), "namespace": "kube-system"}, "forbidden_system_namespace"),
                ({**nominal_manifest(), "automount_service_account_token": True}, "automount_token_forbidden"),
                (
                    {
                        **nominal_manifest(),
                        "role_bindings": [{"role": "cluster-admin", "kind": "ClusterRole", "scope": "cluster"}],
                    },
                    "cluster_role_binding_forbidden",
                ),
                (
                    {
                        **nominal_manifest(),
                        "role_bindings": [{"role": "cluster-admin", "kind": "Role", "scope": "namespace"}],
                    },
                    "broad_role_binding_forbidden",
                ),
                (
                    {
                        **nominal_manifest(),
                        "role_bindings": [
                            {"role": "payments-reader", "kind": "Role", "scope": "namespace", "verbs": ["*"], "resources": ["secrets"]}
                        ],
                    },
                    "wildcard_rbac_forbidden",
                ),
            ]
            for payload, expected_err in rejected_403:
                st_den, err_den = api_req(port, "POST", "/api/v1/k8s/admit", payload)
                self.assertEqual(st_den, 403)
                self.assertFalse(err_den["admitted"])
                self.assertEqual(err_den["error"], expected_err)

            # 3. Rechazos 403 por violación de PodSecurity restricted
            base_sc = nominal_manifest()["security_context"]
            bad_sc_cases = [
                ({**base_sc, "privileged": True}, "privileged_container_forbidden"),
                ({**base_sc, "run_as_non_root": False}, "run_as_non_root_required"),
                ({**base_sc, "run_as_user": 0}, "root_uid_forbidden"),
                ({**base_sc, "allow_privilege_escalation": True}, "privilege_escalation_forbidden"),
                ({**base_sc, "capabilities_drop": ["NET_RAW"]}, "capabilities_drop_all_required"),
                ({**base_sc, "capabilities_add": ["SYS_ADMIN"]}, "dangerous_capabilities_add_forbidden"),
                ({**base_sc, "seccomp_profile": "Unconfined"}, "seccomp_runtime_default_required"),
            ]
            for bad_sc, expected_err in bad_sc_cases:
                payload = {**nominal_manifest(), "security_context": bad_sc}
                st_sc, err_sc = api_req(port, "POST", "/api/v1/k8s/admit", payload)
                self.assertEqual(st_sc, 403)
                self.assertEqual(err_sc["error"], expected_err)

            # 4. Entradas malformadas -> 400
            for bad_body in (
                {"namespace": "", "service_account": "app-sa", "role_bindings": [], "security_context": base_sc},
                {"namespace": "payments-prod", "service_account": "app-sa", "role_bindings": "invalid", "security_context": base_sc},
                {"namespace": "payments-prod", "service_account": "app-sa", "role_bindings": [], "security_context": []},
            ):
                st_bad, _ = api_req(port, "POST", "/api/v1/k8s/admit", bad_body)
                self.assertEqual(st_bad, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
