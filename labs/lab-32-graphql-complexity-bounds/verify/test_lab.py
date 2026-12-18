"""Verificación automatizada del Lab 32: límites de profundidad, coste e introspección en GraphQL."""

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


def gql_req(
    port: int,
    payload: object,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    conn.request("POST", "/graphql", body=json.dumps(payload), headers=req_headers)
    resp = conn.getresponse()
    data = json.loads(resp.read().decode("utf-8"))
    conn.close()
    return resp.status, data


class TestLab32GraphQLComplexityBounds(unittest.TestCase):
    def test_vulnerable_allows_introspection_deep_nesting_aliases_and_unauth_config(self) -> None:
        vuln = load_mod("lab32_vuln", LAB_DIR / "src" / "app.py")
        srv = vuln.ThreadingHTTPServer(("127.0.0.1", 0), vuln.TamboGraphHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            # 1. Introspección abierta revela InternalConfig
            st_intro, res_intro = gql_req(
                port,
                {"query": "{ __schema { types { name fields { name } } } }"},
            )
            self.assertEqual(st_intro, 200)
            type_names = [item["name"] for item in res_intro["data"]["__schema"]["types"]]
            self.assertIn("InternalConfig", type_names)

            # 2. Profundidad cíclica > 3 permitida sin límite
            deep_q = "{ teams { members { team { members { name } } } } }"
            st_deep, res_deep = gql_req(port, {"query": deep_q})
            self.assertEqual(st_deep, 200)
            self.assertEqual(
                res_deep["data"]["teams"][0]["members"][0]["team"]["members"][0]["name"],
                "Lucía Quispe",
            )

            # 3. Múltiples alias sin presupuesto de complejidad
            aliases = " ".join(f"a{i}: teams {{ id name }}" for i in range(1, 8))
            st_alias, res_alias = gql_req(port, {"query": f"{{ {aliases} }}"})
            self.assertEqual(st_alias, 200)
            self.assertIn("a7", res_alias["data"])

            # 4. Acceso sin autorización a internalConfig expone FLAG
            st_cfg, res_cfg = gql_req(port, {"query": "{ internalConfig { apiKey } }"})
            self.assertEqual(st_cfg, 200)
            self.assertEqual(res_cfg["data"]["internalConfig"]["apiKey"], vuln.FLAG)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_patched_blocks_introspection_enforces_depth_cost_and_field_rbac(self) -> None:
        patch = load_mod("lab32_patch", LAB_DIR / "patch" / "app.py")
        srv = patch.ThreadingHTTPServer(("127.0.0.1", 0), patch.PatchedTamboGraphHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            # 1. Bloquea introspección (__schema y __type)
            for q in (
                "{ __schema { types { name } } }",
                '{ __type(name: "Team") { name } }',
                "{ teams { __typename id } }",
            ):
                st, res = gql_req(port, {"query": q})
                self.assertEqual(st, 400)
                self.assertEqual(res["errors"][0]["code"], "introspection_disabled")

            # 2. Bloquea profundidad > MAX_DEPTH (3)
            st_deep, res_deep = gql_req(
                port,
                {"query": "{ teams { members { team { name } } } }"},
            )
            self.assertEqual(st_deep, 400)
            self.assertEqual(res_deep["errors"][0]["code"], "max_depth_exceeded")

            # 3. Bloquea abuso de alias / complejidad > MAX_COST (20)
            aliases = " ".join(f"a{i}: teams {{ id name }}" for i in range(1, 6))
            st_cost, res_cost = gql_req(port, {"query": f"{{ {aliases} }}"})
            self.assertEqual(st_cost, 400)
            self.assertEqual(res_cost["errors"][0]["code"], "max_cost_exceeded")

            # 4. Rechaza lotes (arrays) JSON
            st_batch, _ = gql_req(port, [{"query": "{ serviceVersion }"}])
            self.assertEqual(st_batch, 400)

            # 5. Bloquea internalConfig sin token admin (también ignora X-Role falso)
            viewer_tok = patch.issue_session_token("analista", "viewer")
            for hdrs in (
                {},
                {"X-Role": "admin"},
                {"Authorization": f"Bearer {viewer_tok}"},
            ):
                st_rbac, res_rbac = gql_req(
                    port,
                    {"query": "{ internalConfig { apiKey } }"},
                    headers=hdrs,
                )
                self.assertEqual(st_rbac, 403)
                self.assertEqual(res_rbac["errors"][0]["code"], "forbidden_field")

            # 6. Permite consulta legítima dentro de MAX_DEPTH <= 3 y MAX_COST <= 20
            st_ok, res_ok = gql_req(
                port,
                {"query": "{ teams { id name members { id name } } }"},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(res_ok["data"]["teams"][0]["name"], "Plataforma Andina")

            # 7. Permite internalConfig solo con token HMAC válido de rol admin (sin flag)
            admin_tok = patch.issue_session_token("admin_tambo", "admin")
            st_adm, res_adm = gql_req(
                port,
                {"query": "{ internalConfig { apiKey vaultEnv } }"},
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            self.assertEqual(st_adm, 200)
            self.assertEqual(res_adm["data"]["internalConfig"]["vaultEnv"], "prod-hardened")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
