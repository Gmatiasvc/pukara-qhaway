"""Kuntur K8sAdmission — escenario base que admite cluster-admin, default SA y contenedores privilegiados."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from urllib.parse import urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_82_kubernetes_plane_hardening}")


def _binding_summary(binding: object) -> dict[str, object]:
    if isinstance(binding, str):
        return {"role": binding.strip(), "kind": "Role", "scope": "namespace"}
    if isinstance(binding, dict):
        role = binding.get("role") or binding.get("role_ref") or ""
        kind = binding.get("kind", "Role")
        scope = binding.get("scope", "cluster" if kind == "ClusterRole" else "namespace")
        if not isinstance(role, str) or not isinstance(kind, str) or not isinstance(scope, str):
            raise ValueError("invalid_role_binding")
        return {
            "role": role.strip(),
            "kind": kind.strip(),
            "scope": scope.strip(),
            "verbs": binding.get("verbs", []),
            "resources": binding.get("resources", []),
        }
    raise ValueError("invalid_role_binding")


def admit_manifest_insecure(payload: dict) -> dict[str, object]:
    """Evalúa manifiestos Kubernetes sin imponer PodSecurity restricted ni RBAC de mínimo privilegio."""
    namespace = payload.get("namespace")
    service_account = payload.get("service_account")
    role_bindings = payload.get("role_bindings")
    security_context = payload.get("security_context")

    if not isinstance(namespace, str) or not namespace.strip():
        raise ValueError("invalid_namespace")
    if not isinstance(service_account, str) or not service_account.strip():
        raise ValueError("invalid_service_account")
    if not isinstance(role_bindings, list):
        raise ValueError("invalid_role_bindings")
    if not isinstance(security_context, dict):
        raise ValueError("invalid_security_context")

    automount = payload.get("automount_service_account_token", True)
    if type(automount) is not bool:
        raise ValueError("invalid_automount_flag")

    parsed_bindings = [_binding_summary(item) for item in role_bindings]
    privileged = bool(security_context.get("privileged", False))
    sa_clean = service_account.strip()

    has_cluster_admin = any(
        b["role"] == "cluster-admin" or b["kind"] == "ClusterRole" or b["scope"] == "cluster"
        for b in parsed_bindings
    )
    weak_security_context = (
        privileged
        or security_context.get("run_as_non_root") is not True
        or security_context.get("allow_privilege_escalation") is not False
        or "ALL" not in (security_context.get("capabilities_drop") or [])
        or security_context.get("seccomp_profile") != "RuntimeDefault"
    )
    cluster_exposure = sa_clean == "default" or has_cluster_admin or privileged or (automount and weak_security_context)

    result: dict[str, object] = {
        "admitted": True,
        "namespace": namespace.strip(),
        "service_account": sa_clean,
        "automount_service_account_token": automount,
        "role_bindings": parsed_bindings,
        "security_context": security_context,
        "admission_mode": "permissive-cluster-admin",
        "cluster_exposure": cluster_exposure,
    }
    if cluster_exposure:
        result["cluster_secret"] = FLAG
    return result


class KunturK8sAdmissionHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            data = json.loads(raw or "{}")
            return data if isinstance(data, dict) else None
        except (ValueError, json.JSONDecodeError):
            return None

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "kuntur-k8s-admission",
                    "admission_mode": "permissive-cluster-admin",
                },
            )
            return
        if path == "/":
            self._json(
                200,
                {
                    "service": "kuntur-k8s-admission",
                    "endpoints": ["/health", "/api/v1/k8s/admit"],
                    "expected_fields": [
                        "namespace",
                        "service_account",
                        "role_bindings",
                        "security_context",
                    ],
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path != "/api/v1/k8s/admit":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            result = admit_manifest_insecure(body)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), KunturK8sAdmissionHandler).serve_forever()


if __name__ == "__main__":
    main()
