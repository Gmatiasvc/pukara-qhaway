"""Kuntur K8sAdmission endurecido — PodSecurity restricted, bloqueo de default SA y RBAC estricto."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
from urllib.parse import urlsplit

K8S_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
FORBIDDEN_SYSTEM_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease"})
FORBIDDEN_BROAD_ROLES = frozenset({"cluster-admin", "admin", "edit", "system:masters", "superuser"})


class K8sAdmissionPolicyError(PermissionError):
    """Violación de política PodSecurity restricted o RBAC en Kubernetes."""


def _validate_role_binding(binding: object) -> dict[str, object]:
    if isinstance(binding, str):
        role = binding.strip()
        kind = "Role"
        scope = "namespace"
        verbs: list = []
        resources: list = []
    elif isinstance(binding, dict):
        role = binding.get("role") or binding.get("role_ref")
        kind = binding.get("kind", "Role")
        scope = binding.get("scope", "namespace")
        verbs = binding.get("verbs", [])
        resources = binding.get("resources", [])
        if (
            not isinstance(role, str)
            or not isinstance(kind, str)
            or not isinstance(scope, str)
            or not isinstance(verbs, list)
            or not isinstance(resources, list)
        ):
            raise ValueError("invalid_role_binding")
        role = role.strip()
        kind = kind.strip()
        scope = scope.strip().lower()
    else:
        raise ValueError("invalid_role_binding")

    if not role:
        raise ValueError("invalid_role_binding")

    role_lower = role.lower()
    if kind == "ClusterRole" or scope == "cluster":
        raise K8sAdmissionPolicyError("cluster_role_binding_forbidden")
    if kind != "Role" or scope != "namespace":
        raise K8sAdmissionPolicyError("non_namespaced_binding_forbidden")
    if role_lower in FORBIDDEN_BROAD_ROLES or "*" in role_lower or "cluster" in role_lower:
        raise K8sAdmissionPolicyError("broad_role_binding_forbidden")

    for item in (*verbs, *resources):
        if not isinstance(item, str):
            raise ValueError("invalid_role_binding")
        if "*" in item:
            raise K8sAdmissionPolicyError("wildcard_rbac_forbidden")

    return {"role": role, "kind": "Role", "scope": "namespace", "verbs": verbs, "resources": resources}


def _validate_security_context(sec_ctx: dict) -> dict[str, object]:
    privileged = sec_ctx.get("privileged", False)
    if type(privileged) is not bool:
        raise ValueError("invalid_security_context")
    if privileged is True:
        raise K8sAdmissionPolicyError("privileged_container_forbidden")

    sc_automount = sec_ctx.get("automount_service_account_token")
    if sc_automount is not None:
        if type(sc_automount) is not bool:
            raise ValueError("invalid_security_context")
        if sc_automount is True:
            raise K8sAdmissionPolicyError("automount_token_forbidden")

    run_as_non_root = sec_ctx.get("run_as_non_root")
    if run_as_non_root is not True:
        raise K8sAdmissionPolicyError("run_as_non_root_required")

    if "run_as_user" in sec_ctx:
        uid = sec_ctx["run_as_user"]
        if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0:
            raise ValueError("invalid_run_as_user")
        if uid == 0:
            raise K8sAdmissionPolicyError("root_uid_forbidden")

    allow_priv_esc = sec_ctx.get("allow_privilege_escalation")
    if allow_priv_esc is not False:
        raise K8sAdmissionPolicyError("privilege_escalation_forbidden")

    cap_drop = sec_ctx.get("capabilities_drop")
    if not isinstance(cap_drop, list) or not all(isinstance(c, str) for c in cap_drop):
        raise K8sAdmissionPolicyError("capabilities_drop_all_required")
    if "ALL" not in cap_drop:
        raise K8sAdmissionPolicyError("capabilities_drop_all_required")

    cap_add = sec_ctx.get("capabilities_add", [])
    if not isinstance(cap_add, list) or not all(isinstance(c, str) for c in cap_add):
        raise ValueError("invalid_capabilities_add")
    if any(cap.strip().upper() != "NET_BIND_SERVICE" for cap in cap_add):
        raise K8sAdmissionPolicyError("dangerous_capabilities_add_forbidden")

    seccomp = sec_ctx.get("seccomp_profile")
    if isinstance(seccomp, dict):
        seccomp = seccomp.get("type")
    if seccomp != "RuntimeDefault":
        raise K8sAdmissionPolicyError("seccomp_runtime_default_required")

    return {
        "privileged": False,
        "run_as_non_root": True,
        "allow_privilege_escalation": False,
        "capabilities_drop": ["ALL"],
        "capabilities_add": cap_add,
        "seccomp_profile": "RuntimeDefault",
    }


def admit_manifest_secure(payload: dict) -> dict[str, object]:
    """Impone PodSecurity restricted, rechaza default SA y bloquea vinculaciones de clúster."""
    namespace = payload.get("namespace")
    service_account = payload.get("service_account")
    role_bindings = payload.get("role_bindings")
    security_context = payload.get("security_context")

    if not isinstance(namespace, str) or not K8S_NAME_RE.fullmatch(namespace.strip()):
        raise ValueError("invalid_namespace")
    ns_clean = namespace.strip()

    if not isinstance(service_account, str) or not K8S_NAME_RE.fullmatch(service_account.strip()):
        raise ValueError("invalid_service_account")
    sa_clean = service_account.strip()

    if not isinstance(role_bindings, list):
        raise ValueError("invalid_role_bindings")
    if not isinstance(security_context, dict):
        raise ValueError("invalid_security_context")

    if ns_clean in FORBIDDEN_SYSTEM_NAMESPACES:
        raise K8sAdmissionPolicyError("forbidden_system_namespace")
    if sa_clean == "default":
        raise K8sAdmissionPolicyError("default_service_account_forbidden")

    automount = payload.get("automount_service_account_token")
    if automount is not None:
        if type(automount) is not bool:
            raise ValueError("invalid_automount_flag")
        if automount is True:
            raise K8sAdmissionPolicyError("automount_token_forbidden")

    safe_bindings = [_validate_role_binding(item) for item in role_bindings]
    safe_sec_ctx = _validate_security_context(security_context)

    return {
        "admitted": True,
        "namespace": ns_clean,
        "service_account": sa_clean,
        "automount_service_account_token": False,
        "role_bindings": safe_bindings,
        "security_context": safe_sec_ctx,
        "pod_security_profile": "restricted",
        "admission_mode": "podsecurity-restricted-least-privilege",
    }


class PatchedKunturK8sAdmissionHandler(BaseHTTPRequestHandler):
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
                    "admission_mode": "podsecurity-restricted-least-privilege",
                },
            )
            return
        if path == "/":
            self._json(
                200,
                {
                    "service": "kuntur-k8s-admission",
                    "endpoints": ["/health", "/api/v1/k8s/admit"],
                    "policy": {
                        "pod_security_profile": "restricted",
                        "require_run_as_non_root": True,
                        "require_allow_privilege_escalation_false": True,
                        "require_capabilities_drop": ["ALL"],
                        "require_seccomp_profile": "RuntimeDefault",
                        "disallow_default_service_account": True,
                        "disallow_cluster_role_bindings": True,
                        "disallow_automount_service_account_token": True,
                    },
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
            result = admit_manifest_secure(body)
        except K8sAdmissionPolicyError as exc:
            self._json(403, {"admitted": False, "error": str(exc)})
            return
        except ValueError as exc:
            self._json(400, {"admitted": False, "error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedKunturK8sAdmissionHandler).serve_forever()


if __name__ == "__main__":
    main()
