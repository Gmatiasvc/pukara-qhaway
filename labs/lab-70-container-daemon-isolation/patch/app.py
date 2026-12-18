"""Wamani RuntimeGuard endurecido — rootless, read-only rootfs, sin namespaces ni montajes del host."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import posixpath
import re

CONTAINER_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
FORBIDDEN_MOUNT_TREES = (
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "/boot",
    "/var/run",
    "/run",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
)
FORBIDDEN_EXACT_ROOTS = {"/", "/var", "/opt", "/srv", "/home", "/tmp"}


class ContainerPolicyError(PermissionError):
    """Violación de aislamiento del runtime de contenedores."""


def _validate_mount_source(mount: object) -> str:
    if isinstance(mount, str):
        raw_src = mount.split(":", 1)[0].strip()
    elif isinstance(mount, dict):
        src = mount.get("source")
        if not isinstance(src, str):
            raise ValueError("invalid_mount_spec")
        raw_src = src.strip()
    else:
        raise ValueError("invalid_mount_spec")

    if not raw_src or "\x00" in raw_src:
        raise ContainerPolicyError("invalid_mount_source")
    if not raw_src.startswith("/"):
        raise ContainerPolicyError("relative_mount_forbidden")
    if ".." in raw_src.split("/"):
        raise ContainerPolicyError("mount_traversal_forbidden")

    norm_src = posixpath.normpath(raw_src)
    if norm_src.endswith(".sock") or "docker.sock" in norm_src or "containerd.sock" in norm_src:
        raise ContainerPolicyError("daemon_socket_mount_forbidden")
    if norm_src in FORBIDDEN_EXACT_ROOTS:
        raise ContainerPolicyError("host_root_mount_forbidden")
    if any(norm_src == prefix or norm_src.startswith(prefix + "/") for prefix in FORBIDDEN_MOUNT_TREES):
        raise ContainerPolicyError("sensitive_host_mount_forbidden")
    return norm_src


def validate_container_secure(payload: dict) -> dict[str, object]:
    """Impone rootless (user_ns y uid != 0), read_only_rootfs, privileged=False y aislamiento."""
    container_name = payload.get("container_name", "telemetry-worker")
    if not isinstance(container_name, str) or not CONTAINER_NAME_RE.fullmatch(container_name.strip()):
        raise ValueError("invalid_container_name")
    container_name = container_name.strip()

    privileged = payload.get("privileged", False)
    user_ns = payload.get("user_ns")
    read_only_rootfs = payload.get("read_only_rootfs")
    host_pid = payload.get("host_pid", False)
    host_network = payload.get("host_network", False)
    host_ipc = payload.get("host_ipc", False)
    host_uts = payload.get("host_uts", False)

    for bfield in (privileged, host_pid, host_network, host_ipc, host_uts):
        if type(bfield) is not bool:
            raise ValueError("invalid_boolean_field")
    if user_ns is not None and type(user_ns) is not bool:
        raise ValueError("invalid_boolean_field")
    if read_only_rootfs is not None and type(read_only_rootfs) is not bool:
        raise ValueError("invalid_boolean_field")

    if "uid" not in payload:
        raise ValueError("missing_uid")
    uid = payload["uid"]
    if not isinstance(uid, int) or isinstance(uid, bool) or uid < 0:
        raise ValueError("invalid_uid")

    mounts_raw = payload.get("mounts", [])
    if not isinstance(mounts_raw, list):
        raise ValueError("invalid_mounts_list")

    if privileged is True:
        raise ContainerPolicyError("privileged_container_forbidden")
    if user_ns is not True:
        raise ContainerPolicyError("user_namespace_required")
    if uid == 0:
        raise ContainerPolicyError("root_uid_forbidden")
    if read_only_rootfs is not True:
        raise ContainerPolicyError("read_only_rootfs_required")
    if host_pid or host_network or host_ipc or host_uts:
        raise ContainerPolicyError("host_namespace_forbidden")

    safe_mounts = [_validate_mount_source(item) for item in mounts_raw]

    return {
        "accepted": True,
        "container_name": container_name,
        "privileged": False,
        "user_ns": True,
        "uid": uid,
        "read_only_rootfs": True,
        "host_namespaces_blocked": True,
        "mounts": safe_mounts,
        "guard_mode": "rootless-namespace-confined",
    }


class PatchedRuntimeGuardHandler(BaseHTTPRequestHandler):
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
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "wamani-runtime-guard", "guard_mode": "rootless-namespace-confined"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "wamani-runtime-guard",
                    "endpoints": ["/health", "/api/v1/containers/validate"],
                    "policy": {
                        "require_user_ns": True,
                        "disallow_uid_zero": True,
                        "require_read_only_rootfs": True,
                        "disallow_privileged": True,
                        "disallow_host_namespaces": ["host_pid", "host_network", "host_ipc", "host_uts"],
                        "disallow_socket_and_root_mounts": True,
                    },
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/containers/validate":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            result = validate_container_secure(body)
        except ContainerPolicyError as exc:
            self._json(403, {"error": str(exc)})
            return
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedRuntimeGuardHandler).serve_forever()


if __name__ == "__main__":
    main()
