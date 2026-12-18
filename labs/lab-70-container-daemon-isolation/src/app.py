"""Wamani RuntimeGuard — escenario base que acepta privileged, host_pid y montajes críticos."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import posixpath

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_70_container_daemon_isolation}")


def _extract_mount_source(mount: object) -> str:
    if isinstance(mount, str):
        return mount.split(":", 1)[0].strip()
    if isinstance(mount, dict):
        src = mount.get("source", "")
        if isinstance(src, str):
            return src.strip()
    raise ValueError("invalid_mount_spec")


def validate_container_insecure(payload: dict) -> dict[str, object]:
    """Evalúa manifiestos de contenedores sin bloquear modo privilegiado ni montajes del host."""
    container_name = payload.get("container_name", "telemetry-worker")
    if not isinstance(container_name, str) or not container_name.strip():
        raise ValueError("invalid_container_name")

    privileged = payload.get("privileged", False)
    user_ns = payload.get("user_ns", False)
    read_only_rootfs = payload.get("read_only_rootfs", False)
    host_pid = payload.get("host_pid", False)
    host_network = payload.get("host_network", False)
    host_ipc = payload.get("host_ipc", False)
    for flag_val in (privileged, user_ns, read_only_rootfs, host_pid, host_network, host_ipc):
        if not isinstance(flag_val, bool):
            raise ValueError("invalid_boolean_field")

    uid = payload.get("uid", 0)
    if not isinstance(uid, int) or isinstance(uid, bool) or uid < 0:
        raise ValueError("invalid_uid")

    mounts_raw = payload.get("mounts", [])
    if not isinstance(mounts_raw, list):
        raise ValueError("invalid_mounts_list")
    mount_sources = [_extract_mount_source(item) for item in mounts_raw]

    dangerous_mount = any(
        posixpath.normpath(src) in {"/", "/var/run/docker.sock", "/run/docker.sock"} or src.endswith(".sock")
        for src in mount_sources
        if src
    )
    host_exposure = privileged or host_pid or host_network or host_ipc or dangerous_mount

    result: dict[str, object] = {
        "accepted": True,
        "container_name": container_name.strip(),
        "privileged": privileged,
        "user_ns": user_ns,
        "uid": uid,
        "read_only_rootfs": read_only_rootfs,
        "host_pid": host_pid,
        "mounts": mount_sources,
        "host_exposure": host_exposure,
        "guard_mode": "unconfined-privileged-mounts",
    }
    if host_exposure:
        result["daemon_secrets"] = {"orchestrator_token": FLAG}
    return result


class RuntimeGuardHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "wamani-runtime-guard", "guard_mode": "unconfined-privileged-mounts"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "wamani-runtime-guard",
                    "endpoints": ["/health", "/api/v1/containers/validate"],
                    "sample_payload": {
                        "container_name": "telemetry-worker",
                        "privileged": False,
                        "user_ns": True,
                        "uid": 10001,
                        "read_only_rootfs": True,
                        "host_pid": False,
                        "mounts": [],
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
            result = validate_container_insecure(body)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), RuntimeGuardHandler).serve_forever()


if __name__ == "__main__":
    main()
