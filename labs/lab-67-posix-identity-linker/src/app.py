"""Pukara LinkerAudit — escenario base sin control AT_SECURE ni lista blanca de rutas."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import posixpath

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_67_posix_identity_linker}")
TRUSTED_LIB_DIRS = {"/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu"}


def _is_valid_uid(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def resolve_linker_insecure(payload: dict) -> dict[str, object]:
    """Simula un cargador dinámico que omite AT_SECURE y resuelve rutas arbitrarias."""
    euid = payload.get("euid", 0)
    ruid = payload.get("ruid", 1000)
    if not _is_valid_uid(euid) or not _is_valid_uid(ruid):
        raise ValueError("invalid_uid_values")

    library = payload.get("library", "libaudit.so")
    ld_preload = payload.get("ld_preload", "")
    rpath = payload.get("rpath", "")
    if not isinstance(library, str) or not library.strip():
        raise ValueError("invalid_library_name")
    if ld_preload is None:
        ld_preload = ""
    if rpath is None:
        rpath = ""
    if not isinstance(ld_preload, str) or not isinstance(rpath, str):
        raise ValueError("invalid_linker_env_type")

    ld_preload = ld_preload.strip()
    rpath = rpath.strip()

    # Defecto: con euid == 0 != ruid, no activa AT_SECURE y carga ld_preload o rpath arbitrario
    custom_override = False
    if ld_preload:
        resolved_path = ld_preload
        custom_override = True
    elif rpath:
        first_dir = rpath.split(":")[0].strip()
        resolved_path = posixpath.join(first_dir, library.strip())
        if first_dir not in TRUSTED_LIB_DIRS or not first_dir.startswith("/"):
            custom_override = True
    else:
        resolved_path = f"/usr/lib/x86_64-linux-gnu/{library.strip()}"

    response: dict[str, object] = {
        "resolved": True,
        "euid": euid,
        "ruid": ruid,
        "at_secure": False,
        "library": library.strip(),
        "resolved_path": resolved_path,
        "custom_override": custom_override,
        "mode": "unsecured-preload-rpath",
    }
    if euid == 0 and euid != ruid and custom_override:
        response["privileged_context"] = True
        response["runtime_secret"] = FLAG
    return response


class LinkerAuditHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "pukara-linker-audit", "linker_mode": "unsecured-preload-rpath"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "pukara-linker-audit",
                    "endpoints": ["/health", "/api/v1/linker/resolve"],
                    "sample_payload": {"euid": 0, "ruid": 1000, "ld_preload": "", "rpath": "/usr/lib/x86_64-linux-gnu"},
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/linker/resolve":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        try:
            result = resolve_linker_insecure(body)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), LinkerAuditHandler).serve_forever()


if __name__ == "__main__":
    main()
