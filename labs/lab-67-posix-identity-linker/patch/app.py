"""Pukara LinkerAudit endurecido — invariante AT_SECURE y directorios root confiables."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import posixpath
import re

TRUSTED_LIB_DIRS = {"/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu"}
TRUSTED_DIR_OWNERS = {
    "/usr/lib/x86_64-linux-gnu": "root",
    "/lib/x86_64-linux-gnu": "root",
}
LIB_NAME_RE = re.compile(r"^[a-zA-Z0-9_.-]+\.so(?:\.[0-9]+)*$")


class PolicyViolationError(PermissionError):
    """Violación de invariante de seguridad del enlazador dinámico."""


def _is_valid_uid(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _validate_canonical_trusted_dir(raw_dir: str, dir_owner: str | None = None) -> str:
    """Exige ruta absoluta canónica sin tokens dinámicos en TRUSTED_LIB_DIRS propiedad de root."""
    if not raw_dir or "\x00" in raw_dir or "$" in raw_dir:
        raise PolicyViolationError("non_canonical_or_dynamic_rpath")
    if not raw_dir.startswith("/"):
        raise PolicyViolationError("relative_rpath_forbidden")
    if posixpath.normpath(raw_dir) != raw_dir:
        raise PolicyViolationError("non_canonical_rpath")
    if raw_dir not in TRUSTED_LIB_DIRS:
        raise PolicyViolationError("untrusted_rpath_directory")
    expected_owner = TRUSTED_DIR_OWNERS.get(raw_dir)
    effective_owner = expected_owner if dir_owner is None else dir_owner
    if expected_owner != "root" or effective_owner != "root":
        raise PolicyViolationError("untrusted_dir_owner")
    return raw_dir


def resolve_linker_secure(payload: dict) -> dict[str, object]:
    """Evalúa resolución de bibliotecas aplicando AT_SECURE = (euid != ruid)."""
    if "euid" not in payload or "ruid" not in payload:
        raise ValueError("missing_uid_fields")
    euid = payload["euid"]
    ruid = payload["ruid"]
    if not _is_valid_uid(euid) or not _is_valid_uid(ruid):
        raise ValueError("invalid_uid_values")

    library = payload.get("library", "libaudit.so")
    if not isinstance(library, str) or "\x00" in library or "/" in library or ".." in library:
        raise ValueError("invalid_library_name")
    library = library.strip()
    if not LIB_NAME_RE.fullmatch(library):
        raise ValueError("invalid_library_name")

    ld_preload = payload.get("ld_preload", "")
    rpath = payload.get("rpath", "")
    dir_owner = payload.get("dir_owner")
    if ld_preload is None:
        ld_preload = ""
    if rpath is None:
        rpath = ""
    if not isinstance(ld_preload, str) or not isinstance(rpath, str):
        raise ValueError("invalid_linker_env_type")
    if dir_owner is not None and not isinstance(dir_owner, str):
        raise ValueError("invalid_dir_owner_type")

    at_secure = euid != ruid
    ld_preload_clean = ld_preload.strip()
    rpath_clean = rpath.strip()

    if ld_preload_clean:
        if at_secure:
            raise PolicyViolationError("ld_preload_forbidden_under_at_secure")
        if "\x00" in ld_preload_clean or "$" in ld_preload_clean or not ld_preload_clean.startswith("/"):
            raise PolicyViolationError("non_canonical_ld_preload")
        if posixpath.normpath(ld_preload_clean) != ld_preload_clean:
            raise PolicyViolationError("non_canonical_ld_preload")
        parent_dir = posixpath.dirname(ld_preload_clean)
        _validate_canonical_trusted_dir(parent_dir, dir_owner)
        base_lib = posixpath.basename(ld_preload_clean)
        if not LIB_NAME_RE.fullmatch(base_lib):
            raise ValueError("invalid_library_name")
        resolved_path = ld_preload_clean
        search_dirs = [parent_dir]
    else:
        if rpath_clean:
            segments = rpath_clean.split(":")
            search_dirs = [_validate_canonical_trusted_dir(seg, dir_owner) for seg in segments]
        else:
            search_dirs = [_validate_canonical_trusted_dir("/usr/lib/x86_64-linux-gnu", dir_owner)]
        resolved_path = f"{search_dirs[0]}/{library}"

    return {
        "resolved": True,
        "euid": euid,
        "ruid": ruid,
        "at_secure": at_secure,
        "library": library,
        "search_dirs": search_dirs,
        "resolved_path": resolved_path,
        "trusted_owner": "root",
        "mode": "at-secure-trusted-dirs",
    }


class PatchedLinkerAuditHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "pukara-linker-audit", "linker_mode": "at-secure-trusted-dirs"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "pukara-linker-audit",
                    "endpoints": ["/health", "/api/v1/linker/resolve"],
                    "trusted_lib_dirs": sorted(TRUSTED_LIB_DIRS),
                    "at_secure_enforced": True,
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
            result = resolve_linker_secure(body)
        except PolicyViolationError as exc:
            self._json(403, {"error": str(exc)})
            return
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedLinkerAuditHandler).serve_forever()


if __name__ == "__main__":
    main()
