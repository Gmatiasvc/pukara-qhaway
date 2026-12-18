"""Quipu Reports endurecido — regex estricto y canonicalización con frontera en PUBLIC_DIR."""

import atexit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import tempfile
from urllib.parse import parse_qs, urlsplit

FILENAME_RE = re.compile(r"^[a-zA-Z0-9_-]+\.txt$")

_STORAGE_TMP = tempfile.TemporaryDirectory(prefix="quipu_reports_patch_")
atexit.register(_STORAGE_TMP.cleanup)
BASE_DIR = Path(_STORAGE_TMP.name)
PUBLIC_DIR = BASE_DIR / "public_reports"
PRIVATE_DIR = BASE_DIR / "private_config"


def init_storage() -> None:
    """Inicializa directorios temporalmente aislados con reporte público y carpeta privada."""
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
    (PUBLIC_DIR / "q1_summary.txt").write_text(
        "Quipu Reports — Q1 Summary\nStatus: verified\nEntries: 42\n",
        encoding="utf-8",
    )
    (PRIVATE_DIR / "vault_ref.txt").write_text(
        "vault_ref=protected-internal-config\n",
        encoding="utf-8",
    )


init_storage()


def read_report_confined(file_param: object) -> str:
    """Valida nombre de archivo con regex estricto y confina la ruta resuelta a PUBLIC_DIR."""
    if not isinstance(file_param, str) or not file_param or "\x00" in file_param:
        raise ValueError("invalid_file_parameter")
    if not FILENAME_RE.fullmatch(file_param):
        raise ValueError("disallowed_filename_format")

    public_root = PUBLIC_DIR.resolve()
    resolved = (public_root / file_param).resolve()
    if not resolved.is_relative_to(public_root) or resolved == public_root:
        raise PermissionError("path_outside_public_boundary")
    if not resolved.is_file():
        raise FileNotFoundError("report_not_found")
    return resolved.read_text(encoding="utf-8")


class PatchedQuipuReportsHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path == "/health":
            self._json(200, {"status": "ok", "service": "quipu-reports", "path_mode": "canonicalized-boundary"})
            return
        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "quipu-reports",
                    "endpoints": ["/health", "/api/v1/reports/read"],
                    "public_reports": ["q1_summary.txt"],
                    "filename_policy": FILENAME_RE.pattern,
                },
            )
            return
        if parsed.path == "/api/v1/reports/read":
            query = parse_qs(parsed.query, keep_blank_values=True)
            file_vals = query.get("file")
            if not file_vals or len(file_vals) != 1 or not file_vals[0]:
                self._json(400, {"error": "missing_or_invalid_file_parameter"})
                return
            file_param = file_vals[0]
            try:
                content = read_report_confined(file_param)
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
                return
            except PermissionError as exc:
                self._json(403, {"error": str(exc)})
                return
            except FileNotFoundError:
                self._json(404, {"error": "report_not_found"})
                return
            self._json(200, {"file": file_param, "content": content, "mode": "canonicalized-boundary"})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedQuipuReportsHandler).serve_forever()


if __name__ == "__main__":
    main()
