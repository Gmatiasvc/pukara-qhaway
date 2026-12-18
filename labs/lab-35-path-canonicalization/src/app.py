"""Quipu Reports — escenario vulnerable por concatenación simple de rutas en disco."""

import atexit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
from urllib.parse import parse_qs, urlsplit

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_35_path_canonicalization}")

_STORAGE_TMP = tempfile.TemporaryDirectory(prefix="quipu_reports_vuln_")
atexit.register(_STORAGE_TMP.cleanup)
BASE_DIR = Path(_STORAGE_TMP.name)
PUBLIC_DIR = BASE_DIR / "public_reports"
PRIVATE_DIR = BASE_DIR / "private_config"


def init_storage() -> None:
    """Inicializa directorios temporalmente aislados con reporte público y configuración privada."""
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
    (PUBLIC_DIR / "q1_summary.txt").write_text(
        "Quipu Reports — Q1 Summary\nStatus: verified\nEntries: 42\n",
        encoding="utf-8",
    )
    (PRIVATE_DIR / "vault_ref.txt").write_text(
        f"vault_secret={FLAG}\n",
        encoding="utf-8",
    )


init_storage()


def read_report_unconfined(file_param: str) -> str:
    """Resuelve rutas mediante concatenación simple respecto a public_reports/."""
    # Defecto: concatenación directa sin verificar caracteres de navegación ni frontera
    target_path = f"{PUBLIC_DIR}/{file_param}"
    if not os.path.isfile(target_path):
        raise FileNotFoundError("report_not_found")
    with open(target_path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


class QuipuReportsHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "quipu-reports", "path_mode": "unconfined-concat"})
            return
        if parsed.path == "/":
            self._json(
                200,
                {
                    "service": "quipu-reports",
                    "endpoints": ["/health", "/api/v1/reports/read"],
                    "public_reports": ["q1_summary.txt"],
                },
            )
            return
        if parsed.path == "/api/v1/reports/read":
            query = parse_qs(parsed.query, keep_blank_values=True)
            file_vals = query.get("file")
            if not file_vals or not file_vals[0]:
                self._json(400, {"error": "missing_file_parameter"})
                return
            file_param = file_vals[0]
            try:
                content = read_report_unconfined(file_param)
            except ValueError:
                self._json(400, {"error": "invalid_file_parameter"})
                return
            except FileNotFoundError:
                self._json(404, {"error": "report_not_found"})
                return
            except OSError:
                self._json(404, {"error": "report_not_readable"})
                return
            self._json(200, {"file": file_param, "content": content, "mode": "concatenated-path"})
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), QuipuReportsHandler).serve_forever()


if __name__ == "__main__":
    main()
