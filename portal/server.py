"""Servidor HTTP del Control Plane de Laboratorios Pukara Qhaway."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from portal.engine import LabControlPlane, PortalError, validate_private_bind_ip

STATIC_DIR = Path(__file__).resolve().parent / "static"


def make_handler(plane: LabControlPlane, default_bind_ip: str = "127.0.0.1"):
    """Crea la clase handler con acceso al controlador de laboratorios."""

    class PortalHandler(BaseHTTPRequestHandler):
        server_version = "Pukara-Lab-Control/1.0"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            if length > 65536:
                raise PortalError("Cuerpo JSON demasiado grande", status_code=413)
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise PortalError("JSON malformado", status_code=400) from exc
            if not isinstance(data, dict):
                raise PortalError("Se esperaba un objeto JSON", status_code=400)
            return data

        def _serve_static(self, rel_path: str) -> None:
            clean = unquote(rel_path).lstrip("/") or "index.html"
            candidate = (STATIC_DIR / clean).resolve()
            static_root = STATIC_DIR.resolve()
            if static_root not in candidate.parents or not candidate.is_file():
                self._send_json(404, {"error": "Archivo no encontrado"})
                return
            mime, _ = mimetypes.guess_type(str(candidate))
            ext = candidate.suffix.lower()
            if ext == ".woff2":
                content_type = "font/woff2"
            elif ext == ".ttf":
                content_type = "font/ttf"
            elif ext in (".js", ".mjs"):
                content_type = "text/javascript; charset=utf-8"
            elif mime and mime.startswith("text/"):
                content_type = f"{mime}; charset=utf-8"
            else:
                content_type = mime or "application/octet-stream"
            content = candidate.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                if path == "/" or path == "/index.html":
                    self._serve_static("index.html")
                    return
                if path.startswith("/static/"):
                    self._serve_static(path.removeprefix("/static/"))
                    return
                if path == "/api/health":
                    health = plane.check_docker_health()
                    self._send_json(
                        200,
                        {
                            **health,
                            "default_bind_ip": default_bind_ip,
                            "labs_count": len(plane.discover_labs()),
                        },
                    )
                    return
                if path == "/api/labs":
                    self._send_json(200, {"labs": plane.list_labs()})
                    return

                parts = [p for p in path.split("/") if p]
                if len(parts) == 4 and parts[0] == "api" and parts[1] == "labs":
                    lab_id, action = unquote(parts[2]), parts[3]
                    if action == "spoiler":
                        self._send_json(200, plane.get_spoiler(lab_id))
                        return
                    if action == "logs":
                        self._send_json(200, plane.get_logs(lab_id))
                        return

                self._send_json(404, {"error": "Ruta no encontrada"})
            except PortalError as exc:
                self._send_json(exc.status_code, {"error": exc.message})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            parts = [p for p in parsed.path.split("/") if p]
            try:
                if len(parts) == 4 and parts[0] == "api" and parts[1] == "labs":
                    lab_id, action = unquote(parts[2]), parts[3]
                    body = self._read_json_body()
                    if action == "deploy":
                        res = plane.deploy_lab(
                            lab_id,
                            mode=str(body.get("mode", "vulnerable")),
                            bind_ip=str(body.get("bind_ip", default_bind_ip)),
                            stop_others=bool(body.get("stop_others", True)),
                        )
                        self._send_json(200, res)
                        return
                    if action == "stop":
                        self._send_json(200, plane.stop_lab(lab_id))
                        return
                    if action == "verify-flag":
                        res = plane.verify_flag(lab_id, str(body.get("flag", "")))
                        self._send_json(200, res)
                        return

                self._send_json(404, {"error": "Endpoint POST no encontrado"})
            except PortalError as exc:
                self._send_json(exc.status_code, {"error": exc.message})

    return PortalHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8090,
    plane: LabControlPlane | None = None,
) -> ThreadingHTTPServer:
    safe_host = validate_private_bind_ip(host)
    ctrl = plane or LabControlPlane()
    return ThreadingHTTPServer((safe_host, port), make_handler(ctrl, default_bind_ip=safe_host))


def main() -> None:
    bind_ip = validate_private_bind_ip(os.environ.get("PORTAL_BIND_IP", "127.0.0.1"))
    port = int(os.environ.get("PORTAL_PORT", "8090"))
    server = create_server(host=bind_ip, port=port)
    print(f"[Pukara Lab Control] Escuchando en http://{bind_ip}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDeteniendo Pukara Lab Control...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
