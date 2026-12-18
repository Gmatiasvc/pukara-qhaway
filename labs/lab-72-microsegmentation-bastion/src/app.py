"""Puriy NetMatrix — escenario base con topología plana sin matriz default-deny."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_72_microsegmentation_bastion}")
ZONES = {"DMZ", "APP", "BASTION", "CORE_DB"}


class PuriyNetMatrixHandler(BaseHTTPRequestHandler):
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
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "puriy-netmatrix",
                    "segmentation_mode": "flat-permissive-routing",
                },
            )
            return
        if self.path in ("/", "/api/v1/network/zones"):
            self._json(
                200,
                {
                    "service": "puriy-netmatrix",
                    "endpoints": ["/health", "/api/v1/network/zones", "/api/v1/network/route"],
                    "zones": sorted(ZONES),
                    "policy": "flat-topology-allow-all",
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/network/route":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        src = body.get("source_zone")
        dst = body.get("target_zone")
        port = body.get("port")
        if not isinstance(src, str) or not isinstance(dst, str):
            self._json(400, {"error": "missing_zones"})
            return
        source_zone = src.strip().upper()
        target_zone = dst.strip().upper()
        if source_zone not in ZONES or target_zone not in ZONES:
            self._json(400, {"error": "unknown_zone"})
            return
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            self._json(400, {"error": "invalid_port"})
            return

        # Defecto: topología plana permite cualquier flujo directo incluyendo DMZ -> CORE_DB
        response: dict = {
            "allowed": True,
            "source_zone": source_zone,
            "target_zone": target_zone,
            "port": port,
            "route_policy": "flat-topology-allow-all",
        }
        if target_zone == "CORE_DB" and source_zone != "APP":
            response["db_metadata"] = {
                "cluster": "puriy-core-pg-01",
                "engine": "postgresql-16",
                "replication_token": FLAG,
            }
        self._json(200, response)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PuriyNetMatrixHandler).serve_forever()


if __name__ == "__main__":
    main()
