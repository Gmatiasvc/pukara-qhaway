"""Qhawariy FlowAnalyzer — escenario base basado únicamente en volumen de bytes."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
import statistics

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_76_periodic_traffic_detection}")
VOLUME_LIMIT_BYTES = 1_048_576
CV_THRESHOLD = 0.15
ALLOWED_EGRESS_HOSTS = frozenset(
    {
        "ntp.pukara.local",
        "telemetry.pukara.local",
        "ocsp.pukara.local",
    }
)


def _extract_total_bytes(body: dict) -> int:
    if "bytes_per_event" in body:
        sizes = body["bytes_per_event"]
        if not isinstance(sizes, list) or not sizes:
            raise ValueError("invalid_bytes_per_event")
        if any(isinstance(x, bool) or not isinstance(x, int) or x < 0 for x in sizes):
            raise ValueError("invalid_bytes_per_event")
        return sum(sizes)
    total = body.get("total_bytes")
    if isinstance(total, bool) or not isinstance(total, int) or total < 0:
        raise ValueError("invalid_total_bytes")
    return total


class QhawariyFlowAnalyzerHandler(BaseHTTPRequestHandler):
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
                    "service": "qhawariy-flowanalyzer",
                    "detector_mode": "volume-threshold-only",
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "qhawariy-flowanalyzer",
                    "endpoints": ["/health", "/api/v1/telemetry/egress"],
                    "allowed_egress_hosts": sorted(ALLOWED_EGRESS_HOSTS),
                    "volume_limit_bytes": VOLUME_LIMIT_BYTES,
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/telemetry/egress":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        host = body.get("destination_host")
        timestamps = body.get("timestamps")
        if not isinstance(host, str) or not host.strip():
            self._json(400, {"error": "invalid_destination_host"})
            return
        if not isinstance(timestamps, list) or len(timestamps) < 3:
            self._json(400, {"error": "insufficient_timestamps"})
            return
        if any(
            isinstance(t, bool) or not isinstance(t, (int, float)) or not math.isfinite(float(t)) or float(t) < 0
            for t in timestamps
        ):
            self._json(400, {"error": "invalid_timestamps"})
            return

        try:
            total_bytes = _extract_total_bytes(body)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return

        destination_host = host.strip().lower()
        if total_bytes > VOLUME_LIMIT_BYTES:
            self._json(403, {"allowed": False, "alert": True, "error": "volume_threshold_exceeded"})
            return

        # Defecto: solo controla volumen total de bytes e ignora periodicidad hacia destinos externos
        ordered = sorted(float(t) for t in timestamps)
        intervals = [ordered[i + 1] - ordered[i] for i in range(len(ordered) - 1)]
        mean_iv = statistics.mean(intervals)
        is_periodic_unapproved = (
            destination_host not in ALLOWED_EGRESS_HOSTS
            and mean_iv > 0
            and (statistics.stdev(intervals) / mean_iv) < CV_THRESHOLD
        )

        response: dict = {
            "allowed": True,
            "alert": False,
            "destination_host": destination_host,
            "total_bytes": total_bytes,
            "detector_mode": "volume-threshold-only",
        }
        if is_periodic_unapproved:
            response["detection_gap_diagnostic"] = {
                "policy_alert_omitted": True,
                "unapproved_periodic_egress": True,
                "audit_marker": FLAG,
            }
        self._json(200, response)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), QhawariyFlowAnalyzerHandler).serve_forever()


if __name__ == "__main__":
    main()
