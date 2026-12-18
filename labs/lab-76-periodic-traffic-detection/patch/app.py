"""Qhawariy FlowAnalyzer endurecido — detección estadística de tráfico periódico por CV."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import re
import statistics

CV_THRESHOLD = 0.15
VOLUME_LIMIT_BYTES = 1_048_576
MIN_TIMESTAMPS = 3
MAX_TIMESTAMPS = 500
HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
ALLOWED_EGRESS_HOSTS = frozenset(
    {
        "ntp.pukara.local",
        "telemetry.pukara.local",
        "ocsp.pukara.local",
    }
)


def _extract_total_bytes(body: dict, expected_events: int) -> int:
    if "bytes_per_event" in body:
        sizes = body["bytes_per_event"]
        if not isinstance(sizes, list) or len(sizes) != expected_events:
            raise ValueError("invalid_bytes_per_event")
        if any(isinstance(x, bool) or not isinstance(x, int) or x < 0 for x in sizes):
            raise ValueError("invalid_bytes_per_event")
        return sum(sizes)
    if "total_bytes" in body:
        total = body["total_bytes"]
        if isinstance(total, bool) or not isinstance(total, int) or total < 0:
            raise ValueError("invalid_total_bytes")
        return total
    raise ValueError("missing_byte_volume")


def analyze_egress_series(body: dict) -> dict:
    """Calcula intervalos, media, desviación estándar y CV para detectar periodicidad anómala."""
    raw_host = body.get("destination_host")
    if not isinstance(raw_host, str):
        raise ValueError("invalid_destination_host")
    destination_host = raw_host.strip().lower().rstrip(".")
    if not destination_host or len(destination_host) > 253 or not HOSTNAME_RE.fullmatch(destination_host):
        raise ValueError("invalid_destination_host")

    timestamps = body.get("timestamps")
    if not isinstance(timestamps, list) or not (MIN_TIMESTAMPS <= len(timestamps) <= MAX_TIMESTAMPS):
        raise ValueError("invalid_timestamps_length")

    clean_ts: list[float] = []
    for raw_t in timestamps:
        if isinstance(raw_t, bool) or not isinstance(raw_t, (int, float)):
            raise ValueError("invalid_timestamp_type")
        val = float(raw_t)
        if not math.isfinite(val) or val < 0:
            raise ValueError("invalid_timestamp_value")
        clean_ts.append(val)

    total_bytes = _extract_total_bytes(body, len(clean_ts))

    ordered = sorted(clean_ts)
    intervals = [ordered[i + 1] - ordered[i] for i in range(len(ordered) - 1)]
    mean_interval = statistics.mean(intervals)
    if mean_interval <= 0:
        raise ValueError("zero_mean_interval")

    stdev_interval = statistics.stdev(intervals)
    cv = stdev_interval / mean_interval

    if total_bytes > VOLUME_LIMIT_BYTES:
        return {
            "status_code": 403,
            "allowed": False,
            "alert": True,
            "reason": "egress_volume_exceeded",
            "destination_host": destination_host,
            "total_bytes": total_bytes,
            "mean_interval_s": round(mean_interval, 6),
            "stdev_interval_s": round(stdev_interval, 6),
            "cv": round(cv, 6),
            "cv_threshold": CV_THRESHOLD,
        }

    is_allowed_host = destination_host in ALLOWED_EGRESS_HOSTS
    is_periodic = cv < CV_THRESHOLD

    if is_periodic and not is_allowed_host:
        return {
            "status_code": 403,
            "allowed": False,
            "alert": True,
            "reason": "anomalous_periodic_egress",
            "destination_host": destination_host,
            "total_bytes": total_bytes,
            "mean_interval_s": round(mean_interval, 6),
            "stdev_interval_s": round(stdev_interval, 6),
            "cv": round(cv, 6),
            "cv_threshold": CV_THRESHOLD,
        }

    classification = "approved_periodic_service" if is_periodic else "non_periodic_egress"
    return {
        "status_code": 200,
        "allowed": True,
        "alert": False,
        "classification": classification,
        "destination_host": destination_host,
        "total_bytes": total_bytes,
        "mean_interval_s": round(mean_interval, 6),
        "stdev_interval_s": round(stdev_interval, 6),
        "cv": round(cv, 6),
        "cv_threshold": CV_THRESHOLD,
    }


class PatchedQhawariyFlowAnalyzerHandler(BaseHTTPRequestHandler):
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
                    "detector_mode": "cv-periodic-egress-guard",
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
                    "cv_threshold": CV_THRESHOLD,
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
        try:
            analysis = analyze_egress_series(body)
        except ValueError as exc:
            self._json(400, {"allowed": False, "error": str(exc)})
            return
        status_code = analysis.pop("status_code")
        self._json(status_code, analysis)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedQhawariyFlowAnalyzerHandler).serve_forever()


if __name__ == "__main__":
    main()
