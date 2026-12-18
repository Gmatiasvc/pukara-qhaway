"""Qhawariy SIEMEngine endurecido — esquema JSON estricto, ventana deslizante y redacción de logs."""

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import threading
from urllib.parse import parse_qs, urlparse

WINDOW_SECONDS = 60
FAILURE_THRESHOLD = 5

CORRELATION_ID_RE = re.compile(r"^[a-zA-Z0-9._:-]{8,64}$")
ACTOR_RE = re.compile(r"^[a-zA-Z0-9._:@-]{2,64}$")
EVENT_TYPE_RE = re.compile(r"^[a-z0-9._-]{2,64}$")
ALLOWED_OUTCOMES = frozenset({"success", "failure"})
ALLOWED_EVENT_FIELDS = frozenset(
    {
        "correlation_id",
        "timestamp",
        "actor",
        "event_type",
        "outcome",
        "source_ip",
        "path",
        "status_code",
        "headers",
        "details",
    }
)
SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "private_key",
    }
)

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
KV_SECRET_RE = re.compile(r"(?i)\b(password|passwd|secret|api_key|token)=([^\s&;]+)")

_STATE_INIT_LOCK = threading.Lock()


def _get_state(server) -> dict:
    with _STATE_INIT_LOCK:
        if not hasattr(server, "_siem_state"):
            server._siem_state = {
                "lock": threading.Lock(),
                "logs": [],
                "actor_failures": {},
                "alerts": [],
                "alert_seq": 0,
            }
        return server._siem_state


def redact_value(obj):
    """Redacta recursivamente campos sensibles, cabeceras de autorización y tokens embebidos."""
    if isinstance(obj, dict):
        return {
            key: "[REDACTED]" if str(key).lower() in SENSITIVE_KEYS else redact_value(val)
            for key, val in obj.items()
        }
    if isinstance(obj, list):
        return [redact_value(item) for item in obj]
    if isinstance(obj, str):
        sanitized = JWT_RE.sub("[REDACTED_JWT]", obj)
        sanitized = BEARER_RE.sub("Bearer [REDACTED]", sanitized)
        sanitized = KV_SECRET_RE.sub(r"\1=[REDACTED]", sanitized)
        return sanitized
    return obj


def normalize_event(body: dict) -> tuple[dict, float]:
    """Valida el esquema JSON estricto, normaliza la marca temporal ISO y redacta credenciales."""
    extra = sorted(set(body.keys()) - ALLOWED_EVENT_FIELDS)
    if extra:
        raise ValueError(f"unexpected_event_fields:{','.join(extra)}")

    corr_id = body.get("correlation_id")
    if not isinstance(corr_id, str) or not CORRELATION_ID_RE.fullmatch(corr_id.strip()):
        raise ValueError("invalid_or_missing_correlation_id")

    raw_ts = body.get("timestamp")
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        raise ValueError("invalid_or_missing_timestamp")
    try:
        dt = datetime.fromisoformat(raw_ts.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("invalid_or_missing_timestamp") from exc
    if dt.tzinfo is None:
        raise ValueError("timestamp_timezone_required")
    utc_dt = dt.astimezone(timezone.utc)
    ts_epoch = utc_dt.timestamp()

    actor = body.get("actor")
    if not isinstance(actor, str) or not ACTOR_RE.fullmatch(actor.strip()):
        raise ValueError("invalid_actor")

    event_type = body.get("event_type")
    if not isinstance(event_type, str) or not EVENT_TYPE_RE.fullmatch(event_type.strip()):
        raise ValueError("invalid_event_type")

    raw_outcome = body.get("outcome")
    if not isinstance(raw_outcome, str) or raw_outcome.strip().lower() not in ALLOWED_OUTCOMES:
        raise ValueError("invalid_outcome")

    status_code = body.get("status_code")
    if status_code is not None:
        if isinstance(status_code, bool) or not isinstance(status_code, int) or not (100 <= status_code <= 599):
            raise ValueError("invalid_status_code")

    headers = body.get("headers", {})
    if not isinstance(headers, dict):
        raise ValueError("invalid_headers_type")

    details = body.get("details", {})
    if not isinstance(details, dict):
        raise ValueError("invalid_details_type")

    source_ip = body.get("source_ip")
    if source_ip is not None and not isinstance(source_ip, str):
        raise ValueError("invalid_source_ip")

    path = body.get("path")
    if path is not None and not isinstance(path, str):
        raise ValueError("invalid_path")

    normalized = {
        "correlation_id": corr_id.strip(),
        "timestamp": utc_dt.isoformat().replace("+00:00", "Z"),
        "actor": actor.strip(),
        "event_type": event_type.strip(),
        "outcome": raw_outcome.strip().lower(),
        "source_ip": source_ip.strip() if isinstance(source_ip, str) else None,
        "path": redact_value(path.strip()) if isinstance(path, str) else None,
        "status_code": status_code,
        "headers": redact_value(headers),
        "details": redact_value(details),
    }
    return normalized, ts_epoch


def ingest_event(state: dict, normalized: dict, ts_epoch: float) -> dict | None:
    """Persiste el evento normalizado redactado y evalúa la ventana deslizante de fallos por actor."""
    actor = normalized["actor"]
    with state["lock"]:
        state["logs"].append(normalized)
        if normalized["outcome"] != "failure":
            return None

        history = state["actor_failures"].setdefault(actor, [])
        history.append((ts_epoch, normalized["correlation_id"], normalized["timestamp"]))
        history.sort(key=lambda item: item[0])

        window_start = ts_epoch - WINDOW_SECONDS
        window_events = [item for item in history if window_start <= item[0] <= ts_epoch]
        # Conserva únicamente eventos útiles para futuras ventanas respecto al evento más reciente
        max_seen = history[-1][0]
        state["actor_failures"][actor] = [item for item in history if item[0] >= max_seen - WINDOW_SECONDS]

        if len(window_events) < FAILURE_THRESHOLD:
            return None

        state["alert_seq"] += 1
        alert = {
            "alert_id": f"alert-{state['alert_seq']:04d}",
            "rule": "sliding_window_failure_burst",
            "severity": "high",
            "actor": actor,
            "failure_count": len(window_events),
            "threshold": FAILURE_THRESHOLD,
            "window_seconds": WINDOW_SECONDS,
            "window_start": window_events[0][2],
            "window_end": window_events[-1][2],
            "correlation_ids": [item[1] for item in window_events],
            "trigger_correlation_id": normalized["correlation_id"],
        }
        state["alerts"].append(alert)
        return alert


class PatchedQhawariySIEMHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_strict_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else ""
            if not raw.strip():
                return None
            data = json.loads(raw)
            return data if isinstance(data, dict) else None
        except (ValueError, json.JSONDecodeError):
            return None

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        state = _get_state(self.server)

        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "qhawariy-siemengine",
                    "telemetry_mode": "structured-sliding-window-siem",
                },
            )
            return
        if path == "/":
            self._json(
                200,
                {
                    "service": "qhawariy-siemengine",
                    "endpoints": [
                        "/health",
                        "/api/v1/siem/ingest",
                        "/api/v1/siem/alerts",
                        "/api/v1/siem/logs",
                    ],
                    "telemetry_mode": "structured-sliding-window-siem",
                    "required_fields": ["correlation_id", "timestamp", "actor", "event_type", "outcome"],
                    "window_seconds": WINDOW_SECONDS,
                    "failure_threshold": FAILURE_THRESHOLD,
                },
            )
            return
        if path == "/api/v1/siem/alerts":
            qs = parse_qs(parsed.query)
            actor_filter = qs.get("actor", [None])[0]
            with state["lock"]:
                alerts = list(state["alerts"])
            if actor_filter:
                alerts = [a for a in alerts if a["actor"] == actor_filter]
            self._json(
                200,
                {
                    "alerts": alerts,
                    "count": len(alerts),
                    "window_seconds": WINDOW_SECONDS,
                    "failure_threshold": FAILURE_THRESHOLD,
                },
            )
            return
        if path == "/api/v1/siem/logs":
            with state["lock"]:
                logs = list(state["logs"])
            self._json(200, {"logs": logs, "count": len(logs), "redacted": True})
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/siem/ingest":
            self._json(404, {"error": "not_found"})
            return

        body = self._read_strict_json()
        if body is None:
            self._json(400, {"error": "strict_json_required"})
            return

        try:
            normalized, ts_epoch = normalize_event(body)
        except ValueError as exc:
            self._json(422, {"ingested": False, "error": str(exc)})
            return

        state = _get_state(self.server)
        alert = ingest_event(state, normalized, ts_epoch)
        self._json(
            200,
            {
                "ingested": True,
                "normalized_event": normalized,
                "alert_triggered": alert,
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedQhawariySIEMHandler).serve_forever()


if __name__ == "__main__":
    main()
