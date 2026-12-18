"""Ukhupi FrameModel — modelo educativo sin verificación de cota ni canary de pila."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_60_stack_memory_integrity}")
BUFFER_CAPACITY = 16
CANARY_INDEX = 16
CONTROL_INDEX = 17
ELEVATED_STATES = frozenset({"admin", "elevated"})
_INIT_LOCK = threading.Lock()


class UnsafeFrameModel:
    """Marco simulado [buffer(16), canary, control_slot] sin cotas ni verificación de canary."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.slots: list[str] = [""] * BUFFER_CAPACITY + ["STATIC_CANARY", "user"]

    def write(self, data: str) -> dict:
        with self.lock:
            for idx in range(BUFFER_CAPACITY):
                self.slots[idx] = data[idx] if idx < len(data) else ""
            # Defecto: copia sin validar len(data) <= 16 y permite desbordar canary y control_slot
            if len(data) > BUFFER_CAPACITY:
                self.slots[CANARY_INDEX] = data[CANARY_INDEX]
            if len(data) > CONTROL_INDEX:
                self.slots[CONTROL_INDEX] = data[CONTROL_INDEX:]
            return {
                "written": len(data),
                "buffer_capacity": BUFFER_CAPACITY,
                "control_slot": self.slots[CONTROL_INDEX],
            }

    def diag(self) -> dict:
        with self.lock:
            ctrl = self.slots[CONTROL_INDEX]
            used = sum(1 for item in self.slots[:BUFFER_CAPACITY] if item)
            payload: dict = {
                "service": "ukhupi-framemodel",
                "frame_layout": "[buffer(16), canary, control_slot]",
                "buffer_used": used,
                "control_slot": ctrl,
                "privilege": "elevated" if ctrl in ELEVATED_STATES else "standard",
            }
            if ctrl in ELEVATED_STATES:
                payload["diag_token"] = FLAG
            return payload


def _get_model(server: object) -> UnsafeFrameModel:
    with _INIT_LOCK:
        model = getattr(server, "_unsafe_frame_model", None)
        if model is None:
            model = UnsafeFrameModel()
            setattr(server, "_unsafe_frame_model", model)
        return model


class FrameModelHandler(BaseHTTPRequestHandler):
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
        model = _get_model(self.server)
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "ukhupi-framemodel", "stack_mode": "unbounded-no-canary-check"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "ukhupi-framemodel",
                    "layout": "[buffer(16), canary, control_slot]",
                    "buffer_capacity": BUFFER_CAPACITY,
                    "endpoints": ["/health", "/api/v1/stack/write", "/api/v1/stack/diag"],
                },
            )
            return
        if self.path == "/api/v1/stack/diag":
            self._json(200, model.diag())
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/stack/write":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return
        data = body.get("data")
        if not isinstance(data, str):
            self._json(400, {"error": "invalid_data_type"})
            return
        result = _get_model(self.server).write(data)
        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), FrameModelHandler).serve_forever()


if __name__ == "__main__":
    main()
