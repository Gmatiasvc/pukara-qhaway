"""Ukhupi FrameModel endurecido — copia acotada (<=16), canary aleatorio y hmac.compare_digest."""

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import threading

BUFFER_CAPACITY = 16
CANARY_INDEX = 16
CONTROL_INDEX = 17
ALLOWED_CONTROL_STATES = frozenset({"user", "inspect"})
_INIT_LOCK = threading.Lock()


class ProtectedFrameModel:
    """Modelo de marco [buffer(16), canary, control_slot] con cota estricta y canary por instancia."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self._expected_canary: str = secrets.token_hex(16)
        self.slots: list[str] = [""] * BUFFER_CAPACITY + [self._expected_canary, "user"]

    def _verify_canary_locked(self) -> bool:
        current = str(self.slots[CANARY_INDEX])
        return hmac.compare_digest(current, self._expected_canary)

    def write(self, data: object) -> tuple[int, dict]:
        if not isinstance(data, str):
            return 400, {"error": "invalid_data_type"}
        with self.lock:
            if not self._verify_canary_locked():
                return 403, {"error": "stack_canary_mismatch"}
            if len(data) > BUFFER_CAPACITY:
                return 400, {
                    "error": "buffer_bounds_exceeded",
                    "max_capacity": BUFFER_CAPACITY,
                    "received_len": len(data),
                }
            for idx in range(BUFFER_CAPACITY):
                self.slots[idx] = data[idx] if idx < len(data) else ""
            if not self._verify_canary_locked():
                return 403, {"error": "stack_canary_mismatch"}
            return 200, {
                "written": len(data),
                "buffer_capacity": BUFFER_CAPACITY,
                "control_slot": self.slots[CONTROL_INDEX],
                "canary_verified": True,
            }

    def transition(self, target_state: object) -> tuple[int, dict]:
        if not isinstance(target_state, str) or not target_state.strip():
            return 400, {"error": "invalid_target_state"}
        clean_state = target_state.strip()
        with self.lock:
            if not self._verify_canary_locked():
                return 403, {"error": "stack_canary_mismatch"}
            if clean_state not in ALLOWED_CONTROL_STATES:
                return 403, {"error": "disallowed_control_transition"}
            self.slots[CONTROL_INDEX] = clean_state
            return 200, {
                "control_slot": self.slots[CONTROL_INDEX],
                "canary_verified": True,
                "transitioned": True,
            }

    def diag(self) -> tuple[int, dict]:
        with self.lock:
            if not self._verify_canary_locked():
                return 403, {"error": "stack_canary_mismatch"}
            used = sum(1 for item in self.slots[:BUFFER_CAPACITY] if item)
            return 200, {
                "service": "ukhupi-framemodel",
                "stack_mode": "bounded-random-canary-guard",
                "frame_layout": "[buffer(16), canary, control_slot]",
                "buffer_used": used,
                "buffer_capacity": BUFFER_CAPACITY,
                "control_slot": self.slots[CONTROL_INDEX],
                "canary_verified": True,
            }


def _get_model(server: object) -> ProtectedFrameModel:
    with _INIT_LOCK:
        model = getattr(server, "_protected_frame_model", None)
        if model is None:
            model = ProtectedFrameModel()
            setattr(server, "_protected_frame_model", model)
        return model


class PatchedFrameModelHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "ukhupi-framemodel", "stack_mode": "bounded-random-canary-guard"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "ukhupi-framemodel",
                    "stack_mode": "bounded-random-canary-guard",
                    "buffer_capacity": BUFFER_CAPACITY,
                    "endpoints": [
                        "/health",
                        "/api/v1/stack/write",
                        "/api/v1/stack/diag",
                        "/api/v1/stack/transition",
                    ],
                },
            )
            return
        if self.path == "/api/v1/stack/diag":
            status, payload = model.diag()
            self._json(status, payload)
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        model = _get_model(self.server)
        if self.path == "/api/v1/stack/write":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            status, payload = model.write(body.get("data"))
            self._json(status, payload)
            return
        if self.path == "/api/v1/stack/transition":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json"})
                return
            status, payload = model.transition(body.get("target_state"))
            self._json(status, payload)
            return
        self._json(404, {"error": "not_found"})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedFrameModelHandler).serve_forever()


if __name__ == "__main__":
    main()
