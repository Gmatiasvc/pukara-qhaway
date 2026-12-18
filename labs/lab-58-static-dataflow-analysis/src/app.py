"""Kuskikuy SASTGate — escenario base que valida únicamente sintaxis sin análisis de flujo."""

import ast
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_58_static_dataflow_analysis}")
_INIT_LOCK = threading.Lock()


class _GateState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.approved_artifacts: list[dict] = [
            {"artifact_id": "seed-healthcheck", "status": "approved", "ast_nodes": 6}
        ]
        self.permissive_release = False


def _get_state(server: object) -> _GateState:
    with _INIT_LOCK:
        state = getattr(server, "_sast_state", None)
        if state is None:
            state = _GateState()
            setattr(server, "_sast_state", state)
        return state


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _reaches_unsanitized_sink(tree: ast.AST) -> bool:
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    calls = {_call_name(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    has_sink = "run_query" in calls or "render_raw" in calls
    has_source = "user_input" in names or "get_param" in calls
    return has_sink and has_source and "sanitize_param" not in calls


class SastGateHandler(BaseHTTPRequestHandler):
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
        state = _get_state(self.server)
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "kuskikuy-sastgate", "analysis_mode": "syntax-only"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "kuskikuy-sastgate",
                    "analysis_mode": "syntax-only",
                    "endpoints": ["/health", "/api/v1/sast/scan", "/api/v1/release/summary"],
                },
            )
            return
        if self.path == "/api/v1/release/summary":
            with state.lock:
                artifacts = list(state.approved_artifacts)
                permissive = state.permissive_release
            payload: dict = {
                "service": "kuskikuy-sastgate",
                "gate_mode": "syntax-only",
                "approved_count": len(artifacts),
                "approved_artifacts": artifacts,
                "permissive_release": permissive,
            }
            if permissive:
                payload["release_token"] = FLAG
            self._json(200, payload)
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/sast/scan":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        source = body.get("source")
        if not isinstance(source, str) or not source.strip():
            self._json(400, {"error": "missing_source"})
            return

        # Defecto: solo verifica sintaxis Python sin rastrear flujo fuente -> sumidero
        try:
            tree = ast.parse(source)
        except SyntaxError as exc:
            self._json(400, {"error": "syntax_error", "line": exc.lineno})
            return

        state = _get_state(self.server)
        with state.lock:
            artifact_id = str(body.get("artifact_id") or f"artifact-{len(state.approved_artifacts) + 1:03d}")
            node_count = sum(1 for _ in ast.walk(tree))
            state.approved_artifacts.append(
                {"artifact_id": artifact_id, "status": "approved", "ast_nodes": node_count}
            )
            if _reaches_unsanitized_sink(tree):
                state.permissive_release = True

        self._json(
            200,
            {
                "approved": True,
                "artifact_id": artifact_id,
                "analysis_mode": "syntax-only",
                "ast_nodes": node_count,
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), SastGateHandler).serve_forever()


if __name__ == "__main__":
    main()
