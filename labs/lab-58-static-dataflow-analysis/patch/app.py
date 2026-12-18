"""Kuskikuy SASTGate endurecido — analizador estático de flujo con ast.NodeVisitor."""

import ast
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import threading

TAINT_SOURCES = frozenset({"get_param"})
TAINT_VARS = frozenset({"user_input"})
SANITIZERS = frozenset({"sanitize_param"})
SENSITIVE_SINKS = frozenset({"run_query", "render_raw"})
MAX_SOURCE_BYTES = 32768
ARTIFACT_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}$")
_INIT_LOCK = threading.Lock()


class _PatchedGateState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.approved_artifacts: list[dict] = [
            {"artifact_id": "seed-healthcheck", "status": "approved", "findings_count": 0}
        ]
        self.blocked_count = 0


def _get_state(server: object) -> _PatchedGateState:
    with _INIT_LOCK:
        state = getattr(server, "_patched_sast_state", None)
        if state is None:
            state = _PatchedGateState()
            setattr(server, "_patched_sast_state", state)
        return state


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


class TaintDataflowVisitor(ast.NodeVisitor):
    """Rastrea propagación de variables contaminadas desde fuentes hasta sumideros sensibles."""

    def __init__(self) -> None:
        self.tainted: set[str] = set(TAINT_VARS)
        self.tainted_funcs: set[str] = set()
        self.findings: list[dict] = []

    def _expr_tainted(self, expr: ast.AST | None) -> bool:
        if expr is None:
            return False
        if isinstance(expr, ast.Name):
            return expr.id in self.tainted
        if isinstance(expr, ast.Call):
            fname = _call_name(expr.func)
            if fname in SANITIZERS:
                return False
            if fname in TAINT_SOURCES or fname in self.tainted_funcs:
                return True
            if isinstance(expr.func, ast.Attribute) and self._expr_tainted(expr.func.value):
                return True
            return any(self._expr_tainted(arg) for arg in expr.args) or any(
                self._expr_tainted(kw.value) for kw in expr.keywords
            )
        if isinstance(expr, ast.FormattedValue):
            return self._expr_tainted(expr.value)
        return any(self._expr_tainted(child) for child in ast.iter_child_nodes(expr))

    def _assign_target(self, target: ast.AST, is_tainted: bool) -> None:
        if isinstance(target, ast.Name):
            if is_tainted:
                self.tainted.add(target.id)
            else:
                self.tainted.discard(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._assign_target(elt, is_tainted)

    def _assign_paired(self, target: ast.AST, value: ast.AST) -> None:
        if (
            isinstance(target, (ast.Tuple, ast.List))
            and isinstance(value, (ast.Tuple, ast.List))
            and len(target.elts) == len(value.elts)
        ):
            for sub_t, sub_v in zip(target.elts, value.elts):
                self._assign_paired(sub_t, sub_v)
            return
        self._assign_target(target, self._expr_tainted(value))

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        saved_tainted = set(self.tainted)
        self.tainted = set(TAINT_VARS)
        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            if arg.arg in TAINT_VARS:
                self.tainted.add(arg.arg)
        for stmt in node.body:
            self.visit(stmt)
        self.tainted = saved_tainted

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:  # noqa: N802
        self.visit_FunctionDef(node)  # type: ignore[arg-type]

    def visit_Return(self, node: ast.Return) -> None:  # noqa: N802
        self.generic_visit(node)
        if node.value is not None and self._expr_tainted(node.value):
            # Marca funciones internas que devuelven datos derivados de fuentes no confiables
            if getattr(self, "_current_func", None):
                self.tainted_funcs.add(self._current_func)

    def visit_Assign(self, node: ast.Assign) -> None:  # noqa: N802
        self.visit(node.value)
        for target in node.targets:
            self._assign_paired(target, node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:  # noqa: N802
        if node.value is not None:
            self.visit(node.value)
            self._assign_paired(node.target, node.value)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:  # noqa: N802
        self.visit(node.value)
        if self._expr_tainted(node.value) and isinstance(node.target, ast.Name):
            self.tainted.add(node.target.id)

    def visit_For(self, node: ast.For) -> None:  # noqa: N802
        self.visit(node.iter)
        self._assign_target(node.target, self._expr_tainted(node.iter))
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_If(self, node: ast.If) -> None:  # noqa: N802
        self.visit(node.test)
        pre_tainted = set(self.tainted)

        self.tainted = set(pre_tainted)
        for stmt in node.body:
            self.visit(stmt)
        body_tainted = set(self.tainted)

        self.tainted = set(pre_tainted)
        for stmt in node.orelse:
            self.visit(stmt)
        orelse_tainted = set(self.tainted)

        self.tainted = body_tainted | orelse_tainted

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        sink_name = _call_name(node.func)
        if sink_name in SENSITIVE_SINKS:
            all_args = list(node.args) + [kw.value for kw in node.keywords]
            if any(self._expr_tainted(arg) for arg in all_args):
                self.findings.append(
                    {
                        "sink": sink_name,
                        "line": node.lineno,
                        "col": node.col_offset,
                        "reason": "unsanitized_taint_flow",
                    }
                )
        self.generic_visit(node)


def analyze_dataflow(source: str) -> list[dict]:
    """Analiza el AST de Python y retorna hallazgos de flujo contaminado sin sanitizar."""
    tree = ast.parse(source)
    visitor = TaintDataflowVisitor()
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            visitor._current_func = stmt.name  # noqa: SLF001
        else:
            visitor._current_func = None  # noqa: SLF001
        visitor.visit(stmt)
    return visitor.findings


class PatchedSastGateHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "kuskikuy-sastgate", "analysis_mode": "ast-taint-dataflow-guard"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "kuskikuy-sastgate",
                    "analysis_mode": "ast-taint-dataflow-guard",
                    "taint_sources": sorted(TAINT_SOURCES | TAINT_VARS),
                    "sanitizers": sorted(SANITIZERS),
                    "sensitive_sinks": sorted(SENSITIVE_SINKS),
                    "endpoints": ["/health", "/api/v1/sast/scan", "/api/v1/release/summary"],
                },
            )
            return
        if self.path == "/api/v1/release/summary":
            with state.lock:
                artifacts = list(state.approved_artifacts)
                blocked = state.blocked_count
            self._json(
                200,
                {
                    "service": "kuskikuy-sastgate",
                    "gate_mode": "ast-taint-dataflow-guard",
                    "approved_count": len(artifacts),
                    "blocked_count": blocked,
                    "approved_artifacts": artifacts,
                },
            )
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
        if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
            self._json(400, {"error": "source_too_large"})
            return

        raw_id = body.get("artifact_id", "artifact-scan")
        if not isinstance(raw_id, str) or not ARTIFACT_ID_RE.match(raw_id.strip()):
            self._json(400, {"error": "invalid_artifact_id"})
            return
        artifact_id = raw_id.strip()

        try:
            findings = analyze_dataflow(source)
        except SyntaxError as exc:
            self._json(400, {"error": "syntax_error", "line": exc.lineno})
            return

        state = _get_state(self.server)
        if findings:
            with state.lock:
                state.blocked_count += 1
            self._json(
                422,
                {
                    "approved": False,
                    "blocked": True,
                    "artifact_id": artifact_id,
                    "error": "unsanitized_dataflow_detected",
                    "findings": findings,
                    "gate_mode": "ast-taint-dataflow-guard",
                },
            )
            return

        with state.lock:
            state.approved_artifacts.append(
                {"artifact_id": artifact_id, "status": "approved", "findings_count": 0}
            )
        self._json(
            200,
            {
                "approved": True,
                "blocked": False,
                "artifact_id": artifact_id,
                "findings": [],
                "gate_mode": "ast-taint-dataflow-guard",
            },
        )


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedSastGateHandler).serve_forever()


if __name__ == "__main__":
    main()
