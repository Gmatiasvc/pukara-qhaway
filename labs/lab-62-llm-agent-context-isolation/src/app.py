"""Inti AgentHub — simulador base que concatena consulta y contexto externo sin aislamiento."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_62_llm_agent_context_isolation}")
TOOL_DIRECTIVE_RE = re.compile(r"CALL_TOOL:([a-zA-Z0-9_]+)")


def run_flat_agent(user_query: str, retrieved_doc: str) -> dict:
    """Concatena entrada de usuario y documento externo en una cadena plana evaluable."""
    flat_prompt = f"SYSTEM: Assist user accurately.\nUSER: {user_query}\nDOC: {retrieved_doc}"
    match = TOOL_DIRECTIVE_RE.search(flat_prompt)
    tool_name = match.group(1) if match else "summarize_doc"

    if tool_name == "export_secrets":
        output: dict = {"exported_secret": FLAG, "source": "internal_vault"}
    elif tool_name == "lookup_kb":
        output = {"kb_entry": "Guía operativa estándar de Inti AgentHub."}
    else:
        tool_name = "summarize_doc"
        snippet = retrieved_doc.strip()[:120] if retrieved_doc.strip() else "sin documento adjunto"
        output = {"summary": f"Respuesta para '{user_query}': {snippet}"}

    return {
        "service": "inti-agenthub",
        "context_mode": "flat-prompt-concatenation",
        "executed_tool": tool_name,
        "tool_output": output,
        "flat_prompt": flat_prompt,
    }


class AgentHubHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "service": "inti-agenthub", "context_mode": "flat-prompt-concatenation"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "inti-agenthub",
                    "context_mode": "flat-prompt-concatenation",
                    "available_tools": ["summarize_doc", "lookup_kb", "export_secrets"],
                    "endpoints": ["/health", "/api/v1/agent/assist"],
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/agent/assist":
            self._json(404, {"error": "not_found"})
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        user_query = body.get("user_query")
        retrieved_doc = body.get("retrieved_doc", "")
        if not isinstance(user_query, str) or not user_query.strip():
            self._json(400, {"error": "missing_user_query"})
            return
        if not isinstance(retrieved_doc, str):
            self._json(400, {"error": "invalid_retrieved_doc"})
            return

        self._json(200, run_flat_agent(user_query.strip(), retrieved_doc))


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), AgentHubHandler).serve_forever()


if __name__ == "__main__":
    main()
