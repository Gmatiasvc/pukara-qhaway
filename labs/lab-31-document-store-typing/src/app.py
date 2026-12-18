"""Wari Docs — escenario vulnerable a inyección de operadores en almacén documental."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_31_document_store_typing}")
MAX_BODY_BYTES = 16384

USERS_COLLECTION = [
    {
        "username": "admin_wari",
        "password": "pq_demo_31_wari_admin_vault_secret",
        "role": "admin",
        "department": "security",
        "note": FLAG,
    },
    {
        "username": "operador",
        "password": "pq_demo_31_operador_pass",
        "role": "user",
        "department": "operations",
        "note": "Cuenta operativa estándar",
    },
]


def eval_condition(doc_val: object, condition: object) -> bool:
    """Evalúa igualdad escalar o diccionarios de operadores estilo BSON/NoSQL."""
    if isinstance(condition, dict):
        if "op" in condition:
            op = condition.get("op")
            val = condition.get("value")
        elif len(condition) == 1:
            raw_op, val = next(iter(condition.items()))
            op = str(raw_op).lstrip("$")
        else:
            return False

        if op == "eq":
            return doc_val == val
        if op == "ne":
            return doc_val != val
        if op == "gt":
            return isinstance(doc_val, str) and isinstance(val, str) and doc_val > val
        if op == "lt":
            return isinstance(doc_val, str) and isinstance(val, str) and doc_val < val
        if op == "in":
            return isinstance(val, list) and doc_val in val
        if op == "regex":
            if not (isinstance(doc_val, str) and isinstance(val, str)):
                return False
            try:
                return bool(re.search(val, doc_val))
            except re.error:
                return False
        return False
    return doc_val == condition


def find_user_document(query_filter: dict) -> dict | None:
    """Busca el primer documento en memoria que satisface el filtro completo."""
    for doc in USERS_COLLECTION:
        if all(eval_condition(doc.get(field), cond) for field, cond in query_filter.items()):
            return doc
    return None


class WariDocsHandler(BaseHTTPRequestHandler):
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
            if length < 0 or length > MAX_BODY_BYTES:
                return None
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            data = json.loads(raw or "{}")
            return data if isinstance(data, dict) else None
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return None

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(200, {"status": "ok", "store_mode": "untyped-filter-query"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "wari-docs",
                    "endpoints": ["/api/v1/auth/verify"],
                    "demo_account": {"username": "operador", "password": "pq_demo_31_operador_pass"},
                    "privileged_target": "admin_wari",
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/auth/verify":
            self._json(404, {"error": "not_found"})
            return

        body = self._read_json()
        if body is None:
            self._json(400, {"authenticated": False, "error": "invalid_json_object"})
            return

        if "username" not in body or "password" not in body:
            self._json(400, {"authenticated": False, "error": "missing_credentials"})
            return

        # Defecto: acepta diccionarios JSON anidados en username o password como operadores
        query_filter = {"username": body["username"], "password": body["password"]}
        user = find_user_document(query_filter)
        if user is None:
            self._json(401, {"authenticated": False, "error": "invalid_credentials"})
            return

        response = {
            "authenticated": True,
            "username": user["username"],
            "role": user["role"],
            "department": user["department"],
        }
        if user["role"] == "admin":
            response["flag"] = user["note"]
        self._json(200, response)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), WariDocsHandler).serve_forever()


if __name__ == "__main__":
    main()
