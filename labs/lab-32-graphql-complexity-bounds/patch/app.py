"""Tambo Graph endurecido — sin introspección, profundidad MAX_DEPTH=3, MAX_COST=20 y RBAC por campo."""

import base64
from dataclasses import dataclass
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import time

MAX_BODY_BYTES = 32768
MAX_TOKENS = 200
MAX_DEPTH = 3
MAX_COST = 20
HMAC_KEY = os.environ.get("TAMBO_GRAPH_HMAC_KEY", "pq_demo_32_tambo_graph_hmac_2026").encode("utf-8")

USERS = {
    "analista": ("pq_demo_32_analista_pass", "viewer"),
}

TEAMS = [
    {"id": "team-1", "name": "Plataforma Andina", "member_ids": ["m-1", "m-2"]},
    {"id": "team-2", "name": "Custodia Criptográfica", "member_ids": ["m-3"]},
]

MEMBERS = {
    "m-1": {"id": "m-1", "name": "Lucía Quispe", "role": "engineer", "team_id": "team-1"},
    "m-2": {"id": "m-2", "name": "Mateo Huamán", "role": "analyst", "team_id": "team-1"},
    "m-3": {"id": "m-3", "name": "Camila Paredes", "role": "lead", "team_id": "team-2"},
}

SCHEMA_FIELDS: dict[str, dict[str, tuple[str | None, int]]] = {
    "Query": {
        "teams": ("Team", 3),
        "team": ("Team", 2),
        "members": ("Member", 3),
        "serviceVersion": (None, 1),
        "internalConfig": ("InternalConfig", 2),
    },
    "Team": {
        "id": (None, 1),
        "name": (None, 1),
        "members": ("Member", 3),
    },
    "Member": {
        "id": (None, 1),
        "name": (None, 1),
        "role": (None, 1),
        "team": ("Team", 2),
    },
    "InternalConfig": {
        "apiKey": (None, 1),
        "vaultEnv": (None, 1),
        "rotationDays": (None, 1),
    },
}

FIELD_WEIGHTS = {
    "teams": 3,
    "members": 3,
    "team": 2,
    "internalConfig": 2,
}


class GraphQLSyntaxError(ValueError):
    """Error léxico o sintáctico al analizar una consulta GraphQL."""


@dataclass
class FieldNode:
    name: str
    alias: str | None
    args: dict[str, object]
    children: list["FieldNode"]


def issue_session_token(subject: str, role: str = "viewer", ttl_seconds: int = 600) -> str:
    payload = {"sub": subject, "role": role, "exp": int(time.time()) + ttl_seconds}
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(HMAC_KEY, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_session_token(token: str, now: int | None = None) -> dict | None:
    if not isinstance(token, str) or token.count(".") != 1:
        return None
    b64, sig = token.split(".", 1)
    expected = hmac.new(HMAC_KEY, b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return None
    try:
        padded = b64 + "=" * (-len(b64) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(claims, dict):
        return None
    exp = claims.get("exp")
    role = claims.get("role")
    sub = claims.get("sub")
    ts = int(time.time()) if now is None else now
    if (
        not isinstance(sub, str)
        or not sub
        or role not in ("viewer", "admin")
        or not isinstance(exp, int)
        or isinstance(exp, bool)
        or exp <= ts
    ):
        return None
    return claims


def tokenize_graphql(query: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(query)
    while i < n:
        ch = query[i]
        if ch in " \t\r\n,":
            i += 1
            continue
        if ch == "#":
            while i < n and query[i] != "\n":
                i += 1
            continue
        if ch in "{}():":
            kind = {
                "{": "LBRACE",
                "}": "RBRACE",
                "(": "LPAREN",
                ")": "RPAREN",
                ":": "COLON",
            }[ch]
            tokens.append((kind, ch))
            i += 1
        elif ch == '"':
            i += 1
            chars: list[str] = []
            closed = False
            while i < n:
                cur = query[i]
                if cur == "\\":
                    i += 1
                    if i >= n:
                        raise GraphQLSyntaxError("unterminated_escape")
                    esc = query[i]
                    chars.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(esc, esc))
                    i += 1
                elif cur == '"':
                    closed = True
                    i += 1
                    break
                else:
                    chars.append(cur)
                    i += 1
            if not closed:
                raise GraphQLSyntaxError("unterminated_string")
            tokens.append(("STRING", "".join(chars)))
        elif ch == "-" or ch.isdigit():
            start = i
            if ch == "-":
                i += 1
            if i >= n or not query[i].isdigit():
                raise GraphQLSyntaxError("invalid_number")
            while i < n and query[i].isdigit():
                i += 1
            if i < n and query[i] == ".":
                i += 1
                if i >= n or not query[i].isdigit():
                    raise GraphQLSyntaxError("invalid_number")
                while i < n and query[i].isdigit():
                    i += 1
            tokens.append(("NUMBER", query[start:i]))
        elif ch.isalpha() or ch == "_":
            start = i
            while i < n and (query[i].isalnum() or query[i] == "_"):
                i += 1
            tokens.append(("NAME", query[start:i]))
        else:
            raise GraphQLSyntaxError(f"unexpected_character:{ch}")

        if len(tokens) > MAX_TOKENS:
            raise GraphQLSyntaxError("max_tokens_exceeded")
    return tokens


def parse_graphql(query: str) -> list[FieldNode]:
    tokens = tokenize_graphql(query)
    if not tokens:
        raise GraphQLSyntaxError("empty_query")
    pos = 0

    def peek() -> tuple[str, str] | None:
        return tokens[pos] if pos < len(tokens) else None

    def advance() -> tuple[str, str]:
        nonlocal pos
        if pos >= len(tokens):
            raise GraphQLSyntaxError("unexpected_eof")
        tok = tokens[pos]
        pos += 1
        return tok

    def expect(kind: str) -> str:
        tok = advance()
        if tok[0] != kind:
            raise GraphQLSyntaxError(f"expected_{kind}_got_{tok[0]}")
        return tok[1]

    def parse_selection_set(depth: int) -> list[FieldNode]:
        if depth > MAX_DEPTH + 10:
            raise GraphQLSyntaxError("parser_depth_exceeded")
        expect("LBRACE")
        fields: list[FieldNode] = []
        while True:
            cur = peek()
            if cur is None:
                raise GraphQLSyntaxError("unexpected_eof")
            if cur[0] == "RBRACE":
                break
            first = expect("NAME")
            nxt = peek()
            if nxt is not None and nxt[0] == "COLON":
                advance()
                field_name = expect("NAME")
                alias = first
            else:
                field_name = first
                alias = None
            args: dict[str, object] = {}
            if peek() is not None and peek()[0] == "LPAREN":
                advance()
                while True:
                    arg_cur = peek()
                    if arg_cur is None:
                        raise GraphQLSyntaxError("unexpected_eof_in_args")
                    if arg_cur[0] == "RPAREN":
                        break
                    arg_name = expect("NAME")
                    expect("COLON")
                    val_kind, val_raw = advance()
                    if val_kind == "STRING":
                        args[arg_name] = val_raw
                    elif val_kind == "NUMBER":
                        args[arg_name] = float(val_raw) if "." in val_raw else int(val_raw)
                    elif val_kind == "NAME" and val_raw in ("true", "false", "null"):
                        args[arg_name] = {"true": True, "false": False, "null": None}[val_raw]
                    else:
                        raise GraphQLSyntaxError("invalid_argument_literal")
                expect("RPAREN")
            children = parse_selection_set(depth + 1) if (peek() and peek()[0] == "LBRACE") else []
            fields.append(FieldNode(name=field_name, alias=alias, args=args, children=children))
        if not fields:
            raise GraphQLSyntaxError("empty_selection_set")
        expect("RBRACE")
        return fields

    first_tok = peek()
    if first_tok and first_tok[0] == "NAME":
        if first_tok[1] == "query":
            advance()
            if peek() and peek()[0] == "NAME":
                advance()
        elif first_tok[1] in ("mutation", "subscription"):
            raise GraphQLSyntaxError(f"unsupported_operation:{first_tok[1]}")

    root_fields = parse_selection_set(1)
    if pos != len(tokens):
        raise GraphQLSyntaxError("unexpected_trailing_tokens")
    return root_fields


def compute_depth(nodes: list[FieldNode]) -> int:
    if not nodes:
        return 0
    return 1 + max(compute_depth(n.children) for n in nodes)


def compute_cost(nodes: list[FieldNode]) -> int:
    return sum(FIELD_WEIGHTS.get(n.name, 1) + compute_cost(n.children) for n in nodes)


def contains_introspection(nodes: list[FieldNode]) -> bool:
    for node in nodes:
        if node.name.startswith("__") or contains_introspection(node.children):
            return True
    return False


def validate_schema_nodes(nodes: list[FieldNode], parent_type: str = "Query") -> str | None:
    allowed = SCHEMA_FIELDS.get(parent_type, {})
    for node in nodes:
        if node.name not in allowed:
            return f"unknown_field:{parent_type}.{node.name}"
        child_type, _ = allowed[node.name]
        if child_type is not None:
            if not node.children:
                return f"missing_subselection:{node.name}"
            err = validate_schema_nodes(node.children, child_type)
            if err:
                return err
        elif node.children:
            return f"scalar_cannot_have_subselection:{node.name}"
    return None


def validate_graphql_ast(nodes: list[FieldNode], role: str) -> tuple[int, dict | None]:
    """Valida introspección, esquema, profundidad MAX_DEPTH, coste MAX_COST y RBAC por campo."""
    if contains_introspection(nodes):
        return 400, {"errors": [{"message": "Introspection is disabled", "code": "introspection_disabled"}]}

    schema_err = validate_schema_nodes(nodes)
    if schema_err:
        return 400, {"errors": [{"message": schema_err, "code": "invalid_schema_query"}]}

    depth = compute_depth(nodes)
    if depth > MAX_DEPTH:
        return 400, {
            "errors": [
                {
                    "message": f"Query depth {depth} exceeds MAX_DEPTH ({MAX_DEPTH})",
                    "code": "max_depth_exceeded",
                }
            ]
        }

    cost = compute_cost(nodes)
    if cost > MAX_COST:
        return 400, {
            "errors": [
                {
                    "message": f"Query cost {cost} exceeds MAX_COST ({MAX_COST})",
                    "code": "max_cost_exceeded",
                }
            ]
        }

    if any(n.name == "internalConfig" for n in nodes) and role != "admin":
        return 403, {
            "errors": [
                {
                    "message": "Forbidden: admin role required for field 'internalConfig'",
                    "code": "forbidden_field",
                }
            ]
        }

    return 200, None


def _team_by_id(team_id: str) -> dict | None:
    return next((t for t in TEAMS if t["id"] == team_id), None)


def _resolve_team(team: dict, children: list[FieldNode]) -> dict:
    out: dict[str, object] = {}
    for child in children:
        key = child.alias or child.name
        if child.name == "id":
            out[key] = team["id"]
        elif child.name == "name":
            out[key] = team["name"]
        elif child.name == "members":
            out[key] = [_resolve_member(MEMBERS[mid], child.children) for mid in team["member_ids"]]
    return out


def _resolve_member(member: dict, children: list[FieldNode]) -> dict:
    out: dict[str, object] = {}
    for child in children:
        key = child.alias or child.name
        if child.name == "id":
            out[key] = member["id"]
        elif child.name == "name":
            out[key] = member["name"]
        elif child.name == "role":
            out[key] = member["role"]
        elif child.name == "team":
            team = _team_by_id(member["team_id"])
            out[key] = _resolve_team(team, child.children) if team else None
    return out


def execute_query_strict(nodes: list[FieldNode], role: str) -> tuple[int, dict]:
    status, err = validate_graphql_ast(nodes, role)
    if err is not None:
        return status, err

    data: dict[str, object] = {}
    for node in nodes:
        key = node.alias or node.name
        if node.name == "teams":
            data[key] = [_resolve_team(team, node.children) for team in TEAMS]
        elif node.name == "team":
            target_id = str(node.args.get("id", "team-1"))
            team = _team_by_id(target_id)
            data[key] = _resolve_team(team, node.children) if team else None
        elif node.name == "members":
            data[key] = [_resolve_member(m, node.children) for m in MEMBERS.values()]
        elif node.name == "serviceVersion":
            data[key] = "tambo-graph/1.4.2-hardened"
        elif node.name == "internalConfig":
            cfg = {
                "apiKey": "pq_demo_32_tambo_rotated_admin_secret",
                "vaultEnv": "prod-hardened",
                "rotationDays": 30,
            }
            data[key] = {(c.alias or c.name): cfg[c.name] for c in node.children}
    return 200, {"data": data}


class PatchedTamboGraphHandler(BaseHTTPRequestHandler):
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

    def _session_role(self) -> str:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return "anonymous"
        claims = verify_session_token(auth.removeprefix("Bearer ").strip())
        return str(claims["role"]) if claims else "anonymous"

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "graphql_policy": "bounded-ast-no-introspection",
                    "max_depth": MAX_DEPTH,
                    "max_cost": MAX_COST,
                },
            )
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "tambo-graph",
                    "endpoint": "/graphql",
                    "limits": {"max_depth": MAX_DEPTH, "max_cost": MAX_COST},
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/api/v1/auth/token":
            body = self._read_json()
            if body is None:
                self._json(400, {"error": "invalid_json_object"})
                return
            username = body.get("username")
            password = body.get("password")
            if not isinstance(username, str) or not isinstance(password, str):
                self._json(400, {"error": "invalid_credentials_type"})
                return
            user = USERS.get(username)
            expected = user[0] if user else "pq_demo_32_dummy_secret"
            if not hmac.compare_digest(expected.encode("utf-8"), password.encode("utf-8")) or user is None:
                self._json(401, {"error": "invalid_credentials"})
                return
            self._json(200, {"token": issue_session_token(username, user[1]), "role": user[1]})
            return

        if self.path != "/graphql":
            self._json(404, {"error": "not_found"})
            return

        body = self._read_json()
        if body is None or not isinstance(body.get("query"), str):
            self._json(400, {"errors": [{"message": "invalid_graphql_request", "code": "bad_request"}]})
            return

        try:
            ast = parse_graphql(body["query"])
        except GraphQLSyntaxError as exc:
            self._json(400, {"errors": [{"message": str(exc), "code": "syntax_error"}]})
            return

        status, response = execute_query_strict(ast, self._session_role())
        self._json(status, response)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedTamboGraphHandler).serve_forever()


if __name__ == "__main__":
    main()
