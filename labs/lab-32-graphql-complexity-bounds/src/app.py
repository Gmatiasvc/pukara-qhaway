"""Tambo Graph — escenario vulnerable GraphQL con introspección abierta, sin límites AST ni RBAC."""

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os

FLAG = os.environ.get("PUKARA_FLAG", "PQ{pq_demo_32_graphql_complexity_bounds}")
MAX_BODY_BYTES = 32768

TEAMS = [
    {"id": "team-1", "name": "Plataforma Andina", "member_ids": ["m-1", "m-2"]},
    {"id": "team-2", "name": "Custodia Criptográfica", "member_ids": ["m-3"]},
]

MEMBERS = {
    "m-1": {"id": "m-1", "name": "Lucía Quispe", "role": "engineer", "team_id": "team-1"},
    "m-2": {"id": "m-2", "name": "Mateo Huamán", "role": "analyst", "team_id": "team-1"},
    "m-3": {"id": "m-3", "name": "Camila Paredes", "role": "lead", "team_id": "team-2"},
}

SCHEMA_TYPES = [
    {
        "name": "Query",
        "fields": [
            {"name": "teams"},
            {"name": "team"},
            {"name": "members"},
            {"name": "serviceVersion"},
            {"name": "internalConfig"},
        ],
    },
    {
        "name": "Team",
        "fields": [{"name": "id"}, {"name": "name"}, {"name": "members"}],
    },
    {
        "name": "Member",
        "fields": [{"name": "id"}, {"name": "name"}, {"name": "role"}, {"name": "team"}],
    },
    {
        "name": "InternalConfig",
        "fields": [{"name": "apiKey"}, {"name": "vaultEnv"}, {"name": "rotationDays"}],
    },
]


class GraphQLSyntaxError(ValueError):
    """Error léxico o sintáctico al analizar una consulta GraphQL."""


@dataclass
class FieldNode:
    name: str
    alias: str | None
    args: dict[str, object]
    children: list["FieldNode"]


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
            continue
        if ch == '"':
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
            continue
        if ch == "-" or ch.isdigit():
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
            continue
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (query[i].isalnum() or query[i] == "_"):
                i += 1
            tokens.append(("NAME", query[start:i]))
            continue
        raise GraphQLSyntaxError(f"unexpected_character:{ch}")
    return tokens


def parse_graphql(query: str, max_parse_depth: int = 50) -> list[FieldNode]:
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
        if depth > max_parse_depth:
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
        elif child.name == "__typename":
            out[key] = "Team"
        else:
            out[key] = None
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
        elif child.name == "__typename":
            out[key] = "Member"
        else:
            out[key] = None
    return out


def _resolve_schema_types(children: list[FieldNode]) -> list[dict]:
    res: list[dict] = []
    for t in SCHEMA_TYPES:
        item: dict[str, object] = {}
        for child in children:
            key = child.alias or child.name
            if child.name == "name":
                item[key] = t["name"]
            elif child.name == "fields":
                item[key] = [
                    {(fc.alias or fc.name): f.get(fc.name) for fc in child.children}
                    for f in t["fields"]
                ]
            else:
                item[key] = None
        res.append(item)
    return res


def _resolve_introspection_type(type_obj: dict | None, children: list[FieldNode]) -> dict | None:
    if type_obj is None:
        return None
    out: dict[str, object] = {}
    for child in children:
        key = child.alias or child.name
        if child.name == "name":
            out[key] = type_obj["name"]
        elif child.name == "fields":
            out[key] = [
                {(fc.alias or fc.name): f.get(fc.name) for fc in child.children}
                for f in type_obj["fields"]
            ]
        else:
            out[key] = None
    return out


def execute_query_vulnerable(nodes: list[FieldNode]) -> dict:
    """Resuelve consultas GraphQL sin límite de profundidad, alias ni RBAC."""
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
            data[key] = "tambo-graph/1.4.2"
        elif node.name == "internalConfig":
            # Defecto: expone configuración administrativa y FLAG sin verificar rol de sesión
            cfg = {"apiKey": FLAG, "vaultEnv": "prod-internal", "rotationDays": 365}
            data[key] = {
                (c.alias or c.name): ("InternalConfig" if c.name == "__typename" else cfg.get(c.name))
                for c in node.children
            }
        elif node.name == "__schema":
            schema_out: dict[str, object] = {}
            for child in node.children:
                ckey = child.alias or child.name
                if child.name == "queryType":
                    schema_out[ckey] = {(qc.alias or qc.name): "Query" for qc in child.children}
                elif child.name == "types":
                    schema_out[ckey] = _resolve_schema_types(child.children)
                else:
                    schema_out[ckey] = None
            data[key] = schema_out
        elif node.name == "__type":
            tname = str(node.args.get("name", ""))
            found = next((t for t in SCHEMA_TYPES if t["name"] == tname), None)
            data[key] = _resolve_introspection_type(found, node.children)
        elif node.name == "__typename":
            data[key] = "Query"
        else:
            data[key] = None
    return data


class TamboGraphHandler(BaseHTTPRequestHandler):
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
            self._json(200, {"status": "ok", "graphql_policy": "unbounded-introspection-open"})
            return
        if self.path == "/":
            self._json(
                200,
                {
                    "service": "tambo-graph",
                    "endpoint": "/graphql",
                    "sample_query": "{ teams { id name members { id name } } }",
                },
            )
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/graphql":
            self._json(404, {"error": "not_found"})
            return

        body = self._read_json()
        if body is None or not isinstance(body.get("query"), str):
            self._json(400, {"errors": [{"message": "invalid_graphql_request"}]})
            return

        try:
            ast = parse_graphql(body["query"])
        except GraphQLSyntaxError as exc:
            self._json(400, {"errors": [{"message": str(exc)}]})
            return

        self._json(200, {"data": execute_query_vulnerable(ast)})


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), TamboGraphHandler).serve_forever()


if __name__ == "__main__":
    main()
