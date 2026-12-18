"""Pacha Validator endurecido — longitud <= 64, validación lineal AST y Thompson NFA O(n)."""

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from typing import Callable
from urllib.parse import urlsplit

MAX_INPUT_LENGTH = 64
MAX_PATTERN_LENGTH = 64
MAX_BOUNDED_REPEAT = 64
MAX_NFA_STATES = 256
MAX_BODY_BYTES = 16384


class UnsafePatternError(ValueError):
    """Patrón inválido o con constructos de complejidad no lineal."""


@dataclass
class _AstNode:
    has_quantifier: bool
    has_alternation: bool


@dataclass
class _CharNode(_AstNode):
    pred: Callable[[str], bool]


@dataclass
class _ConcatNode(_AstNode):
    items: list[_AstNode]


@dataclass
class _AltNode(_AstNode):
    branches: list[_AstNode]


@dataclass
class _RepeatNode(_AstNode):
    child: _AstNode
    min_rep: int
    max_rep: int | None


def _make_escape_pred(esc: str) -> Callable[[str], bool]:
    if esc == "d":
        return lambda ch: "0" <= ch <= "9"
    if esc == "D":
        return lambda ch: not ("0" <= ch <= "9")
    if esc == "w":
        return lambda ch: ch.isalnum() or ch == "_"
    if esc == "W":
        return lambda ch: not (ch.isalnum() or ch == "_")
    if esc == "s":
        return lambda ch: ch in " \t\r\n\f\v"
    if esc == "S":
        return lambda ch: ch not in " \t\r\n\f\v"
    if esc in "\\.-_+*?()[]{}|^$/":
        return lambda ch, lit=esc: ch == lit
    raise UnsafePatternError(f"unsupported_escape:\\{esc}")


def _parse_char_class(pattern: str, pos: int) -> tuple[Callable[[str], bool], int]:
    n = len(pattern)
    pos += 1  # consume '['
    negated = False
    if pos < n and pattern[pos] == "^":
        negated = True
        pos += 1

    single_chars: set[str] = set()
    ranges: list[tuple[str, str]] = []
    extra_preds: list[Callable[[str], bool]] = []
    first = True

    while pos < n:
        ch = pattern[pos]
        if ch == "]" and not first:
            pos += 1
            if not single_chars and not ranges and not extra_preds:
                raise UnsafePatternError("empty_char_class")

            def _match(c: str) -> bool:
                ok = c in single_chars or any(lo <= c <= hi for lo, hi in ranges) or any(p(c) for p in extra_preds)
                return not ok if negated else ok

            return _match, pos

        first = False
        if ch == "\\":
            pos += 1
            if pos >= n:
                raise UnsafePatternError("unterminated_escape_in_char_class")
            esc = pattern[pos]
            pos += 1
            if esc in ("d", "D", "w", "W", "s", "S"):
                extra_preds.append(_make_escape_pred(esc))
            else:
                single_chars.add(esc)
            continue

        start_ch = ch
        pos += 1
        if pos + 1 < n and pattern[pos] == "-" and pattern[pos + 1] != "]":
            end_ch = pattern[pos + 1]
            if end_ch == "\\":
                raise UnsafePatternError("escaped_range_endpoint_unsupported")
            if ord(start_ch) > ord(end_ch):
                raise UnsafePatternError("invalid_char_range")
            ranges.append((start_ch, end_ch))
            pos += 2
        else:
            single_chars.add(start_ch)

    raise UnsafePatternError("unterminated_char_class")


def parse_linear_regex(pattern: str) -> _AstNode:
    """Analiza un subconjunto lineal determinista rechazando cuantificadores anidados o no lineales."""
    if not isinstance(pattern, str) or not pattern:
        raise UnsafePatternError("empty_pattern")
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise UnsafePatternError("pattern_length_exceeded")

    body = pattern
    if body.startswith("^"):
        body = body[1:]
    if body.endswith("$"):
        bs_count = 0
        idx = len(body) - 2
        while idx >= 0 and body[idx] == "\\":
            bs_count += 1
            idx -= 1
        if bs_count % 2 == 0:
            body = body[:-1]
    if not body:
        raise UnsafePatternError("empty_pattern_body")

    n = len(body)
    pos = 0

    def parse_expr() -> _AstNode:
        branches = [parse_branch()]
        while pos < n and body[pos] == "|":
            _advance()
            branches.append(parse_branch())
        if len(branches) == 1:
            return branches[0]
        return _AltNode(
            has_quantifier=any(b.has_quantifier for b in branches),
            has_alternation=True,
            branches=branches,
        )

    def parse_branch() -> _AstNode:
        items: list[_AstNode] = []
        while pos < n and body[pos] not in ("|", ")"):
            items.append(parse_piece())
        if not items:
            raise UnsafePatternError("empty_alternation_branch")
        if len(items) == 1:
            return items[0]
        return _ConcatNode(
            has_quantifier=any(it.has_quantifier for it in items),
            has_alternation=any(it.has_alternation for it in items),
            items=items,
        )

    def _advance() -> str:
        nonlocal pos
        ch = body[pos]
        pos += 1
        return ch

    def parse_piece() -> _AstNode:
        nonlocal pos
        atom = parse_atom()
        if pos >= n or body[pos] not in ("*", "+", "?", "{"):
            return atom

        if atom.has_quantifier:
            raise UnsafePatternError("nested_quantifiers_forbidden")
        if atom.has_alternation:
            raise UnsafePatternError("quantified_alternation_forbidden")

        qch = _advance()
        if qch == "*":
            min_rep, max_rep = 0, None
        elif qch == "+":
            min_rep, max_rep = 1, None
        elif qch == "?":
            min_rep, max_rep = 0, 1
        else:
            close = body.find("}", pos)
            if close == -1:
                raise UnsafePatternError("unterminated_repeat_brace")
            spec = body[pos:close]
            pos = close + 1
            if "," in spec:
                parts = spec.split(",", 1)
                if not parts[0].isdigit():
                    raise UnsafePatternError("invalid_repeat_bounds")
                min_rep = int(parts[0])
                if parts[1] == "":
                    max_rep = None
                elif parts[1].isdigit():
                    max_rep = int(parts[1])
                else:
                    raise UnsafePatternError("invalid_repeat_bounds")
            else:
                if not spec.isdigit():
                    raise UnsafePatternError("invalid_repeat_bounds")
                min_rep = int(spec)
                max_rep = min_rep

            if min_rep > MAX_BOUNDED_REPEAT or (max_rep is not None and (max_rep > MAX_BOUNDED_REPEAT or max_rep < min_rep)):
                raise UnsafePatternError("repeat_bounds_exceeded")

        if pos < n and body[pos] in ("*", "+", "?", "{"):
            raise UnsafePatternError("chained_quantifiers_forbidden")

        return _RepeatNode(
            has_quantifier=True,
            has_alternation=atom.has_alternation,
            child=atom,
            min_rep=min_rep,
            max_rep=max_rep,
        )

    def parse_atom() -> _AstNode:
        nonlocal pos
        ch = body[pos]
        if ch in ("^", "$"):
            raise UnsafePatternError("mid_pattern_anchor_unsupported")
        if ch in ("*", "+", "?", "{", "]", "}"):
            raise UnsafePatternError("unexpected_metacharacter")
        if ch == "(":
            _advance()
            if pos < n and body[pos] == "?":
                if body[pos : pos + 2] == "?:":
                    pos += 2
                else:
                    raise UnsafePatternError("unsupported_group_extension")
            inner = parse_expr()
            if pos >= n or body[pos] != ")":
                raise UnsafePatternError("unclosed_group")
            _advance()
            return inner
        if ch == "[":
            pred, next_pos = _parse_char_class(body, pos)
            pos = next_pos
            return _CharNode(has_quantifier=False, has_alternation=False, pred=pred)
        if ch == "\\":
            _advance()
            if pos >= n:
                raise UnsafePatternError("trailing_backslash")
            esc = _advance()
            if esc.isdigit():
                raise UnsafePatternError("backreferences_forbidden")
            return _CharNode(has_quantifier=False, has_alternation=False, pred=_make_escape_pred(esc))
        if ch == ".":
            _advance()
            return _CharNode(has_quantifier=False, has_alternation=False, pred=lambda c: c != "\n")
        _advance()
        return _CharNode(has_quantifier=False, has_alternation=False, pred=lambda c, lit=ch: c == lit)

    ast = parse_expr()
    if pos != n:
        raise UnsafePatternError("unexpected_trailing_pattern_tokens")
    return ast


class _NfaState:
    __slots__ = ("pred", "eps1", "eps2", "out")

    def __init__(self, pred: Callable[[str], bool] | None = None) -> None:
        self.pred = pred
        self.eps1: int | None = None
        self.eps2: int | None = None
        self.out: int | None = None


class LinearNfaMatcher:
    """Autómata de Thompson compilado para ejecución estricta O(n) sin retroceso."""

    def __init__(self, ast: _AstNode) -> None:
        self.states: list[_NfaState] = []
        self.start_idx, self.accept_idx = self._compile(ast)

    def _new_state(self, pred: Callable[[str], bool] | None = None) -> int:
        if len(self.states) >= MAX_NFA_STATES:
            raise UnsafePatternError("nfa_state_limit_exceeded")
        self.states.append(_NfaState(pred=pred))
        return len(self.states) - 1

    def _compile(self, node: _AstNode) -> tuple[int, int]:
        if isinstance(node, _CharNode):
            s = self._new_state(pred=node.pred)
            e = self._new_state()
            self.states[s].out = e
            return s, e

        if isinstance(node, _ConcatNode):
            first_s, prev_e = self._compile(node.items[0])
            for item in node.items[1:]:
                ns, ne = self._compile(item)
                self.states[prev_e].eps1 = ns
                prev_e = ne
            return first_s, prev_e

        if isinstance(node, _AltNode):
            cur_s, cur_e = self._compile(node.branches[0])
            for branch in node.branches[1:]:
                bs, be = self._compile(branch)
                alt_s = self._new_state()
                alt_e = self._new_state()
                self.states[alt_s].eps1 = cur_s
                self.states[alt_s].eps2 = bs
                self.states[cur_e].eps1 = alt_e
                self.states[be].eps1 = alt_e
                cur_s, cur_e = alt_s, alt_e
            return cur_s, cur_e

        if isinstance(node, _RepeatNode):
            parts: list[tuple[int, int]] = []
            for _ in range(node.min_rep):
                parts.append(self._compile(node.child))

            if node.max_rep is None:
                body_s, body_e = self._compile(node.child)
                loop_s = self._new_state()
                loop_e = self._new_state()
                self.states[loop_s].eps1 = body_s
                self.states[loop_s].eps2 = loop_e
                self.states[body_e].eps1 = body_s
                self.states[body_e].eps2 = loop_e
                parts.append((loop_s, loop_e))
            else:
                for _ in range(node.max_rep - node.min_rep):
                    body_s, body_e = self._compile(node.child)
                    opt_s = self._new_state()
                    opt_e = self._new_state()
                    self.states[opt_s].eps1 = body_s
                    self.states[opt_s].eps2 = opt_e
                    self.states[body_e].eps1 = opt_e
                    parts.append((opt_s, opt_e))

            if not parts:
                s = self._new_state()
                return s, s
            first_s, prev_e = parts[0]
            for ps, pe in parts[1:]:
                self.states[prev_e].eps1 = ps
                prev_e = pe
            return first_s, prev_e

        raise UnsafePatternError("unknown_ast_node")

    def _epsilon_closure(self, initial: set[int]) -> set[int]:
        closure = set(initial)
        stack = list(initial)
        while stack:
            idx = stack.pop()
            st = self.states[idx]
            for nxt in (st.eps1, st.eps2):
                if nxt is not None and nxt not in closure:
                    closure.add(nxt)
                    stack.append(nxt)
        return closure

    def fullmatch_linear(self, text: str) -> tuple[bool, int]:
        current = self._epsilon_closure({self.start_idx})
        steps = 1
        for ch in text:
            next_states: set[int] = set()
            for idx in current:
                st = self.states[idx]
                if st.pred is not None and st.out is not None and st.pred(ch):
                    next_states.add(st.out)
            current = self._epsilon_closure(next_states)
            steps += 1
        return (self.accept_idx in current), steps


def evaluate_linear_strict(pattern: object, text: object) -> dict:
    """Valida entrada <= 64, patrón lineal sin anidamiento y ejecuta Thompson NFA O(n)."""
    if not isinstance(pattern, str) or not pattern or not isinstance(text, str):
        raise ValueError("missing_pattern_or_text")
    if len(text) > MAX_INPUT_LENGTH:
        raise ValueError("input_too_long")

    ast = parse_linear_regex(pattern)
    matcher = LinearNfaMatcher(ast)
    matched, steps = matcher.fullmatch_linear(text)
    return {
        "matched": matched,
        "steps": steps,
        "input_length": len(text),
        "complexity": "O(n)",
        "engine": "thompson-nfa-linear",
    }


class PatchedPachaValidatorHandler(BaseHTTPRequestHandler):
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
        path = urlsplit(self.path).path

        if path == "/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "service": "pacha-validator",
                    "engine_mode": "thompson-nfa-linear",
                    "max_input_length": MAX_INPUT_LENGTH,
                    "max_pattern_length": MAX_PATTERN_LENGTH,
                },
            )
            return

        if path == "/":
            self._json(
                200,
                {
                    "service": "pacha-validator",
                    "endpoints": ["/health", "/api/v1/validate/status", "/api/v1/validate/pattern"],
                    "limits": {
                        "max_input_length": MAX_INPUT_LENGTH,
                        "max_pattern_length": MAX_PATTERN_LENGTH,
                    },
                },
            )
            return

        if path == "/api/v1/validate/status":
            self._json(
                200,
                {
                    "service": "pacha-validator",
                    "status": "ok",
                    "engine": "thompson-nfa-linear",
                    "max_input_length": MAX_INPUT_LENGTH,
                    "max_pattern_length": MAX_PATTERN_LENGTH,
                },
            )
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if urlsplit(self.path).path != "/api/v1/validate/pattern":
            self._json(404, {"error": "not_found"})
            return

        body = self._read_json()
        if body is None:
            self._json(400, {"error": "invalid_json"})
            return

        try:
            result = evaluate_linear_strict(body.get("pattern"), body.get("text"))
        except UnsafePatternError as exc:
            self._json(400, {"error": "unsafe_or_invalid_pattern", "detail": str(exc)})
            return
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return

        self._json(200, result)


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", 8000), PatchedPachaValidatorHandler).serve_forever()


if __name__ == "__main__":
    main()
