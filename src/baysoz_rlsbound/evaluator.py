# Baysöz Labs <baysozlabs@proton.me>
"""Three-valued SQL logic evaluation and PostgreSQL RLS policy algebra."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .model import (
    Between,
    Binary,
    Cast,
    ColumnRef,
    Expr,
    FuncCall,
    InExpr,
    IsNull,
    Literal,
    Policy,
    Unary,
    UnknownExpr,
)

TriState = bool | None
TRUE: TriState = True
FALSE: TriState = False
UNKNOWN: TriState = None
UNKNOWN_SCALAR = object()

IDENTITY_FUNCTIONS = frozenset(
    {"uid", "user_id", "tenant_id", "current_user", "session_user", "role", "jwt", "claims"}
)
CLAIM_SOURCES = frozenset({"request.jwt.claims", "request.jwt.claim.sub", "app.tenant_id", "app.user_id"})
SPOOFABLE_PREFIXES = ("request.header.", "request.headers.", "request.query.", "request.cookie.")


@dataclass
class EvalContext:
    row: dict[str, str | None] = field(default_factory=dict)
    bindings: dict[str, str | None] = field(default_factory=dict)
    unknowns: set[str] = field(default_factory=set)

    def with_row(self, row: dict[str, str | None]) -> EvalContext:
        return EvalContext(row=row, bindings=dict(self.bindings), unknowns=set(self.unknowns))


def key_of(expr: FuncCall) -> str:
    name = expr.name
    if name in {"current_user", "session_user"}:
        return f"{name}()"
    if name == "current_setting" and expr.args and isinstance(expr.args[0], Literal):
        setting = str(expr.args[0].value)
        suffix = ""
        for arg in expr.args[1:]:
            if isinstance(arg, Literal) and arg.kind == "bool":
                suffix = "" if arg.value else "_missing_ok"
                break
        return f"current_setting({setting}{suffix})"
    args_repr = ",".join(_expr_key(arg) for arg in expr.args)
    return f"{name}({args_repr})"


def _expr_key(expr: Expr) -> str:
    if isinstance(expr, FuncCall):
        return key_of(expr)
    if isinstance(expr, ColumnRef):
        return expr.name
    if isinstance(expr, Literal):
        return repr(expr.value)
    if isinstance(expr, Binary):
        return f"({_expr_key(expr.left)} {expr.op} {_expr_key(expr.right)})"
    if isinstance(expr, Cast):
        return f"{_expr_key(expr.operand)}::{expr.type_name}"
    if isinstance(expr, UnknownExpr):
        return expr.sql
    return expr.__class__.__name__


def identity_refs(expr: Expr) -> set[str]:
    found: set[str] = set()

    def walk(node: Expr) -> None:
        if isinstance(node, FuncCall):
            name = node.name
            if name in {"current_user", "session_user"}:
                found.add(f"{name}()")
            elif name == "current_setting" and node.args and isinstance(node.args[0], Literal):
                found.add(f"current_setting({node.args[0].value})")
            elif name in IDENTITY_FUNCTIONS:
                found.add(key_of(node))
            for arg in node.args:
                walk(arg)
        elif isinstance(node, Binary):
            walk(node.left)
            walk(node.right)
        elif isinstance(node, Unary):
            walk(node.operand)
        elif isinstance(node, (IsNull, Cast)):
            walk(node.operand)
        elif isinstance(node, InExpr):
            walk(node.operand)
            for item in node.items:
                walk(item)
        elif isinstance(node, Between):
            walk(node.operand)
            walk(node.low)
            walk(node.high)

    walk(expr)
    return found


def claim_setting_names(expr: Expr) -> set[str]:
    names: set[str] = set()
    for ref in identity_refs(expr):
        match = re.fullmatch(r"current_setting\(([^)]+)\)", ref)
        if match:
            names.add(match.group(1))
    return names


def _and(a: TriState, b: TriState) -> TriState:
    if a is False or b is False:
        return False
    if a is None or b is None:
        return None
    return True


def _or(a: TriState, b: TriState) -> TriState:
    if a is True or b is True:
        return True
    if a is None or b is None:
        return None
    return False


def _not(a: TriState) -> TriState:
    return None if a is None else not a


def _compare(op: str, left: object, right: object) -> TriState:
    if left is None or right is None:
        return UNKNOWN
    lstr = str(left)
    rstr = str(right)
    lnum = _as_number(lstr)
    rnum = _as_number(rstr)
    a: object = lnum if lnum is not None else lstr
    b: object = rnum if rnum is not None else rstr
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        pass
    else:
        a, b = lstr, rstr
    try:
        if op == "=":
            return a == b
        if op in {"<>", "!="}:
            return a != b
        if op == "<":
            return a < b  # type: ignore[operator]
        if op == "<=":
            return a <= b  # type: ignore[operator]
        if op == ">":
            return a > b  # type: ignore[operator]
        if op == ">=":
            return a >= b  # type: ignore[operator]
    except TypeError:
        return UNKNOWN
    return UNKNOWN


def _as_number(value: str) -> int | float | None:
    try:
        if "." in value:
            return float(value)
        return int(value)
    except ValueError:
        return None


def evaluate(expr: Expr | None, ctx: EvalContext) -> TriState:
    if expr is None:
        return TRUE
    if isinstance(expr, Literal):
        if expr.value is None:
            return UNKNOWN
        if isinstance(expr.value, bool):
            return expr.value
        return TRUE if str(expr.value).lower() in {"true", "1", "t", "yes"} else FALSE
    if isinstance(expr, ColumnRef):
        if expr.name in ctx.row:
            val = ctx.row[expr.name]
            if val is None:
                return UNKNOWN
            return TRUE if str(val).lower() in {"true", "1", "t", "yes"} else FALSE
        ctx.unknowns.add(f"column:{expr.name}")
        return UNKNOWN
    if isinstance(expr, UnknownExpr):
        ctx.unknowns.add(f"expr:{expr.sql}")
        return UNKNOWN
    if isinstance(expr, Cast):
        return evaluate(expr.operand, ctx)
    if isinstance(expr, Unary):
        val = evaluate(expr.operand, ctx)
        if expr.op == "NOT":
            return _not(val)
        if expr.op in {"+", "-", "~"}:
            return val
        ctx.unknowns.add(f"unary:{expr.op}")
        return UNKNOWN
    if isinstance(expr, IsNull):
        val = _scalar(expr.operand, ctx)
        if val is UNKNOWN_SCALAR:
            return UNKNOWN
        result: TriState = val is None
        return _not(result) if expr.negated else result
    if isinstance(expr, FuncCall):
        return _evaluate_func(expr, ctx)
    if isinstance(expr, Binary):
        return _evaluate_binary(expr, ctx)
    if isinstance(expr, InExpr):
        target = _scalar(expr.operand, ctx)
        if target is UNKNOWN_SCALAR:
            return UNKNOWN
        saw_unknown = False
        matched = False
        for item in expr.items:
            candidate = _scalar(item, ctx)
            if candidate is UNKNOWN_SCALAR or candidate is None:
                saw_unknown = True
                continue
            if _compare("=", target, candidate) is True:
                matched = True
                break
        result: TriState = True if matched else (None if saw_unknown else False)
        return _not(result) if expr.negated else result
    if isinstance(expr, Between):
        value = _scalar(expr.operand, ctx)
        low = _scalar(expr.low, ctx)
        high = _scalar(expr.high, ctx)
        if value is UNKNOWN_SCALAR or low is UNKNOWN_SCALAR or high is UNKNOWN_SCALAR:
            return UNKNOWN
        result = _and(_compare(">=", value, low), _compare("<=", value, high))
        return _not(result) if expr.negated else result
    return UNKNOWN


def _scalar(expr: Expr, ctx: EvalContext) -> object:
    if isinstance(expr, ColumnRef):
        if expr.name in ctx.row:
            return ctx.row[expr.name]
        ctx.unknowns.add(f"column:{expr.name}")
        return UNKNOWN_SCALAR
    if isinstance(expr, FuncCall) and key_of(expr) in ctx.bindings:
        return ctx.bindings[key_of(expr)]
    if isinstance(expr, Literal):
        if expr.value is None:
            return None
        if isinstance(expr.value, bool):
            return "true" if expr.value else "false"
        return expr.value
    if isinstance(expr, Cast):
        return _scalar(expr.operand, ctx)
    if isinstance(expr, Binary) and expr.op in {"->", "->>"}:
        return _json_extract(_scalar(expr.left, ctx), _scalar(expr.right, ctx))
    value = evaluate(expr, ctx)
    if value is True:
        return "true"
    if value is False:
        return "false"
    if value is None and isinstance(expr, FuncCall) and key_of(expr) in ctx.bindings:
        return ctx.bindings[key_of(expr)]
    return UNKNOWN_SCALAR


def _json_extract(payload: object, key: object) -> object:
    if payload is UNKNOWN_SCALAR or payload is None or key is UNKNOWN_SCALAR:
        return UNKNOWN_SCALAR
    import json

    try:
        data = json.loads(str(payload))
    except (ValueError, TypeError):
        return UNKNOWN_SCALAR
    if isinstance(data, dict) and isinstance(key, str):
        value = data.get(key)
        return None if value is None else str(value)
    return UNKNOWN_SCALAR


def _evaluate_func(expr: FuncCall, ctx: EvalContext) -> TriState:
    key = key_of(expr)
    if key in ctx.bindings:
        val = ctx.bindings[key]
        if val is None:
            return UNKNOWN
        return TRUE if str(val).lower() in {"true", "1", "t"} else FALSE
    if expr.name in {"coalesce", "nullif"}:
        vals = [_scalar(arg, ctx) for arg in expr.args]
        if expr.name == "coalesce":
            for val in vals:
                if val is not UNKNOWN_SCALAR and val is not None:
                    return TRUE if str(val).lower() in {"true", "1", "t"} else FALSE
            return UNKNOWN
        return TRUE if len(vals) == 2 and vals[0] != vals[1] else FALSE
    if expr.name in {"pg_has_role", "has_schema_privilege", "has_table_privilege"}:
        return TRUE if ctx.bindings.get(key) == "true" else UNKNOWN
    ctx.unknowns.add(f"func:{key}")
    return UNKNOWN


def _evaluate_binary(expr: Binary, ctx: EvalContext) -> TriState:
    if expr.op == "AND":
        return _and(evaluate(expr.left, ctx), evaluate(expr.right, ctx))
    if expr.op == "OR":
        return _or(evaluate(expr.left, ctx), evaluate(expr.right, ctx))
    if expr.op == "=>":
        return UNKNOWN
    if expr.op in {"->", "->>", "||", "[]", "+", "-", "*", "/", "%"}:
        val = _scalar(expr, ctx)
        if val is UNKNOWN_SCALAR or val is None:
            return UNKNOWN
        return TRUE if str(val).lower() in {"true", "1", "t"} else FALSE
    left = _scalar(expr.left, ctx)
    right = _scalar(expr.right, ctx)
    if left is UNKNOWN_SCALAR or right is UNKNOWN_SCALAR:
        return UNKNOWN
    op = expr.op.split(" ", 1)[0]
    if op in {"=", "<>", "!=", "<", "<=", ">", ">="}:
        return _compare(op, left, right)
    if op in {"~~", "~~*", "!~~", "~", "~*", "!~"}:
        if left is None or not isinstance(right, str):
            return UNKNOWN
        if op in {"~~", "~~*", "!~~"}:
            regex = "^" + "".join(
                ".*" if ch == "%" else "." if ch == "_" else re.escape(ch) for ch in right
            ) + "$"
            flags = re.IGNORECASE if op == "~~*" else 0
            matched = re.match(regex, str(left), flags) is not None
        else:
            matched = re.search(right, str(left)) is not None
        return (not matched) if op.startswith("!") else matched
    ctx.unknowns.add(f"op:{expr.op}")
    return UNKNOWN


def effective_predicate(policies: list[Policy], command: str, position: str) -> Expr | None:
    """Build PostgreSQL's effective predicate: OR(permissive) AND AND(restrictive).

    position is 'using' or 'check'. Returns None when no applicable policy grants access.
    """
    permissive: list[Expr] = []
    restrictive: list[Expr] = []
    for policy in policies:
        if policy.command not in {"ALL", command}:
            continue
        if position == "using":
            if command == "INSERT":
                continue
            expr = policy.using_expr
            if expr is None:
                expr = Literal(True, "bool") if policy.kind == "permissive" else None
        else:
            if command not in {"INSERT", "UPDATE"}:
                continue
            expr = policy.check_expr
            if expr is None:
                expr = policy.using_expr
            if expr is None:
                expr = Literal(True, "bool") if policy.kind == "permissive" else None
        if expr is None:
            continue
        (permissive if policy.kind == "permissive" else restrictive).append(expr)
    if not permissive and not restrictive:
        return None
    if not permissive:
        permissive = []
        combined: Expr = restrictive[0]
        for expr in restrictive[1:]:
            combined = Binary("AND", combined, expr)
        return combined
    result: Expr = permissive[0]
    for expr in permissive[1:]:
        result = Binary("OR", result, expr)
    for expr in restrictive:
        result = Binary("AND", result, expr)
    return result


def applicable_policies(policies: list[Policy], table: str, command: str, role: str) -> list[Policy]:
    selected: list[Policy] = []
    for policy in policies:
        if policy.table != table or not policy.active:
            continue
        if policy.command not in {"ALL", command}:
            continue
        if not policy.roles or role in policy.roles or "PUBLIC" in policy.roles:
            selected.append(policy)
    return selected
