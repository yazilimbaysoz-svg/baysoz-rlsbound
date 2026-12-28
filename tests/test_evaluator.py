# Baysöz Labs <baysozlabs@proton.me>
"""Three-valued SQL logic evaluator tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from baysoz_rlsbound.evaluator import EvalContext, evaluate, identity_refs
from baysoz_rlsbound.expr_parser import parse_expr
from baysoz_rlsbound.lexer import lex


def expr(sql: str):
    return parse_expr(lex(sql, "expr.sql"))


def test_three_valued_null_comparison():
    ctx = EvalContext(row={"tenant_id": None})
    assert evaluate(expr("tenant_id = 'tenant-A'"), ctx) is None
    assert evaluate(expr("tenant_id IS NULL"), ctx) is True
    assert evaluate(expr("tenant_id IS NOT NULL"), ctx) is False
    assert evaluate(expr("tenant_id IS NULL OR tenant_id = 'tenant-A'"), ctx) is True


def test_and_or_truth_tables():
    assert evaluate(expr("true AND NULL"), EvalContext()) is None
    assert evaluate(expr("false AND NULL"), EvalContext()) is False
    assert evaluate(expr("true OR NULL"), EvalContext()) is True
    assert evaluate(expr("false OR NULL"), EvalContext()) is None
    assert evaluate(expr("NOT NULL"), EvalContext()) is None


def test_identity_refs_and_json_claim_binding():
    expression = expr("tenant_id = (current_setting('request.jwt.claims', true)::jsonb ->> 'tenant_id')")
    refs = identity_refs(expression)
    assert "current_setting(request.jwt.claims)" in refs
    ctx = EvalContext(
        row={"tenant_id": "tenant-B"},
        bindings={"current_setting(request.jwt.claims)": '{"tenant_id": "tenant-B"}'},
    )
    assert evaluate(expression, ctx) is True
    ctx.row["tenant_id"] = "tenant-A"
    assert evaluate(expression, ctx) is False


def test_numeric_and_in_between_predicates():
    ctx = EvalContext(row={"amount": "42", "tenant_id": "t1"})
    assert evaluate(expr("amount >= 40 AND amount <= 50"), ctx) is True
    assert evaluate(expr("tenant_id IN ('t0', 't1')"), ctx) is True
    assert evaluate(expr("tenant_id NOT IN ('t0', 't1')"), ctx) is False


def test_unknown_symbol_is_conservative():
    ctx: EvalContext = EvalContext(row={})
    assert evaluate(expr("tenant_id = auth.uid()"), ctx) is None
    assert "column:tenant_id" in ctx.unknowns
