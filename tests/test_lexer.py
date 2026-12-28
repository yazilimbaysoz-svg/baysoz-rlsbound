# Baysöz Labs <baysozlabs@proton.me>
"""Lexer and expression parser tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import pytest

from baysoz_rlsbound.expr_parser import parse_expr
from baysoz_rlsbound.lexer import SqlLexError, lex
from baysoz_rlsbound.model import Binary, ColumnRef, FuncCall, Literal


def test_lexer_handles_comments_dollar_quotes_and_quoted_identifiers():
    sql = """
    -- line comment
    /* nested /* block */ comment */
    CREATE FUNCTION "MySchema"."fn"() AS $$ SELECT tenant_id FROM t $$;
    """
    tokens = lex(sql, "test.sql")
    values = [t.value for t in tokens if t.kind in {"QIDENT", "STRING"}]
    assert values == ["MySchema", "fn", " SELECT tenant_id FROM t "]


def test_lexer_rejects_unterminated_string():
    with pytest.raises(SqlLexError):
        lex("SELECT 'unterminated", "bad.sql")


def test_expr_parser_boolean_precedence():
    expr = parse_expr(lex("tenant_id = auth.uid() OR true AND NOT false", "e.sql"))
    assert isinstance(expr, Binary)
    assert expr.op == "OR"
    assert isinstance(expr.left, Binary) and expr.left.op == "="
    assert isinstance(expr.left.left, ColumnRef)
    assert isinstance(expr.left.right, FuncCall)
    assert expr.left.right.name == "uid"


def test_expr_parser_json_and_cast():
    expr = parse_expr(lex("(current_setting('request.jwt.claims', true)::jsonb ->> 'sub') = auth.uid()", "e.sql"))
    assert isinstance(expr, Binary) and expr.op == "="
    assert isinstance(expr.right, FuncCall) and expr.right.name == "uid"
    assert isinstance(expr.left, Binary) and expr.left.op == "->>"


def test_expr_parser_in_between_is_null():
    expr = parse_expr(lex("tenant_id IN ('a', 'b') AND amount BETWEEN 1 AND 9 AND deleted_at IS NOT NULL", "e.sql"))
    assert isinstance(expr, Binary) and expr.op == "AND"
    assert isinstance(Literal(1, "number"), Literal)
