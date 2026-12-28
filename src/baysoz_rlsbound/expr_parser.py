# Baysöz Labs <baysozlabs@proton.me>
"""Recursive-descent parser for PostgreSQL boolean and scalar policy expressions."""

from __future__ import annotations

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
    Token,
    Unary,
    UnknownExpr,
)

COMPARISON_OPS = frozenset({"=", "<>", "!=", "<", "<=", ">", ">=", "~~", "!~~", "~~*", "~", "~*", "!~"})
ADDITIVE_OPS = frozenset({"+", "-"})
MULTIPLICATIVE_OPS = frozenset({"*", "/", "%", "->", "->>"})


class ExprParser:
    def __init__(self, tokens: list[Token], start: int = 0) -> None:
        self.tokens = tokens
        self.pos = start

    def peek(self, offset: int = 0) -> Token:
        idx = min(self.pos + offset, len(self.tokens) - 1)
        return self.tokens[idx]

    def match_kw(self, *words: str) -> bool:
        return self.is_kw(*words)

    def is_kw(self, *words: str, offset: int = 0) -> bool:
        tok = self.peek(offset)
        return tok.kind == "IDENT" and tok.upper in {word.upper() for word in words}

    def eat_kw(self, *words: str) -> bool:
        if self.match_kw(*words):
            self.pos += 1
            return True
        return False

    def match_op(self, *ops: str) -> bool:
        return self.peek().kind == "OP" and self.peek().value in ops

    def parse(self) -> Expr:
        return self.parse_or()

    def parse_or(self) -> Expr:
        node = self.parse_and()
        while self.eat_kw("OR"):
            node = Binary("OR", node, self.parse_and())
        return node

    def parse_and(self) -> Expr:
        node = self.parse_not()
        while self.eat_kw("AND"):
            node = Binary("AND", node, self.parse_not())
        return node

    def parse_not(self) -> Expr:
        if self.eat_kw("NOT"):
            return Unary("NOT", self.parse_not())
        return self.parse_comparison()

    def parse_comparison(self) -> Expr:
        left = self.parse_additive()
        if self.eat_kw("IS"):
            negated = self.eat_kw("NOT")
            if self.eat_kw("NULL"):
                return IsNull(left, negated)
            if self.eat_kw("TRUE"):
                return Binary("<>" if negated else "=", left, Literal(True, "bool"))
            if self.eat_kw("FALSE"):
                return Binary("<>" if negated else "=", left, Literal(False, "bool"))
            return UnknownExpr("IS ...")
        negated = False
        if self.match_kw("NOT") and (
            self.peek(1).kind == "IDENT"
            and self.peek(1).upper in {"IN", "BETWEEN", "LIKE", "ILIKE", "SIMILAR"}
        ):
            negated = True
            self.pos += 1
        if self.eat_kw("IN"):
            if not self.match_kw("ANY", "ALL", "SELECT"):
                if self.peek().kind == "LPAREN":
                    self.pos += 1
                    items: list[Expr] = []
                    while not self.peek().kind == "RPAREN" and self.peek().kind != "EOF":
                        items.append(self.parse_or())
                        if self.peek().kind == "COMMA":
                            self.pos += 1
                    self.pos += 1 if self.peek().kind == "RPAREN" else 0
                    return InExpr(left, tuple(items), negated)
            return UnknownExpr("IN ...")
        if self.eat_kw("BETWEEN"):
            low = self.parse_additive()
            self.eat_kw("AND")
            high = self.parse_additive()
            return Between(left, low, high, negated)
        if self.eat_kw("LIKE", "ILIKE"):
            op = "LIKE" if negated else "~~"
            return Binary(op, left, self.parse_additive())
        if self.match_op(*COMPARISON_OPS):
            op = self.peek().value
            self.pos += 1
            right = self.parse_additive()
            if self.match_kw("ANY", "ALL") and self.peek(1).kind == "LPAREN":
                quantifier = self.peek().upper
                self.pos += 2
                items = []
                while self.peek().kind != "RPAREN" and self.peek().kind != "EOF":
                    items.append(self.parse_or())
                    if self.peek().kind == "COMMA":
                        self.pos += 1
                    else:
                        break
                if self.peek().kind == "RPAREN":
                    self.pos += 1
                return Binary(f"{op} {quantifier}", left, InExpr(right, tuple(items)))
            return Binary(op, left, right)
        return left

    def parse_additive(self) -> Expr:
        node = self.parse_multiplicative()
        while self.match_op(*ADDITIVE_OPS):
            op = self.peek().value
            self.pos += 1
            node = Binary(op, node, self.parse_multiplicative())
        return node

    def parse_multiplicative(self) -> Expr:
        node = self.parse_cast()
        while self.match_op(*MULTIPLICATIVE_OPS):
            op = self.peek().value
            self.pos += 1
            node = Binary(op, node, self.parse_cast())
        return node

    def parse_cast(self) -> Expr:
        node = self.parse_primary()
        while self.match_op("::"):
            self.pos += 1
            type_parts: list[str] = []
            while (
                self.peek().kind in {"IDENT", "QIDENT", "DOT"}
                or (self.peek().kind == "OP" and self.peek().value == "[]")
            ):
                type_parts.append(self.peek().value)
                self.pos += 1
            if self.peek().kind == "LPAREN":
                depth = 1
                self.pos += 1
                while depth > 0 and self.peek().kind != "EOF":
                    if self.peek().kind == "LPAREN":
                        depth += 1
                    elif self.peek().kind == "RPAREN":
                        depth -= 1
                    self.pos += 1
            node = Cast(node, "".join(type_parts))
        return node

    def parse_primary(self) -> Expr:
        tok = self.peek()
        if tok.kind == "LPAREN":
            self.pos += 1
            node = self.parse_or()
            if self.peek().kind == "RPAREN":
                self.pos += 1
            return node
        if tok.kind == "NUMBER":
            self.pos += 1
            value: str | int | float = tok.value
            if "." in tok.value:
                value = float(tok.value)
            else:
                value = int(tok.value)
            return Literal(value, "number")
        if tok.kind == "STRING":
            self.pos += 1
            return Literal(tok.value, "string")
        if tok.kind == "IDENT":
            upper = tok.upper
            if upper in {"TRUE", "FALSE"}:
                self.pos += 1
                return Literal(upper == "TRUE", "bool")
            if upper == "NULL":
                self.pos += 1
                return Literal(None, "null")
            if upper == "CURRENT_USER":
                self.pos += 1
                return FuncCall("current_user", ())
            if upper == "SESSION_USER":
                self.pos += 1
                return FuncCall("session_user", ())
            qualifiers: list[str] = []
            name = tok.value.lower()
            self.pos += 1
            while self.peek().kind == "DOT" and self.peek(1).kind in {"IDENT", "QIDENT"}:
                qualifiers.append(name)
                self.pos += 1
                next_tok = self.peek()
                name = next_tok.value if next_tok.kind == "QIDENT" else next_tok.value.lower()
                self.pos += 1
            args: list[Expr] = []
            if self.peek().kind == "LPAREN":
                self.pos += 1
                while self.peek().kind != "RPAREN" and self.peek().kind != "EOF":
                    if self.match_kw("DISTINCT", "ALL", "ORDER", "BY"):
                        self.pos += 1
                        continue
                    if self.match_kw("SETOF"):
                        self.pos += 1
                        continue
                    start = self.pos
                    arg = self.parse_or()
                    if self.match_op("=>"):
                        self.pos += 1
                        arg = Binary("=>", arg, self.parse_or())
                    if arg != UnknownExpr("") or self.pos > start:
                        args.append(arg)
                    if self.peek().kind == "COMMA":
                        self.pos += 1
                    else:
                        break
                if self.peek().kind == "RPAREN":
                    self.pos += 1
                return FuncCall(name.lower(), tuple(args))
            node: Expr = ColumnRef(name, tuple(qualifiers))
            while self.match_op("->", "->>") or self.peek().kind in {"LBRACKET", "DOT"}:
                if self.match_op("->", "->>"):
                    op = self.peek().value
                    self.pos += 1
                    node = Binary(op, node, self.parse_primary())
                elif self.peek().kind == "LBRACKET":
                    self.pos += 1
                    idx = self.parse_or()
                    if self.peek().kind == "RBRACKET":
                        self.pos += 1
                    node = Binary("[]", node, idx)
                else:
                    self.pos += 1
                    if self.peek().kind in {"IDENT", "QIDENT"}:
                        node = Binary("->", node, Literal(self.peek().value, "string"))
                        self.pos += 1
            return node
        if tok.kind == "QIDENT":
            name = tok.value
            self.pos += 1
            node: Expr = ColumnRef(name)
            while self.match_op("->", "->>"):
                op = self.peek().value
                self.pos += 1
                node = Binary(op, node, self.parse_primary())
            return node
        if tok.kind == "OP" and tok.value in {"+", "-", "~"}:
            self.pos += 1
            return Unary(tok.value, self.parse_primary())
        return UnknownExpr(tok.value)


def parse_expr(tokens: list[Token], start: int = 0) -> Expr:
    return ExprParser(tokens, start).parse()
