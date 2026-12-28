# Baysöz Labs <baysozlabs@proton.me>
"""Deterministic PostgreSQL SQL lexer for offline DDL and policy-expression analysis."""

from __future__ import annotations

from dataclasses import dataclass

from .model import SourceLoc, Token

OPERATOR_TOKENS = (
    "->>",
    "::",
    "->",
    "<>",
    "!=",
    "<=",
    ">=",
    "||",
    "~*",
    "!~",
    "!~~",
    "~~*",
)
SINGLE_OPERATORS = set("=<>+-*/%!~@#&|^?")


class SqlLexError(ValueError):
    """Raised when a SQL token cannot be resolved."""


@dataclass
class Lexer:
    text: str
    file: str

    def tokenize(self) -> list[Token]:
        tokens: list[Token] = []
        i = 0
        n = len(self.text)
        line = 1
        col = 1

        def advance(count: int = 1) -> None:
            nonlocal i, line, col
            for _ in range(count):
                if self.text[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1

        def loc() -> SourceLoc:
            return SourceLoc(self.file, line, col)

        while i < n:
            ch = self.text[i]
            if ch.isspace():
                advance()
                continue
            if ch == "-" and i + 1 < n and self.text[i + 1] == "-":
                while i < n and self.text[i] != "\n":
                    advance()
                continue
            if ch == "/" and i + 1 < n and self.text[i + 1] == "*":
                depth = 1
                advance(2)
                while i < n and depth > 0:
                    if self.text[i : i + 2] == "/*":
                        depth += 1
                        advance(2)
                    elif self.text[i : i + 2] == "*/":
                        depth -= 1
                        advance(2)
                    else:
                        advance()
                if depth != 0:
                    raise SqlLexError(f"unterminated block comment at {loc().as_dict()}")
                continue
            if ch == "$":
                end = self.text.find("$", i + 1)
                if end != -1:
                    tag = self.text[i : end + 1]
                    if tag[1:-1].isidentifier() or tag == "$$":
                        body_end = self.text.find(tag, end + 1)
                        if body_end == -1:
                            raise SqlLexError(f"unterminated dollar quote at {loc().as_dict()}")
                        start_loc = loc()
                        value = self.text[end + 1 : body_end]
                        tokens.append(Token("STRING", value, start_loc))
                        advance(body_end + len(tag) - i)
                        continue
            start = loc()
            if ch == "'":
                value_chars: list[str] = []
                advance()
                closed = False
                while i < n:
                    if self.text[i] == "'":
                        if i + 1 < n and self.text[i + 1] == "'":
                            value_chars.append("'")
                            advance(2)
                            continue
                        advance()
                        closed = True
                        break
                    value_chars.append(self.text[i])
                    advance()
                if not closed:
                    raise SqlLexError(f"unterminated string literal at {start.as_dict()}")
                tokens.append(Token("STRING", "".join(value_chars), start))
                continue
            if ch == '"':
                value_chars = []
                advance()
                closed = False
                while i < n:
                    if self.text[i] == '"':
                        if i + 1 < n and self.text[i + 1] == '"':
                            value_chars.append('"')
                            advance(2)
                            continue
                        advance()
                        closed = True
                        break
                    value_chars.append(self.text[i])
                    advance()
                if not closed:
                    raise SqlLexError(f"unterminated quoted identifier at {start.as_dict()}")
                tokens.append(Token("QIDENT", "".join(value_chars), start))
                continue
            if ch.isdigit() or (ch == "." and i + 1 < n and self.text[i + 1].isdigit()):
                raw: list[str] = []
                while i < n and (self.text[i].isdigit() or self.text[i] == "."):
                    raw.append(self.text[i])
                    advance()
                tokens.append(Token("NUMBER", "".join(raw), start))
                continue
            if ch.isalpha() or ch == "_":
                raw = []
                while i < n and (self.text[i].isalnum() or self.text[i] in "_$"):
                    raw.append(self.text[i])
                    advance()
                tokens.append(Token("IDENT", "".join(raw), start))
                continue
            if ch == "(":
                tokens.append(Token("LPAREN", ch, start))
                advance()
                continue
            if ch == ")":
                tokens.append(Token("RPAREN", ch, start))
                advance()
                continue
            if ch == ",":
                tokens.append(Token("COMMA", ",", start))
                advance()
                continue
            if ch == ";":
                tokens.append(Token("SEMI", ";", start))
                advance()
                continue
            if ch == ".":
                tokens.append(Token("DOT", ".", start))
                advance()
                continue
            if ch in "[":
                tokens.append(Token("LBRACKET", ch, start))
                advance()
                continue
            if ch in "]":
                tokens.append(Token("RBRACKET", ch, start))
                advance()
                continue
            matched = None
            for op in OPERATOR_TOKENS:
                if self.text.startswith(op, i):
                    matched = op
                    break
            if matched is not None:
                tokens.append(Token("OP", matched, start))
                advance(len(matched))
                continue
            if ch in SINGLE_OPERATORS:
                tokens.append(Token("OP", ch, start))
                advance()
                continue
            raise SqlLexError(f"unexpected character {ch!r} at {start.as_dict()}")
        tokens.append(Token("EOF", "", SourceLoc(self.file, line, col)))
        return tokens


def lex(text: str, file: str = "<input>") -> list[Token]:
    return Lexer(text, file).tokenize()
