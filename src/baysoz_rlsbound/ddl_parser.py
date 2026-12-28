# Baysöz Labs <baysozlabs@proton.me>
"""PostgreSQL migration DDL parser producing a replayed, cross-file MigrationState."""

from __future__ import annotations

from .expr_parser import ExprParser
from .lexer import lex
from .model import (
    Column,
    Expr,
    Grant,
    MigrationState,
    Role,
    SourceLoc,
    SqlFunction,
    SqlView,
    Table,
    Token,
)

DML_PRIVILEGES = frozenset({"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "ALL"})
COMMANDS = frozenset({"ALL", "SELECT", "INSERT", "UPDATE", "DELETE"})


class DdlParser:
    def __init__(self, tokens: list[Token], file: str, state: MigrationState) -> None:
        self.tokens = tokens
        self.file = file
        self.state = state
        self.pos = 0

    def peek(self, offset: int = 0) -> Token:
        return self.tokens[min(self.pos + offset, len(self.tokens) - 1)]

    def loc(self) -> SourceLoc:
        return self.peek().loc

    def is_kw(self, *words: str, offset: int = 0) -> bool:
        tok = self.peek(offset)
        return tok.kind == "IDENT" and tok.upper in {word.upper() for word in words}

    def match_kw(self, *words: str, offset: int = 0) -> bool:
        return self.is_kw(*words, offset=offset)

    def eat_kw(self, *words: str) -> bool:
        if self.is_kw(*words):
            self.pos += 1
            return True
        return False

    def skip_kws(self, *words: str) -> None:
        while self.is_kw(*words):
            self.pos += 1

    def tok_value(self) -> str:
        tok = self.peek()
        if tok.kind in {"IDENT", "QIDENT", "STRING", "NUMBER", "OP"}:
            self.pos += 1
            return tok.value
        return ""

    def qualified_name(self) -> str:
        parts = [self.tok_value()]
        while self.peek().kind == "DOT" and self.peek(1).kind in {"IDENT", "QIDENT"}:
            self.pos += 1
            parts.append(self.tok_value())
        return ".".join(part for part in parts if part)

    @staticmethod
    def split_key(name: str, default_schema: str = "public") -> tuple[str, str]:
        if "." in name:
            schema, _, table = name.rpartition(".")
            return schema.strip('"'), table.strip('"')
        return default_schema, name.strip('"')

    def paren_slice(self) -> list[Token]:
        if self.peek().kind != "LPAREN":
            return []
        depth = 0
        start = self.pos
        eof = Token("EOF", "", self.peek().loc)
        while self.peek().kind != "EOF":
            if self.peek().kind == "LPAREN":
                depth += 1
            elif self.peek().kind == "RPAREN":
                depth -= 1
                if depth == 0:
                    inner = [*self.tokens[start + 1 : self.pos], eof]
                    self.pos += 1
                    return inner
            self.pos += 1
        return [*self.tokens[start + 1 :], eof]

    def statement_end(self) -> None:
        if self.peek().kind == "SEMI":
            self.pos += 1
            return
        while self.peek().kind not in {"SEMI", "EOF"}:
            self.pos += 1
        if self.peek().kind == "SEMI":
            self.pos += 1

    def parse_all(self) -> None:
        while self.peek().kind != "EOF":
            if self.peek().kind == "SEMI":
                self.pos += 1
                continue
            start = self.pos
            self.parse_statement()
            if self.pos == start:
                self.statement_end()

    def parse_statement(self) -> None:
        if self.eat_kw("CREATE"):
            self.parse_create()
        elif self.eat_kw("ALTER"):
            self.parse_alter()
        elif self.eat_kw("DROP"):
            self.parse_drop()
        elif self.eat_kw("GRANT"):
            self.parse_grant()
        elif self.eat_kw("REVOKE"):
            self.parse_revoke()
        elif self.eat_kw("SET", "RESET"):
            self.statement_end()

    def parse_create(self) -> None:
        self.skip_kws("OR", "REPLACE", "UNIQUE", "TEMP", "TEMPORARY", "MATERIALIZED", "UNLOGGED")
        if self.eat_kw("TABLE"):
            self.parse_create_table()
        elif self.eat_kw("POLICY"):
            self.parse_create_policy()
        elif self.is_kw("ROLE", "USER", "GROUP"):
            self.pos += 1
            self.parse_role()
        elif self.eat_kw("FUNCTION", "PROCEDURE"):
            self.parse_create_function()
        elif self.eat_kw("VIEW"):
            self.parse_create_view()
        else:
            self.statement_end()

    def parse_create_table(self) -> None:
        self.eat_kw("IF")
        self.eat_kw("NOT")
        self.eat_kw("EXISTS")
        name = self.qualified_name()
        schema, table_name = self.split_key(name)
        key = f"{schema}.{table_name}"
        loc = self.loc()
        inner = self.paren_slice()
        if key not in self.state.tables:
            self.state.tables[key] = Table(
                key=key, schema=schema, name=table_name, loc=loc, rls_loc=loc
            )
        table = self.state.tables[key]
        self._parse_columns(inner, table, loc)
        self.statement_end()

    def _parse_columns(self, inner: list[Token], table: Table, loc: SourceLoc) -> None:
        cursor = ExprParser(inner)
        while cursor.peek().kind != "EOF":
            if cursor.eat_kw("CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN", "EXCLUDE", "LIKE"):
                depth = 0
                while cursor.peek().kind != "EOF":
                    if cursor.peek().kind == "LPAREN":
                        depth += 1
                    elif cursor.peek().kind == "RPAREN":
                        if depth == 0:
                            break
                        depth -= 1
                    elif cursor.peek().kind == "COMMA" and depth == 0:
                        break
                    cursor.pos += 1
                if cursor.peek().kind == "COMMA":
                    cursor.pos += 1
                continue
            if cursor.peek().kind not in {"IDENT", "QIDENT"}:
                cursor.pos += 1
                continue
            col_name = cursor.peek().value
            cursor.pos += 1
            type_parts: list[str] = []
            while (
                cursor.peek().kind in {"IDENT", "QIDENT", "DOT", "LBRACKET", "RBRACKET"}
                and not (
                    cursor.peek().kind == "IDENT"
                    and cursor.peek().upper
                    in {
                        "NOT",
                        "NULL",
                        "PRIMARY",
                        "UNIQUE",
                        "CHECK",
                        "DEFAULT",
                        "REFERENCES",
                        "CONSTRAINT",
                        "COLLATE",
                        "GENERATED",
                        "IDENTITY",
                    }
                )
            ):
                type_parts.append(cursor.peek().value)
                cursor.pos += 1
            if cursor.peek().kind == "LPAREN":
                depth = 1
                type_parts.append("(")
                cursor.pos += 1
                while depth > 0 and cursor.peek().kind != "EOF":
                    if cursor.peek().kind == "LPAREN":
                        depth += 1
                    elif cursor.peek().kind == "RPAREN":
                        depth -= 1
                        if depth == 0:
                            break
                    type_parts.append(cursor.peek().value)
                    cursor.pos += 1
                type_parts.append(")")
            nullable = True
            depth = 0
            while cursor.peek().kind != "EOF":
                tok = cursor.peek()
                if tok.kind == "LPAREN":
                    depth += 1
                elif tok.kind == "RPAREN":
                    if depth == 0:
                        break
                    depth -= 1
                elif tok.kind == "COMMA" and depth == 0:
                    break
                elif depth == 0 and tok.kind == "IDENT" and tok.upper in {"NOT", "PRIMARY"}:
                    if cursor.is_kw("NOT") and cursor.is_kw("NULL", offset=1):
                        nullable = False
                    elif cursor.is_kw("PRIMARY") and cursor.is_kw("KEY", offset=1):
                        nullable = False
                cursor.pos += 1
            table.columns[col_name] = Column(
                name=col_name,
                data_type=" ".join(type_parts),
                nullable=nullable,
                loc=loc,
            )
            if cursor.peek().kind == "COMMA":
                cursor.pos += 1

    def parse_create_policy(self) -> None:
        loc = self.loc()
        name = self.tok_value()
        self.eat_kw("ON")
        table_key = self.qualified_name()
        kind = "permissive"
        command = "ALL"
        roles: set[str] = set()
        using_expr: Expr | None = None
        using_sql = ""
        check_expr: Expr | None = None
        check_sql = ""
        while self.peek().kind not in {"SEMI", "EOF"}:
            if self.eat_kw("AS"):
                if self.eat_kw("PERMISSIVE"):
                    kind = "permissive"
                elif self.eat_kw("RESTRICTIVE"):
                    kind = "restrictive"
            elif self.eat_kw("FOR"):
                if self.is_kw(*COMMANDS):
                    command = self.peek().upper
                    self.pos += 1
            elif self.eat_kw("TO"):
                roles.update(self.parse_role_list())
            elif self.eat_kw("USING"):
                inner = self.paren_slice()
                using_expr = ExprParser(inner).parse() if inner else None
                using_sql = " ".join(tok.value for tok in inner if tok.value)
            elif self.match_kw("WITH") and self.is_kw("CHECK", offset=1):
                self.pos += 2
                inner = self.paren_slice()
                check_expr = ExprParser(inner).parse() if inner else None
                check_sql = " ".join(tok.value for tok in inner if tok.value)
            else:
                self.pos += 1
        schema, tname = self.split_key(table_key)
        full = f"{schema}.{tname}"
        from .model import Policy

        self.state.policies[(full, name)] = Policy(
            name=name,
            table=full,
            kind=kind,
            command=command,
            roles=frozenset(roles),
            using_expr=using_expr,
            using_sql=using_sql,
            check_expr=check_expr,
            check_sql=check_sql,
            loc=loc,
        )
        self.statement_end()

    def parse_role_list(self) -> list[str]:
        names: list[str] = []
        if self.is_kw("PUBLIC"):
            self.pos += 1
            return ["PUBLIC"]
        while self.peek().kind in {"IDENT", "QIDENT"}:
            names.append(self.peek().value)
            self.pos += 1
            if self.peek().kind == "COMMA":
                self.pos += 1
            else:
                break
        return names

    def parse_role(self) -> None:
        loc = self.loc()
        name = self.tok_value()
        role = self.state.roles.setdefault(name, Role(name=name, loc=loc))
        self.eat_kw("WITH")
        while self.peek().kind not in {"SEMI", "EOF"}:
            if self.eat_kw("SUPERUSER"):
                role.superuser = True
            elif self.eat_kw("NOSUPERUSER"):
                role.superuser = False
            elif self.eat_kw("BYPASSRLS"):
                role.bypassrls = True
            elif self.eat_kw("NOBYPASSRLS"):
                role.bypassrls = False
            elif self.eat_kw("NOINHERIT"):
                role.inherit = False
            elif self.eat_kw("INHERIT"):
                role.inherit = True
            else:
                self.pos += 1
        self.statement_end()

    def parse_create_function(self) -> None:
        loc = self.loc()
        name = self.qualified_name()
        self.paren_slice()
        security = "INVOKER"
        search_path: tuple[str, ...] | None = None
        reads: set[str] = set()
        while self.peek().kind not in {"SEMI", "EOF"}:
            if self.eat_kw(
                "RETURNS", "LANGUAGE", "IMMUTABLE", "STABLE", "VOLATILE", "STRICT", "CALLED",
                "RETURN", "COST", "ROWS", "PARALLEL", "LEAKPROOF", "NOT", "WINDOW",
                "TRANSFORM", "SUPPORT",
            ):
                continue
            if self.eat_kw("SECURITY"):
                if self.eat_kw("DEFINER"):
                    security = "DEFINER"
                elif self.eat_kw("INVOKER"):
                    security = "INVOKER"
            elif self.match_kw("SET") and self.is_kw("search_path", offset=1):
                self.pos += 2
                if self.peek().kind == "OP" and self.peek().value == "=":
                    self.pos += 1
                else:
                    self.eat_kw("TO", "FROM")
                if self.eat_kw("CURRENT"):
                    search_path = ("FROM CURRENT",)
                else:
                    items: list[str] = []
                    while (
                        self.peek().kind in {"IDENT", "QIDENT", "STRING", "COMMA", "OP", "DOT"}
                        and not (
                            self.peek().kind == "IDENT"
                            and self.peek().upper in {"AS", "SECURITY", "LANGUAGE"}
                        )
                    ):
                        if self.peek().kind == "COMMA":
                            self.pos += 1
                            continue
                        if self.peek().kind == "OP" and self.peek().value == "=":
                            items.append("=")
                            self.pos += 1
                            continue
                        if self.peek().kind == "DOT":
                            self.pos += 1
                            continue
                        items.append(self.peek().value)
                        self.pos += 1
                    search_path = tuple(items)
            elif self.eat_kw("AS"):
                body = self.tok_value()
                if self.peek().kind == "COMMA":
                    self.pos += 1
                    body = self.tok_value()
                reads = self._scan_table_reads(body)
            else:
                self.pos += 1
        schema, fname = self.split_key(name)
        self.state.functions.append(
            SqlFunction(
                name=fname,
                schema=schema,
                security=security,
                search_path=search_path,
                reads=frozenset(reads),
                loc=loc,
            )
        )
        self.statement_end()

    def parse_create_view(self) -> None:
        loc = self.loc()
        self.eat_kw("IF")
        self.eat_kw("NOT")
        self.eat_kw("EXISTS")
        name = self.qualified_name()
        if self.peek().kind == "LPAREN":
            self.paren_slice()
        query_tokens: list[Token] = []
        security_invoker = False
        while self.peek().kind not in {"SEMI", "EOF"}:
            if self.eat_kw("AS"):
                depth = 0
                while self.peek().kind not in {"SEMI", "EOF"}:
                    if self.is_kw("WITH") and self.peek(1).kind == "LPAREN":
                        break
                    if self.peek().kind == "LPAREN":
                        depth += 1
                    elif self.peek().kind == "RPAREN":
                        depth = max(0, depth - 1)
                    query_tokens.append(self.peek())
                    self.pos += 1
                continue
            if self.is_kw("WITH") and self.peek(1).kind == "LPAREN":
                self.pos += 1
                opts = self.paren_slice()
                joined = " ".join(t.value.lower() for t in opts)
                if "security_invoker" in joined and "false" in joined:
                    security_invoker = False
                if "security_invoker" in joined and "true" in joined:
                    security_invoker = True
                continue
            self.pos += 1
        query = " ".join(t.value for t in query_tokens)
        schema, vname = self.split_key(name)
        self.state.views.append(
            SqlView(
                name=vname,
                schema=schema,
                query=query,
                owner=None if security_invoker else "view_owner_default",
                reads=frozenset(self._scan_table_reads(query)),
                loc=loc,
            )
        )
        self.statement_end()

    def _scan_table_reads(self, text: str) -> set[str]:
        lowered = text.lower()
        found: set[str] = set()
        for key, table in self.state.tables.items():
            if table.name.lower() in lowered or key.lower() in lowered:
                found.add(key)
        return found

    def parse_alter(self) -> None:
        if self.is_kw("TABLE"):
            self.parse_alter_table()
        elif self.is_kw("POLICY"):
            self.parse_alter_policy()
        elif self.is_kw("ROLE", "USER", "GROUP"):
            self.pos += 1
            self.parse_role()
        elif self.is_kw("VIEW"):
            self.pos += 1
            name = self.qualified_name()
            self.skip_kws("SET", "RESET", "OWNER", "TO")
            if self.peek().kind == "LPAREN":
                opts = " ".join(t.value.lower() for t in self.paren_slice())
                for view in self.state.views:
                    if view.name == self.split_key(name)[1]:
                        view.owner = None if ("security_invoker" in opts and "true" in opts) else "view_owner_default"
            self.statement_end()
        elif self.is_kw("FUNCTION", "PROCEDURE"):
            self.pos += 1
            name = self.qualified_name()
            self.paren_slice()
            for func in self.state.functions:
                if func.name == self.split_key(name)[1]:
                    if self.eat_kw("SECURITY"):
                        if self.eat_kw("DEFINER"):
                            func.security = "DEFINER"
                        elif self.eat_kw("INVOKER"):
                            func.security = "INVOKER"
                    elif self.match_kw("SET") and self.is_kw("search_path", offset=1):
                        self.pos += 2
                        if self.peek().kind == "OP" and self.peek().value == "=":
                            self.pos += 1
                        else:
                            self.eat_kw("TO")
                        items: list[str] = []
                        while (
                            self.peek().kind not in {"SEMI", "EOF", "COMMA"}
                            and not (self.peek().kind == "IDENT" and self.peek().upper == "AS")
                        ):
                            if self.peek().kind in {"IDENT", "QIDENT"}:
                                items.append(self.peek().value)
                            self.pos += 1
                        func.search_path = tuple(items)
                        self.statement_end()

    def _current_table(self) -> Table | None:
        self.eat_kw("IF")
        self.eat_kw("EXISTS")
        name = self.qualified_name()
        return self.state.tables.get(self._table_key(name))

    def _table_key(self, name: str) -> str:
        schema, tname = self.split_key(name)
        return f"{schema}.{tname}"

    def parse_alter_table(self) -> None:
        self.eat_kw("ALTER")
        self.eat_kw("TABLE")
        table = self._current_table()
        loc = self.loc()
        while self.peek().kind not in {"SEMI", "EOF"}:
            if self.peek().kind == "COMMA":
                self.pos += 1
                continue
            if self.eat_kw("ENABLE"):
                if self.eat_kw("ROW"):
                    self.eat_kw("LEVEL")
                    self.eat_kw("SECURITY")
                    if table is not None:
                        table.rls_enabled = True
                        table.rls_loc = loc
            elif self.eat_kw("DISABLE"):
                if self.eat_kw("ROW"):
                    self.eat_kw("LEVEL")
                    self.eat_kw("SECURITY")
                    if table is not None:
                        table.rls_enabled = False
                        table.rls_loc = loc
            elif self.eat_kw("FORCE"):
                if self.eat_kw("ROW"):
                    self.eat_kw("LEVEL")
                    self.eat_kw("SECURITY")
                    if table is not None:
                        table.rls_forced = True
            elif self.match_kw("NO") and self.is_kw("FORCE", offset=1):
                self.pos += 2
                self.skip_kws("ROW", "LEVEL", "SECURITY")
                if table is not None:
                    table.rls_forced = False
            elif self.match_kw("OWNER") and self.is_kw("TO", offset=1):
                self.pos += 2
                owner = self.tok_value()
                if table is not None:
                    table.owner = owner
            elif self.eat_kw("ADD"):
                self.eat_kw("COLUMN")
                if table is not None:
                    col_name = self.tok_value()
                    type_parts: list[str] = []
                    while self.peek().kind in {"IDENT", "QIDENT", "DOT", "LBRACKET", "RBRACKET"}:
                        type_parts.append(self.peek().value)
                        self.pos += 1
                    nullable = True
                    if self.match_kw("NOT") and self.is_kw("NULL", offset=1):
                        nullable = False
                    table.columns[col_name] = Column(col_name, "".join(type_parts), nullable, loc)
            elif self.eat_kw("ALTER"):
                self.eat_kw("COLUMN")
                col_name = self.tok_value()
                if table is not None and col_name in table.columns:
                    if self.match_kw("SET") and self.is_kw("NOT", offset=1):
                        table.columns[col_name].nullable = False
                    elif self.match_kw("DROP") and self.is_kw("NOT", offset=1):
                        table.columns[col_name].nullable = True
                    self.skip_kws("SET", "DROP", "NOT", "NULL", "DATA", "TYPE")
            else:
                self.pos += 1

    def parse_alter_policy(self) -> None:
        self.eat_kw("ALTER")
        self.eat_kw("POLICY")
        name = self.tok_value()
        self.eat_kw("ON")
        table_key = self._table_key(self.qualified_name())
        policy = self.state.policies.get((table_key, name))
        if self.match_kw("RENAME") and self.is_kw("TO", offset=1):
            self.pos += 2
            new_name = self.tok_value()
            if policy is not None:
                del self.state.policies[(table_key, name)]
                self.state.policies[(table_key, new_name)] = policy
                policy.name = new_name
            self.statement_end()
            return
        while self.peek().kind not in {"SEMI", "EOF"}:
            if self.eat_kw("TO") and policy is not None:
                policy.roles = frozenset(self.parse_role_list())
            elif self.eat_kw("USING") and policy is not None:
                inner = self.paren_slice()
                policy.using_expr = ExprParser(inner).parse() if inner else None
                policy.using_sql = " ".join(tok.value for tok in inner if tok.value)
            elif self.match_kw("WITH") and self.is_kw("CHECK", offset=1) and policy is not None:
                self.pos += 2
                inner = self.paren_slice()
                policy.check_expr = ExprParser(inner).parse() if inner else None
                policy.check_sql = " ".join(tok.value for tok in inner if tok.value)
            elif self.eat_kw("AS") and policy is not None:
                if self.eat_kw("RESTRICTIVE"):
                    policy.kind = "restrictive"
                elif self.eat_kw("PERMISSIVE"):
                    policy.kind = "permissive"
            else:
                self.pos += 1
        self.statement_end()

    def parse_drop(self) -> None:
        kind = self.tok_value().upper()
        self.eat_kw("IF")
        self.eat_kw("EXISTS")
        name = self.tok_value()
        if kind == "POLICY":
            self.eat_kw("ON")
            table_key = self._table_key(self.qualified_name())
            self.state.policies.pop((table_key, name), None)
        elif kind == "TABLE":
            table_key = self._table_key(self.qualified_name())
            self.state.tables.pop(table_key, None)
            for key in [k for k in self.state.policies if k[0] == table_key]:
                del self.state.policies[key]
        self.statement_end()

    def parse_object_list(self, stop_words: tuple[str, ...]) -> list[str]:
        objects: list[str] = []
        while self.peek().kind in {"IDENT", "QIDENT", "COMMA"}:
            if self.peek().kind == "COMMA":
                self.pos += 1
                continue
            if self.peek().kind == "IDENT" and self.peek().upper in stop_words:
                break
            objects.append(self.qualified_name())
            if self.peek().kind == "COMMA":
                self.pos += 1
            else:
                break
        return objects

    def parse_grant(self) -> None:
        loc = self.loc()
        privileges: set[str] = set()
        while self.peek().kind in {"IDENT", "COMMA"} and not self.is_kw("ON"):
            if self.peek().kind == "IDENT":
                privileges.add(self.peek().upper)
            self.pos += 1
        self.eat_kw("ON")
        self.eat_kw("TABLE", "VIEW", "SEQUENCE", "FUNCTION", "SCHEMA", "DATABASE", "ALL")
        tables = self.parse_object_list(("TO", "FROM", "WITH"))
        self.eat_kw("TO")
        roles = self.parse_role_list()
        for table in tables:
            key = self._table_key(table)
            for role in roles:
                found = None
                for grant in self.state.grants:
                    if grant.table == key and grant.role == role:
                        found = grant
                        break
                if found is None:
                    found = Grant(table=key, role=role, loc=loc)
                    self.state.grants.append(found)
                found.privileges.update(privileges)
        self.statement_end()

    def parse_revoke(self) -> None:
        self.skip_kws("GRANT", "OPTION", "FOR")
        while not self.is_kw("ON") and self.peek().kind != "EOF":
            self.pos += 1
        self.eat_kw("ON")
        self.eat_kw("TABLE", "VIEW", "ALL")
        tables = self.parse_object_list(("TO", "FROM", "WITH"))
        self.eat_kw("FROM")
        roles = self.parse_role_list()
        for table in tables:
            key = self._table_key(table)
            for grant in self.state.grants:
                if grant.table == key and grant.role in roles:
                    grant.privileges.clear()
        self.statement_end()


def parse_migration(text: str, file: str, state: MigrationState | None = None) -> MigrationState:
    state = state or MigrationState()
    tokens = lex(text, file)
    if file not in state.sources:
        state.sources.append(file)
    DdlParser(tokens, file, state).parse_all()
    return state
