# Baysöz Labs <baysozlabs@proton.me>
"""Domain model for PostgreSQL row-level-security state and expression AST."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, order=True)
class SourceLoc:
    file: str
    line: int
    column: int

    def as_dict(self) -> dict[str, object]:
        return {"file": self.file, "line": self.line, "column": self.column}


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    loc: SourceLoc

    @property
    def upper(self) -> str:
        return self.value.upper()


@dataclass(frozen=True)
class Literal:
    value: str | int | float | bool | None
    kind: str


@dataclass(frozen=True)
class ColumnRef:
    name: str
    qualifiers: tuple[str, ...] = ()


@dataclass(frozen=True)
class FuncCall:
    name: str
    args: tuple[Expr, ...] = ()


@dataclass(frozen=True)
class Unary:
    op: str
    operand: Expr


@dataclass(frozen=True)
class Binary:
    op: str
    left: Expr
    right: Expr


@dataclass(frozen=True)
class IsNull:
    operand: Expr
    negated: bool = False


@dataclass(frozen=True)
class InExpr:
    operand: Expr
    items: tuple[Expr, ...]
    negated: bool = False


@dataclass(frozen=True)
class Between:
    operand: Expr
    low: Expr
    high: Expr
    negated: bool = False


@dataclass(frozen=True)
class Cast:
    operand: Expr
    type_name: str


@dataclass(frozen=True)
class UnknownExpr:
    sql: str


Expr = (
    Literal
    | ColumnRef
    | FuncCall
    | Unary
    | Binary
    | IsNull
    | InExpr
    | Between
    | Cast
    | UnknownExpr
)


@dataclass
class Column:
    name: str
    data_type: str
    nullable: bool = True
    loc: SourceLoc | None = None


@dataclass
class Table:
    key: str
    schema: str
    name: str
    rls_enabled: bool = False
    rls_forced: bool = False
    columns: dict[str, Column] = field(default_factory=dict)
    owner: str | None = None
    loc: SourceLoc | None = None
    rls_loc: SourceLoc | None = None


@dataclass
class Policy:
    name: str
    table: str
    kind: str
    command: str
    roles: frozenset[str]
    using_expr: Expr | None
    using_sql: str
    check_expr: Expr | None
    check_sql: str
    loc: SourceLoc
    active: bool = True


@dataclass
class Role:
    name: str
    bypassrls: bool = False
    superuser: bool = False
    inherit: bool = True
    loc: SourceLoc | None = None


@dataclass
class Grant:
    table: str
    role: str
    privileges: set[str] = field(default_factory=set)
    loc: SourceLoc | None = None


@dataclass
class SqlFunction:
    name: str
    schema: str
    security: str
    search_path: tuple[str, ...] | None
    reads: frozenset[str]
    loc: SourceLoc


@dataclass
class SqlView:
    name: str
    schema: str
    query: str
    owner: str | None
    reads: frozenset[str]
    loc: SourceLoc


@dataclass
class Witness:
    table: str
    command: str
    role: str
    victim_tenant: str
    actor_tenant: str
    row: dict[str, str | None]
    identity_bindings: dict[str, str | None]
    satisfied_branch: str
    explanation: str
    loc: SourceLoc


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    confidence: str
    table: str
    role: str
    message: str
    remediation: str
    loc: SourceLoc
    fingerprint: str
    witness: Witness | None = None


@dataclass
class MigrationState:
    sources: list[str] = field(default_factory=list)
    tables: dict[str, Table] = field(default_factory=dict)
    policies: dict[tuple[str, str], Policy] = field(default_factory=dict)
    roles: dict[str, Role] = field(default_factory=dict)
    grants: list[Grant] = field(default_factory=list)
    functions: list[SqlFunction] = field(default_factory=list)
    views: list[SqlView] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)

    def is_bypass_role(self, role_name: str) -> bool:
        role = self.roles.get(role_name)
        if role is None:
            return False
        return role.bypassrls or role.superuser

    def effective_privileges(self, table: str, role_name: str) -> set[str]:
        result: set[str] = set()
        for grant in self.grants:
            if grant.table != table:
                continue
            if grant.role in {role_name, "PUBLIC", "public"}:
                result.update(grant.privileges)
        return result

    def exposed_roles(self, table: str) -> set[str]:
        roles: set[str] = set()
        for grant in self.grants:
            if grant.table == table and grant.role not in {"PUBLIC", "public"}:
                roles.add(grant.role)
        for policy in self.policies.values():
            if policy.table == table:
                roles.update(policy.roles)
        return roles
