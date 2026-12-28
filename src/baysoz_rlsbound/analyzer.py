# Baysöz Labs <baysozlabs@proton.me>
"""Semantic RLS trust-boundary analyzer and adversarial witness engine."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from .evaluator import (
    UNKNOWN,
    EvalContext,
    applicable_policies,
    claim_setting_names,
    evaluate,
    effective_predicate,
    identity_refs,
)
from .model import (
    Binary,
    Expr,
    Finding,
    Literal,
    MigrationState,
    Policy,
    SourceLoc,
    Table,
    Witness,
)
from .rules import RULES_BY_ID, SEVERITY_ORDER

DEFAULT_TENANT_COLUMNS = (
    "tenant_id",
    "org_id",
    "organization_id",
    "account_id",
    "workspace_id",
    "team_id",
)
DML_COMMANDS = ("SELECT", "INSERT", "UPDATE", "DELETE")
DML_PRIVILEGES = frozenset({"SELECT", "INSERT", "UPDATE", "DELETE", "ALL"})
VICTIM = "tenant-A"
ACTOR = "tenant-B"


@dataclass
class AnalysisOptions:
    default_schema: str = "public"
    tenant_columns: tuple[str, ...] = DEFAULT_TENANT_COLUMNS
    fail_on: str = "medium"
    baseline: frozenset[str] = frozenset()
    role_map: dict[str, str] = field(default_factory=dict)


@dataclass
class AnalysisResult:
    findings: list[Finding] = field(default_factory=list)
    suppressed: int = 0
    states_scanned: int = 0
    tables_scanned: int = 0
    witnesses_generated: int = 0
    fail_on: str = "medium"

    @property
    def gate_failed(self) -> bool:
        threshold = SEVERITY_ORDER.get(self.fail_on.lower(), 2)
        return any(SEVERITY_ORDER.get(f.severity, 3) <= threshold for f in self.findings)


def fingerprint(rule_id: str, table: str, role: str, command: str, loc: SourceLoc) -> str:
    payload = f"{rule_id}|{table}|{role}|{command}|{loc.file}:{loc.line}:{loc.column}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def tenant_column_of(table: Table, candidates: tuple[str, ...]) -> str:
    lowered = {name.lower(): name for name in table.columns}
    for candidate in candidates:
        if candidate in lowered:
            return lowered[candidate]
    return candidates[0]


def dml_privileges(state: MigrationState, table: str, role: str) -> set[str]:
    granted = state.effective_privileges(table, role)
    commands = {priv for priv in granted if priv in DML_COMMANDS}
    if "ALL" in granted:
        commands.update(DML_COMMANDS)
    return commands


def dml_roles(state: MigrationState, table: str) -> set[str]:
    roles: set[str] = set()
    for grant in state.grants:
        if grant.table == table and grant.privileges & DML_PRIVILEGES:
            roles.add(grant.role)
    for policy in state.policies.values():
        if policy.table == table and policy.roles:
            roles.update(policy.roles - {"PUBLIC"})
    return roles


def make_context(
    refs: set[str],
    actor: str | None,
    row: dict[str, str | None],
    role: str,
    tenant_col: str,
) -> EvalContext:
    claims = {
        "sub": actor,
        "user_id": actor,
        "tenant_id": actor,
        "org_id": actor,
        "organization_id": actor,
        "account_id": actor,
        "role": "authenticated" if actor else "anon",
    }
    claims_json = json.dumps(claims, sort_keys=True)
    bindings: dict[str, str | None] = {}
    for ref in refs:
        if ref in {"current_user()", "session_user()"}:
            bindings[ref] = role
        elif "claims" in ref or "jwt" in ref or ref.startswith("auth.jwt"):
            bindings[ref] = claims_json
        else:
            bindings[ref] = actor
    return EvalContext(row=dict(row), bindings=bindings)


def eval_boundary(
    expr: Expr | None,
    refs: set[str],
    row: dict[str, str | None],
    actor: str | None,
    role: str,
    tenant_col: str,
) -> tuple[str | None, EvalContext]:
    if expr is None:
        return None, EvalContext(row=row)
    ctx = make_context(refs, actor, row, role, tenant_col)
    verdict = evaluate(expr, ctx)
    return (None if verdict is UNKNOWN else verdict), ctx


def build_witness(
    table: str,
    command: str,
    role: str,
    tenant_col: str,
    victim: str | None,
    actor: str | None,
    satisfied_branch: str,
    explanation: str,
    loc: SourceLoc,
    ctx: EvalContext,
) -> Witness:
    bindings = {key: value for key, value in ctx.bindings.items() if value != "{}"}
    return Witness(
        table=table,
        command=command,
        role=role,
        victim_tenant=victim if victim is not None else "NULL",
        actor_tenant=actor if actor is not None else "unset",
        row=dict(ctx.row),
        identity_bindings=bindings,
        satisfied_branch=satisfied_branch,
        explanation=explanation,
        loc=loc,
    )


class Analyzer:
    def __init__(self, state: MigrationState, options: AnalysisOptions | None = None) -> None:
        self.state = state
        self.options = options or AnalysisOptions()
        self.result = AnalysisResult(
            states_scanned=len(state.sources), fail_on=self.options.fail_on
        )
        self.emitted: set[str] = set()

    def _add(
        self,
        rule_id: str,
        table: str,
        role: str,
        command: str,
        message: str,
        loc: SourceLoc,
        witness: Witness | None = None,
    ) -> None:
        rule = RULES_BY_ID[rule_id]
        fp = fingerprint(rule_id, table, role, command, loc)
        if fp in self.options.baseline:
            self.result.suppressed += 1
            return
        if fp in self.emitted:
            return
        self.emitted.add(fp)
        if witness is not None:
            self.result.witnesses_generated += 1
        self.result.findings.append(
            Finding(
                rule_id=rule_id,
                title=rule.title,
                severity=rule.severity,
                confidence=rule.confidence,
                table=table,
                role=role,
                message=message,
                remediation=rule.remediation,
                loc=loc,
                fingerprint=fp,
                witness=witness,
            )
        )

    def run(self) -> AnalysisResult:
        self._check_functions()
        self._check_views()
        for table in sorted(self.state.tables.values(), key=lambda t: t.key):
            self.result.tables_scanned += 1
            self._check_table(table)
        self.result.findings.sort(
            key=lambda f: (
                SEVERITY_ORDER.get(f.severity, 3),
                f.rule_id,
                f.table,
                f.role,
                f.loc.file,
                f.loc.line,
            )
        )
        return self.result

    def _check_table(self, table: Table) -> None:
        tkey = table.key
        tenant_col = tenant_column_of(table, self.options.tenant_columns)
        roles = sorted(dml_roles(self.state, tkey))
        policies = sorted(
            (p for p in self.state.policies.values() if p.table == tkey),
            key=lambda p: (p.loc.file, p.loc.line, p.name),
        )
        if not roles and not policies:
            return
        self._check_public_grants(tkey, roles)

        if not table.rls_enabled:
            if roles:
                row = {tenant_col: VICTIM, "id": "row-A"}
                for role in roles:
                    if self.state.is_bypass_role(role):
                        continue
                    ctx = EvalContext(row=row, bindings={}, unknowns=set())
                    witness = build_witness(
                        tkey,
                        "SELECT",
                        role,
                        tenant_col,
                        VICTIM,
                        ACTOR,
                        "no RLS enforcement",
                        f"RLS is disabled on {tkey}; role {role} can read row tenant_id={VICTIM}.",
                        table.rls_loc or table.loc or SourceLoc("<unknown>", 0, 0),
                        ctx,
                    )
                    self._add(
                        "RLS001",
                        tkey,
                        role,
                        "SELECT",
                        f"RLS is disabled on {tkey} while {role} holds DML privileges.",
                        table.rls_loc or table.loc or SourceLoc("<unknown>", 0, 0),
                        witness,
                    )
            self._check_policy_identity_sources(tkey, policies)
            return

        self._check_owner_bypass(table, tenant_col, roles)
        self._check_bypass_roles(table, tenant_col, roles)
        self._check_policy_identity_sources(tkey, policies)
        self._check_spoofable_identity(tkey, policies)
        for role in roles:
            if self.state.is_bypass_role(role):
                continue
            self._check_role_algebra(table, tenant_col, role, policies)

    def _check_public_grants(self, tkey: str, roles: list[str]) -> None:
        for grant in self.state.grants:
            if grant.table == tkey and grant.role in {"PUBLIC", "public"} and grant.privileges & DML_PRIVILEGES:
                self._add(
                    "RLS015",
                    tkey,
                    grant.role,
                    "ALL",
                    f"{grant.role} holds {sorted(grant.privileges & DML_PRIVILEGES)} on {tkey}.",
                    grant.loc or SourceLoc("<unknown>", 0, 0),
                )
            if grant.table == tkey and grant.role == "anon" and grant.privileges & DML_PRIVILEGES:
                self._add(
                    "RLS015",
                    tkey,
                    "anon",
                    "ALL",
                    f"Unauthenticated role anon holds {sorted(grant.privileges & DML_PRIVILEGES)} on {tkey}.",
                    grant.loc or SourceLoc("<unknown>", 0, 0),
                )

    def _check_owner_bypass(self, table: Table, tenant_col: str, roles: list[str]) -> None:
        if table.rls_forced or not table.owner:
            return
        owner = table.owner
        if owner not in self.state.roles:
            return
        if self.state.is_bypass_role(owner):
            return
        if owner not in roles and not dml_privileges(self.state, table.key, owner):
            return
        row = {tenant_col: VICTIM, "id": "row-A"}
        ctx = EvalContext(row=row, bindings={})
        witness = build_witness(
            table.key,
            "SELECT",
            owner,
            tenant_col,
            VICTIM,
            ACTOR,
            "owner bypass (FORCE RLS absent)",
            f"Owner {owner} bypasses RLS on {table.key} and reads tenant_id={VICTIM}.",
            table.rls_loc or table.loc or SourceLoc("<unknown>", 0, 0),
            ctx,
        )
        self._add(
            "RLS002",
            table.key,
            owner,
            "SELECT",
            f"Table owner {owner} bypasses RLS on {table.key} because FORCE ROW LEVEL SECURITY is absent.",
            table.rls_loc or table.loc or SourceLoc("<unknown>", 0, 0),
            witness,
        )

    def _check_bypass_roles(self, table: Table, tenant_col: str, roles: list[str]) -> None:
        for role in roles:
            if not self.state.is_bypass_role(role):
                continue
            privs = sorted(dml_privileges(self.state, table.key, role))
            if not privs:
                continue
            role_obj = self.state.roles.get(role)
            flag = "BYPASSRLS" if role_obj and role_obj.bypassrls else "SUPERUSER"
            row = {tenant_col: VICTIM, "id": "row-A"}
            ctx = EvalContext(row=row, bindings={})
            witness = build_witness(
                table.key,
                privs[0],
                role,
                tenant_col,
                VICTIM,
                ACTOR,
                f"{flag} bypass",
                f"Role {role} holds {','.join(privs)} with {flag} and reads tenant_id={VICTIM}.",
                role_obj.loc or table.loc or SourceLoc("<unknown>", 0, 0),
                ctx,
            )
            self._add(
                "RLS003",
                table.key,
                role,
                privs[0],
                f"{flag} role {role} holds {','.join(privs)} on {table.key}, bypassing tenant isolation.",
                role_obj.loc or table.loc or SourceLoc("<unknown>", 0, 0),
                witness,
            )

    def _check_policy_identity_sources(self, tkey: str, policies: list[Policy]) -> None:
        for policy in policies:
            exprs = [e for e in (policy.using_expr, policy.check_expr) if e is not None]
            if not exprs:
                continue
            refs: set[str] = set()
            for expr in exprs:
                refs.update(identity_refs(expr))
            if refs:
                continue
            if all(isinstance(expr, Literal) and expr.value is False for expr in exprs):
                continue
            self._add(
                "RLS005",
                tkey,
                ",".join(sorted(policy.roles)) or "PUBLIC",
                policy.command,
                f"Policy {policy.name} on {tkey} has no trusted identity correlation.",
                policy.loc,
            )

    def _check_spoofable_identity(self, tkey: str, policies: list[Policy]) -> None:
        for policy in policies:
            for expr in (policy.using_expr, policy.check_expr):
                if expr is None:
                    continue
                settings = claim_setting_names(expr)
                spoofed = sorted(
                    setting
                    for setting in settings
                    if setting.startswith(("request.header.", "request.headers.", "request.query.", "request.cookie."))
                )
                if spoofed:
                    self._add(
                        "RLS013",
                        tkey,
                        ",".join(sorted(policy.roles)) or "PUBLIC",
                        policy.command,
                        f"Policy {policy.name} trusts client-controllable GUC(s): {', '.join(spoofed)}.",
                        policy.loc,
                    )

    def _check_role_algebra(
        self, table: Table, tenant_col: str, role: str, policies: list[Policy]
    ) -> None:
        tkey = table.key
        granted = dml_privileges(self.state, tkey, role)
        if not granted:
            return
        for command in DML_COMMANDS:
            if command not in granted:
                continue
            applicable = applicable_policies(policies, tkey, command, role)
            if not applicable:
                if policies and any(p.roles and role not in p.roles for p in policies):
                    self._add(
                        "RLS012",
                        tkey,
                        role,
                        command,
                        f"Role {role} holds {command} on {tkey} but no policy is scoped to it.",
                        table.rls_loc or table.loc or SourceLoc("<unknown>", 0, 0),
                    )
                elif any(p.command != command for p in policies if not p.roles or role in p.roles):
                    self._add(
                        "RLS014",
                        tkey,
                        role,
                        command,
                        f"Role {role} holds {command} on {tkey} but no policy covers {command}.",
                        table.rls_loc or table.loc or SourceLoc("<unknown>", 0, 0),
                    )
                continue
            self._check_read_boundary(table, tenant_col, role, command, applicable)
            self._check_write_boundary(table, tenant_col, role, command, applicable)

    def _check_read_boundary(
        self, table: Table, tenant_col: str, role: str, command: str, policies: list[Policy]
    ) -> None:
        if command not in {"SELECT", "UPDATE", "DELETE"}:
            return
        tkey = table.key
        read_policies = [p for p in policies if p.command in {"ALL", command}]
        if not read_policies:
            return
        expr = effective_predicate(read_policies, command, "using")
        if expr is None:
            return
        refs: set[str] = set()
        for policy in read_policies:
            if policy.using_expr is not None:
                refs.update(identity_refs(policy.using_expr))
        row = {tenant_col: VICTIM, "id": "row-A"}
        verdict, ctx = eval_boundary(expr, refs, row, ACTOR, role, tenant_col)
        if verdict is True:
            or_branch = self._find_or_widened(read_policies, refs, row, role, tenant_col)
            loc = or_branch.loc if or_branch is not None else read_policies[0].loc
            branch = or_branch.name if or_branch is not None else "effective permissive predicate"
            rule_id = "RLS007" if or_branch is not None else "RLS004"
            witness = build_witness(
                tkey,
                command,
                role,
                tenant_col,
                VICTIM,
                ACTOR,
                branch,
                f"Actor {ACTOR} satisfies {branch} for a row owned by {VICTIM}.",
                loc,
                ctx,
            )
            self._add(
                rule_id,
                tkey,
                role,
                command,
                f"Adversarial witness: {role}({ACTOR}) passes {command} USING on {tkey} row tenant_id={VICTIM} via {branch}.",
                loc,
                witness,
            )
        restrictive = [p for p in read_policies if p.kind == "restrictive"]
        if restrictive:
            rest_expr = effective_predicate(restrictive, command, "using")
            if rest_expr is not None:
                rest_refs: set[str] = set()
                for policy in restrictive:
                    if policy.using_expr is not None:
                        rest_refs.update(identity_refs(policy.using_expr))
                rest_verdict, rest_ctx = eval_boundary(
                    rest_expr, rest_refs, row, ACTOR, role, tenant_col
                )
                if rest_verdict is True:
                    witness = build_witness(
                        tkey,
                        command,
                        role,
                        tenant_col,
                        VICTIM,
                        ACTOR,
                        "restrictive conjunction",
                        f"Restrictive policies on {tkey} evaluate TRUE for cross-tenant actor {ACTOR}.",
                        restrictive[0].loc,
                        rest_ctx,
                    )
                    self._add(
                        "RLS011",
                        tkey,
                        role,
                        command,
                        f"Restrictive policies on {tkey} do not constrain {role} cross-tenant reads.",
                        restrictive[0].loc,
                        witness,
                    )
        column = table.columns.get(tenant_col.lower()) or table.columns.get(tenant_col)
        if column is not None and not column.nullable:
            return
        null_row = {tenant_col: None, "id": "row-null"}
        null_verdict, null_ctx = eval_boundary(expr, refs, null_row, None, role, tenant_col)
        if null_verdict is True:
            witness = build_witness(
                tkey,
                command,
                role,
                tenant_col,
                None,
                None,
                "NULL tenant / unset claim",
                f"Unset identity with NULL {tenant_col} satisfies {tkey} {command} policy.",
                read_policies[0].loc,
                null_ctx,
            )
            self._add(
                "RLS008",
                tkey,
                role,
                command,
                f"NULL {tenant_col} or unset identity claim passes {command} USING on {tkey}.",
                read_policies[0].loc,
                witness,
            )

    def _find_or_widened(
        self,
        policies: list[Policy],
        refs: set[str],
        row: dict[str, str | None],
        role: str,
        tenant_col: str,
    ) -> Policy | None:
        for policy in policies:
            if policy.kind != "permissive" or policy.using_expr is None:
                continue
            expr = policy.using_expr
            if not isinstance(expr, Binary) or expr.op != "OR":
                continue
            for branch in (expr.left, expr.right):
                if identity_refs(branch):
                    continue
                verdict, _ = eval_boundary(branch, refs, row, ACTOR, role, tenant_col)
                if verdict is True:
                    return policy
        return None

    def _check_write_boundary(
        self, table: Table, tenant_col: str, role: str, command: str, policies: list[Policy]
    ) -> None:
        if command not in {"INSERT", "UPDATE"}:
            return
        tkey = table.key
        write_policies = [p for p in policies if p.command in {"ALL", command}]
        if not write_policies:
            return
        expr = effective_predicate(write_policies, command, "check")
        if expr is None:
            return
        refs: set[str] = set()
        for policy in write_policies:
            if policy.check_expr is not None:
                refs.update(identity_refs(policy.check_expr))
            elif policy.using_expr is not None:
                refs.update(identity_refs(policy.using_expr))
        victim_row = {tenant_col: VICTIM, "id": "row-A"}
        verdict, ctx = eval_boundary(expr, refs, victim_row, ACTOR, role, tenant_col)
        if verdict is True:
            witness = build_witness(
                tkey,
                command,
                role,
                tenant_col,
                VICTIM,
                ACTOR,
                "WITH CHECK",
                f"Actor {ACTOR} satisfies WITH CHECK while writing tenant_id={VICTIM}.",
                write_policies[0].loc,
                ctx,
            )
            self._add(
                "RLS006",
                tkey,
                role,
                command,
                f"Cross-tenant {command} witness: {role}({ACTOR}) can write row tenant_id={VICTIM} on {tkey}.",
                write_policies[0].loc,
                witness,
            )
        column = table.columns.get(tenant_col.lower()) or table.columns.get(tenant_col)
        if column is not None and column.nullable:
            null_row = {tenant_col: None, "id": "row-null"}
            null_verdict, null_ctx = eval_boundary(expr, refs, null_row, ACTOR, role, tenant_col)
            if null_verdict is True:
                witness = build_witness(
                    tkey,
                    command,
                    role,
                    tenant_col,
                    None,
                    ACTOR,
                    "NULL tenant key write",
                    f"{tenant_col} is nullable and WITH CHECK permits NULL on {command}.",
                    column.loc or write_policies[0].loc,
                    null_ctx,
                )
                self._add(
                    "RLS006",
                    tkey,
                    role,
                    command,
                    f"Role {role} can create or move rows to NULL {tenant_col} on {tkey} via {command}.",
                    column.loc or write_policies[0].loc,
                    witness,
                )

    def _check_functions(self) -> None:
        rls_tables = {t.key for t in self.state.tables.values() if t.rls_enabled}
        for func in self.state.functions:
            if func.security != "DEFINER":
                continue
            path = func.search_path
            pinned = (
                path is not None
                and path != ("FROM CURRENT",)
                and "public" not in {part.strip('"').lower() for part in path}
                and bool(path)
            )
            if pinned:
                continue
            reads = {read for read in func.reads if read in rls_tables}
            if not reads:
                continue
            self._add(
                "RLS009",
                ", ".join(sorted(reads)),
                "SECURITY DEFINER",
                "EXECUTE",
                f"SECURITY DEFINER function {func.schema}.{func.name} lacks a pinned search_path and reads {', '.join(sorted(reads))}.",
                func.loc,
            )

    def _check_views(self) -> None:
        rls_tables = {t.key for t in self.state.tables.values() if t.rls_enabled}
        for view in self.state.views:
            if view.owner is None:
                continue
            reads = {read for read in view.reads if read in rls_tables}
            if not reads:
                continue
            self._add(
                "RLS010",
                ", ".join(sorted(reads)),
                view.owner,
                "SELECT",
                (
                    f"View {view.schema}.{view.name} is not security_invoker=true and exposes "
                    f"RLS table(s) {', '.join(sorted(reads))} via owner privileges."
                ),
                view.loc,
            )


def analyze(state: MigrationState, options: AnalysisOptions | None = None) -> AnalysisResult:
    return Analyzer(state, options).run()
