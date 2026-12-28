"""Rule catalog for Baysöz Labs <baysozlabs@proton.me> RLS trust-boundary oracle."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    cwe: str
    confidence: str
    description: str
    remediation: str


RULES: tuple[Rule, ...] = (
    Rule(
        "RLS001",
        "Row-level security disabled on privileged table",
        "critical",
        "CWE-284",
        "HIGH",
        "A table exposed to application roles has ENABLE ROW LEVEL SECURITY disabled; every granted role reads all rows.",
        "Enable RLS with ALTER TABLE <table> ENABLE ROW LEVEL SECURITY and add tenant-scoped policies before granting DML.",
    ),
    Rule(
        "RLS002",
        "Table owner bypasses row-level security (FORCE RLS absent)",
        "high",
        "CWE-250",
        "HIGH",
        "The table owner is an application-accessible role and NO FORCE ROW LEVEL SECURITY is set, so owner queries bypass all policies.",
        "Set ALTER TABLE <table> FORCE ROW LEVEL SECURITY and use a dedicated non-owner application role.",
    ),
    Rule(
        "RLS003",
        "BYPASSRLS or SUPERUSER role holds DML privileges",
        "critical",
        "CWE-269",
        "HIGH",
        "A role with BYPASSRLS/SUPERUSER has SELECT/INSERT/UPDATE/DELETE on a tenant table, defeating tenant isolation.",
        "Revoke DML from BYPASSRLS roles; reserve them for break-glass with audited session elevation.",
    ),
    Rule(
        "RLS004",
        "Tautological policy predicate grants cross-tenant access",
        "critical",
        "CWE-284",
        "HIGH",
        "Three-valued evaluation proves the effective policy holds for an actor tenant different from the row tenant.",
        "Constrain USING and WITH CHECK with a strict tenant equality predicate referencing a trusted identity source.",
    ),
    Rule(
        "RLS005",
        "Policy lacks a trusted identity correlation",
        "high",
        "CWE-863",
        "HIGH",
        "The policy expression does not reference any authenticated identity function or trusted GUC.",
        "Bind row tenant_id to auth.uid(), auth.jwt(), or a strictly set, non-client-controlled GUC.",
    ),
    Rule(
        "RLS006",
        "Cross-tenant write permitted by WITH CHECK asymmetry",
        "critical",
        "CWE-639",
        "HIGH",
        "An actor can INSERT or UPDATE a row whose tenant_id belongs to a different tenant, or forge a NULL/orphan tenant key.",
        "Mirror the tenant equality predicate in WITH CHECK and make the tenant column NOT NULL.",
    ),
    Rule(
        "RLS007",
        "OR-widened permissive policy branches collapse isolation",
        "critical",
        "CWE-284",
        "HIGH",
        "A permissive policy disjoins a tenant-scoped branch with an unscoped or always-true branch; "
        "PostgreSQL OR semantics expose all rows.",
        "Split privileged access into a separate RESTRICTIVE policy or a dedicated elevated role, never an OR branch.",
    ),
    Rule(
        "RLS008",
        "NULL tenant key or unset claim bypasses isolation",
        "high",
        "CWE-476",
        "HIGH",
        "Three-valued evaluation proves a row with a NULL tenant key or an unset identity claim "
        "satisfies the policy via IS NULL or OR fallbacks.",
        "Declare the tenant key NOT NULL and remove OR ... IS NULL fallbacks; use current_setting(..., false) for strict GUC lookup.",
    ),
    Rule(
        "RLS009",
        "SECURITY DEFINER function with unpinned search_path",
        "critical",
        "CWE-426",
        "HIGH",
        "A SECURITY DEFINER function does not pin search_path to a trusted schema, permitting object-shadowing privilege escalation.",
        "Set search_path = pg_catalog, <trusted_schema> on every SECURITY DEFINER function and revoke CREATE on public.",
    ),
    Rule(
        "RLS010",
        "View bypasses base-table RLS through definer ownership",
        "high",
        "CWE-284",
        "HIGH",
        "A view over an RLS-protected table is not marked security_invoker=true, so base-table policies are evaluated as the view owner.",
        "Create views WITH (security_invoker = true) on PostgreSQL 15+ or grant access to the base table directly.",
    ),
    Rule(
        "RLS011",
        "Restrictive policy algebra fails to constrain permissive access",
        "high",
        "CWE-863",
        "HIGH",
        "Restrictive policies exist but evaluate TRUE for a cross-tenant witness, so the AND composition does not narrow access.",
        "Make restrictive predicates depend on tenant identity and verify them with adversarial witnesses.",
    ),
    Rule(
        "RLS012",
        "Policy role scope omits granted application roles",
        "medium",
        "CWE-284",
        "MEDIUM",
        "DML privileges are granted to a role not covered by any tenant-scoped policy; default-deny or unscoped fallback applies.",
        "Align CREATE POLICY TO clauses with GRANT recipients and avoid wildcard PUBLIC policies.",
    ),
    Rule(
        "RLS013",
        "Client-controllable request GUC used as tenant identity",
        "critical",
        "CWE-807",
        "HIGH",
        "The policy derives tenant identity from a request header, query parameter, or cookie GUC that a caller can forge.",
        "Derive identity only from verified JWT claims populated by the trusted auth gateway.",
    ),
    Rule(
        "RLS014",
        "Command coverage gap between grants and policies",
        "medium",
        "CWE-284",
        "HIGH",
        "A role holds DML privileges on an RLS table for a command with no applicable policy; "
        "PostgreSQL defaults to deny, breaking the least-privilege contract.",
        "Define per-command policies matching the granted verbs and avoid broad fallback privileged roles.",
    ),
    Rule(
        "RLS015",
        "PUBLIC or anonymous role granted direct table DML",
        "critical",
        "CWE-276",
        "HIGH",
        "PUBLIC or anon holds table privileges on a tenant table, widening the attack surface beyond authenticated identities.",
        "Revoke table DML from PUBLIC/anon and expose data through authenticated, tenant-scoped entry points.",
    ),
)

RULES_BY_ID = {rule.rule_id: rule for rule in RULES}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
