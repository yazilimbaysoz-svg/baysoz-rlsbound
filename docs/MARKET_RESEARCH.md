# Market Research — PostgreSQL Row-Level Security Trust Boundary

**Baysöz Labs <baysozlabs@proton.me> | 2026-12-28 | appsec-redteam division**

## 1. Ecosystem signal: why RLS is the 2026-2027 boundary

PostgreSQL is the default data plane for the current generation of multi-tenant SaaS, AI agent platforms, and Backend-as-a-Service systems. Live GitHub search on 2026-12-28 confirms the scale and the pain:

| Repository | Stars | Relevance |
| --- | ---: | --- |
| `supabase/supabase` | 116,556 | Postgres development platform; RLS is its primary tenant-isolation contract |
| `appwrite/appwrite` | 59,532 | Competing BaaS with per-document security rules |
| `nocodb/nocodb` | 65,862 | Airtable alternative built on multi-tenant metadata |
| `prisma/orm` | 47,780 | ORM used with Postgres RLS for tenant scoping |
| `fastapi/full-stack-fastapi-template` | 46,576 | Production Python/Postgres starter template |

Existing Baysöz Labs coverage (100 repositories audited in `existing-repos.json`) includes `baysoz-pglockplan` (DDL lock queues), `baysoz-authzgate` (HTTP authorization matrices), `baysoz-rbaclattice` (Kubernetes RBAC), `baysoz-svidbound` (SPIFFE), and `baysoz-iamreach` (AWS IAM). **No existing tool models PostgreSQL row-level-security policy algebra, role/bypass graph, or cross-file migration state.** This is a distinct, high-severity trust boundary.

## 2. Live open issues mined via `gh search issues` (2026-12-28)

Concrete, recurring production failures demonstrate the gap in current static analysis:

- `supabase/mcp` — *"list_tables gives RLS remediation SQL that fails when PostGIS is in public, leaving the user's own tables exposed"* (open, 2026-12-28): remediation-generated SQL fails to enable RLS on the intended table.
- `supabase/evals` — *"platform-lite: rls_disabled_in_public flags tables the API can't reach"* (open, 2026-12-28): naive "RLS disabled in public" heuristics produce false positives without privilege reachability.
- `MultiAgentDelta` — *"semgrep supabase-table-without-rls 不認跨檔啟用 RLS，L3 會以 blocking 誤報"* (open, 2026-12-22): single-file Semgrep rules do not resolve RLS `ENABLE` across migration files, causing blocking CI false positives.
- `popcre/shared-db` — *"Nine access rules have no effect because row security is off on their tables"* (open, 2026-12-24): policies authored without `ENABLE ROW LEVEL SECURITY`.
- `LuckySeva` — *"Review Supabase security advisor findings for function search_path and RLS policy coverage"* (open, 2026-12-28): `SECURITY DEFINER` search_path pinning and policy coverage checked as a release gate.
- `ms-factory-erp` — *"Isolate invoice settlement FIFO by branch and restore invoker security"* (open, 2026-12-19): `SECURITY DEFINER` vs `INVOKER` isolation in financial code.
- `aihub-be` — *"Tenant isolation: row-level security protects Writing practice and embed tables"* (open, 2026-12-28).
- `AiHub-Ecosystem` / `RestoreAssist` / `Lean-Health` — `[supabase-advisor-gate]` and `rls_disabled_in_public` blocking release jobs.

## 3. Technical gap in the current toolchain

1. **Cross-file state blindness.** Single-file regex/lint rules cannot replay `CREATE TABLE`, `ALTER TABLE ... ENABLE ROW LEVEL SECURITY`, `DROP POLICY`, `ALTER ROLE`, and `GRANT` in migration order.
2. **No policy algebra.** PostgreSQL composes `PERMISSIVE` policies with `OR` and `RESTRICTIVE` policies with `AND`, under SQL three-valued logic (TRUE / FALSE / UNKNOWN). Lint rules that grep for `tenant_id = auth.uid()` miss `USING (tenant_id = auth.uid() OR true)`, `WITH CHECK` asymmetry, and restrictive policies that never narrow anything.
3. **No adversarial witnesses.** Security gates need an executable counterexample: "role `authenticated` as `tenant-B` satisfies `SELECT USING` on a row owned by `tenant-A`", including concrete column bindings and identity GUC values.
4. **Role-graph omissions.** `BYPASSRLS`/`SUPERUSER`, table ownership without `FORCE ROW LEVEL SECURITY`, `PUBLIC`/`anon` grants, `SECURITY DEFINER` functions with unpinned `search_path`, and non-`security_invoker` views are all bypass primitives that policy text alone cannot reveal.
5. **SARIF portability.** Findings must enter GitHub code scanning / CI without a live database, heavy containers, or local LLM inference.

## 4. Positioning of `baysoz-rlsbound`

`baysoz-rlsbound` is a deterministic, zero-dependency, offline Python 3.13+ CLI/library that replays SQL migration directories into a typed state machine, parses policy expressions into an AST, evaluates PostgreSQL's effective `USING`/`WITH CHECK` algebra under 3VL with concrete adversarial tenant witnesses, and emits deterministic text/JSON/SARIF 2.1.0 CI gates. It addresses the exact failure classes above, is strictly scoped to `appsec-redteam`, and avoids trivial or redundant utilities.

Attribution: **Baysöz Labs <baysozlabs@proton.me>**.
