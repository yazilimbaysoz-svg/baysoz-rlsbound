# Architecture — baysoz-rlsbound

**Baysöz Labs <baysozlabs@proton.me> | v1.0.0**

## Pipeline

```
SQL migration files (sorted deterministically)
        │
        ▼
  lexer.py            Tokenizer: comments, dollar quotes, quoted identifiers, operators, SourceLoc
        │
        ▼
  ddl_parser.py       Cross-file DDL replay → MigrationState
        │             (tables, columns/nullability, roles, policies, grants, functions, views)
        ▼
  expr_parser.py      Recursive-descent policy expression AST (AND/OR/NOT, comparisons, IS NULL,
        │             IN, BETWEEN, LIKE, casts, JSON ->>, function calls)
        ▼
  evaluator.py        3-valued SQL logic (TRUE/FALSE/UNKNOWN) + PostgreSQL effective predicate
        │             algebra: OR(permissive) AND AND(restrictive)
        ▼
  analyzer.py         15 semantic rules + adversarial witness generation + SHA-256 fingerprints
        │
        ▼
  render.py           text / JSON / SARIF 2.1.0, CI gate decision, baseline suppression
        │
        ▼
  cli.py              scan | rules | witness
```

## Semantic invariants

- **Conservative 3VL.** Unresolved columns, functions, or operators evaluate to `UNKNOWN`. A boundary violation is reported only when a concrete adversary assignment evaluates to `TRUE`, eliminating speculative findings.
- **Deterministic replay.** Files are resolved and sorted by absolute path; statements are replayed in order, so a later `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` resolves an earlier policy definition without false positives.
- **PostgreSQL policy semantics.** `PERMISSIVE` policies combine with `OR`; `RESTRICTIVE` policies conjoin with `AND`. `SELECT`/`DELETE` evaluate `USING`; `INSERT` evaluates `WITH CHECK`; `UPDATE` evaluates both. Absence of an applicable policy means default deny.
- **Bypass graph.** `BYPASSRLS`, `SUPERUSER`, and table ownership without `NO FORCE ROW LEVEL SECURITY` disable policy enforcement; `SECURITY DEFINER` without a pinned `search_path` and non-`security_invoker` views create secondary bypass paths.
- **Stable fingerprints.** `sha256(rule|table|role|command|file:line:column)[:16]` enables CI baseline triage.

## Security posture

No network access, no database connections, no shell execution, no `eval`/`exec`, no LLM calls, 5 MiB/file and 500-file input caps. All parsing is pure Python stdlib.

Attribution: **Baysöz Labs <baysozlabs@proton.me>**.
