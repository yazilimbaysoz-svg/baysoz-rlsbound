# Plan — baysoz-rlsbound

**Baysöz Labs <baysozlabs@proton.me>**

## Phase 1 — Ecosystem validation (complete)
Audited all 100 existing Baysöz Labs repositories in `existing-repos.json`; mined live GitHub repositories and open issues via `gh search repos` / `gh search issues` on 2026-12-28. Confirmed PostgreSQL RLS tenant isolation is uncovered and actively breaking production CI gates.

## Phase 2 — Core engine (complete)
- Deterministic SQL lexer with source locations, nested block comments, dollar-quoted bodies, and quoted identifiers.
- Cross-file migration replay into typed `MigrationState` with `CREATE/ALTER/DROP TABLE`, `POLICY`, `ROLE`, `FUNCTION`, `VIEW`, `GRANT`, `REVOKE`.
- Recursive-descent expression parser and 3-valued SQL evaluator (TRUE / FALSE / UNKNOWN).
- PostgreSQL effective predicate algebra (`OR` permissive, `AND` restrictive) and adversarial witness generator.

## Phase 3 — Rules and reporting (complete)
15 deterministic rules (`RLS001`–`RLS015`), text/JSON/SARIF 2.1.0 renderers, stable fingerprint baseline suppression, `scan`, `rules`, and `witness` subcommands. Attribution enforced in all public files, packaging metadata, and CLI output.

## Phase 4 — Quality gates (complete)
`uv venv`, `uv pip install -e .`, `uv run pytest -q`, `ruff check --select E,F,W,S,B .`, `semgrep --config p/default --error .` all zero-defect.

## Phase 5 — Supreme Grand Jury Tribunal (complete)
Live CLI execution against clean, vulnerable, cross-file, OR-widened, restrictive-policy, definer-function, and view-bypass inputs; all witnesses verified against 3VL evaluation with no stubs or hallucinations.

## Phase 6 — Release
Public GitHub publication under `yazilimbaysoz-svg`, MIT license, CI workflow, and factory result manifest.

Attribution: **Baysöz Labs <baysozlabs@proton.me>**.
