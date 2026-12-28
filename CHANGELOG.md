# Changelog — baysoz-rlsbound

**Baysöz Labs <baysozlabs@proton.me>**

## 1.0.0 (2026-12-28)
- Initial production release of the offline PostgreSQL Row-Level Security trust-boundary oracle.
- Cross-file SQL migration replay with typed table, role, policy, grant, function, and view state.
- Recursive-descent policy expression parser and 3-valued SQL logic evaluator implementing PostgreSQL `PERMISSIVE`/`RESTRICTIVE` algebra.
- 15 deterministic rules (`RLS001`–`RLS015`) with concrete adversarial tenant witnesses and stable SHA-256 fingerprints.
- `scan`, `rules`, and `witness` CLI subcommands; text, JSON, and SARIF 2.1.0 output; baseline suppression and CI exit codes.
- Zero third-party runtime dependencies; Python 3.13+; MIT license.

Attribution: **Baysöz Labs <baysozlabs@proton.me>**.
