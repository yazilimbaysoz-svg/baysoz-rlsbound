# Security Policy — baysoz-rlsbound

**Baysöz Labs <baysozlabs@proton.me>**

## Supported versions
1.0.x — Python 3.13+.

## Threat model
`baysoz-rlsbound` is an offline static analyzer. It reads local SQL files only; it never connects to a database, performs network I/O, executes SQL, or loads local LLM models. Untrusted input is limited to SQL migration text, which is tokenized and parsed without dynamic code execution.

## Hardening controls
- 5 MiB maximum file size and 500-file maximum per scan.
- No `eval`, `exec`, `pickle`, `subprocess`, shell invocation, or template rendering.
- Conservative 3-valued logic: unknown constructs evaluate to `UNKNOWN` and never manufacture an exploit witness.
- Deterministic path resolution; hidden directories and symlink targets outside regular files are ignored.

## Reporting a vulnerability
Report privately to **baysozlabs@proton.me** with a minimal reproduction and affected version. Baysöz Labs acknowledges reports within 72 hours and publishes coordinated advisories in `CHANGELOG.md`.

Attribution: **Baysöz Labs <baysozlabs@proton.me>**.
