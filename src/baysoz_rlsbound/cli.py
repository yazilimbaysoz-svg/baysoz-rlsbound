"""Command-line interface for baysoz-rlsbound by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .analyzer import (
    AnalysisOptions,
    applicable_policies,
    build_witness,
    effective_predicate,
    eval_boundary,
    identity_refs,
    make_context,
    tenant_column_of,
    analyze,
)
from .attribution import ATTRIBUTION, EMAIL, HOMEPAGE, PROJECT
from .ddl_parser import parse_migration
from .evaluator import UNKNOWN
from .lexer import SqlLexError
from .model import MigrationState
from .render import render_json, render_rules, render_sarif, render_text

MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FILES = 500


class CliError(Exception):
    """Recoverable CLI input error."""


def version_string() -> str:
    return f"{PROJECT} {__version__} — {ATTRIBUTION} (MIT, {HOMEPAGE})"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROJECT,
        description=(
            f"Offline PostgreSQL Row-Level Security (RLS) tenant-isolation trust-boundary oracle "
            f"with 3-valued-logic policy algebra, adversarial witnesses and SARIF 2.1.0 CI gates. "
            f"By {ATTRIBUTION}."
        ),
        epilog=f"{ATTRIBUTION} | {EMAIL} | {HOMEPAGE} | License: MIT",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=version_string())
    sub = parser.add_subparsers(dest="subcommand", required=True)

    scan = sub.add_parser(
        "scan",
        help=f"Scan PostgreSQL SQL migrations for RLS boundary violations ({ATTRIBUTION})",
        description=f"Replay migrations in deterministic filename order and emit CI gates. {ATTRIBUTION}",
        epilog=f"{ATTRIBUTION}",
    )
    scan.add_argument("paths", nargs="+", help="SQL files or directories containing *.sql migrations")
    scan.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan.add_argument("--output", help="Write report to file instead of stdout")
    scan.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "none"), default="medium")
    scan.add_argument("--baseline", help="JSON or line-delimited fingerprint baseline to suppress")
    scan.add_argument("--write-baseline", help="Write JSON fingerprint baseline from current findings")
    scan.add_argument("--default-schema", default="public")
    scan.add_argument("--tenant-columns", help="Comma-separated tenant key column names")

    rules = sub.add_parser(
        "rules",
        help=f"List the offline rule catalog ({ATTRIBUTION})",
        description=f"Deterministic RLS trust-boundary rules. {ATTRIBUTION}",
        epilog=f"{ATTRIBUTION}",
    )
    rules.add_argument("--format", choices=("text", "json"), default="text")

    witness = sub.add_parser(
        "witness",
        help=f"Execute a live adversarial 3VL witness against a migration ({ATTRIBUTION})",
        description=f"Evaluate PostgreSQL policy algebra for a concrete attacker/tenant pair. {ATTRIBUTION}",
        epilog=f"{ATTRIBUTION}",
    )
    witness.add_argument("paths", nargs="+", help="SQL migration file(s) or directory")
    witness.add_argument("--table", required=True, help="Qualified table name, e.g. public.documents")
    witness.add_argument("--command", required=True, choices=("SELECT", "INSERT", "UPDATE", "DELETE"))
    witness.add_argument("--role", required=True, help="Database role to evaluate")
    witness.add_argument("--actor", default="tenant-B", help="Adversarial actor tenant identity")
    witness.add_argument("--victim", default="tenant-A", help="Victim row tenant identity")
    witness.add_argument("--tenant-column", help="Override detected tenant key column")
    witness.add_argument("--format", choices=("text", "json"), default="text")

    return parser


def collect_sql_files(paths: list[str]) -> list[Path]:
    collected: dict[str, Path] = {}
    seen: set[str] = set()
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            raise CliError(f"path does not exist: {raw}")
        if path.is_dir():
            candidates = sorted(
                (p for p in path.rglob("*.sql") if p.is_file() and not any(part.startswith(".") for part in p.parts)),
                key=lambda p: str(p),
            )
        elif path.is_file():
            candidates = [path]
        else:
            raise CliError(f"not a file or directory: {raw}")
        for candidate in candidates:
            resolved = candidate.resolve()
            if not resolved.is_file():
                continue
            if resolved.stat().st_size > MAX_FILE_BYTES:
                raise CliError(f"file exceeds {MAX_FILE_BYTES} byte limit: {candidate}")
            if str(resolved) not in seen:
                seen.add(str(resolved))
                collected[str(candidate)] = candidate
    files = [collected[key] for key in sorted(collected)]
    if not files:
        raise CliError("no .sql files found")
    if len(files) > MAX_FILES:
        raise CliError(f"too many SQL files (limit {MAX_FILES})")
    return files


def load_baseline(path: str | None) -> frozenset[str]:
    if not path:
        return frozenset()
    file = Path(path)
    if not file.is_file():
        raise CliError(f"baseline file not found: {path}")
    text = file.read_text(encoding="utf-8")
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and isinstance(parsed.get("fingerprints"), list):
            return frozenset(str(fp) for fp in parsed["fingerprints"])
        if isinstance(parsed, list):
            return frozenset(str(fp) for fp in parsed)
    except json.JSONDecodeError:
        pass
    return frozenset(line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#"))


def replay(files: list[Path]) -> MigrationState:
    state = MigrationState()
    for file in files:
        try:
            text = file.read_text(encoding="utf-8")
            parse_migration(text, str(file), state)
        except (OSError, UnicodeDecodeError, SqlLexError) as exc:
            raise CliError(f"failed to parse {file}: {exc}") from exc
    return state


def parse_tenant_columns(raw: str | None) -> tuple[str, ...]:
    if not raw:
        from .analyzer import DEFAULT_TENANT_COLUMNS

        return DEFAULT_TENANT_COLUMNS
    cols = tuple(col.strip() for col in raw.split(",") if col.strip())
    return cols or ("tenant_id",)


def run_scan(args: argparse.Namespace) -> int:
    files = collect_sql_files(args.paths)
    state = replay(files)
    options = AnalysisOptions(
        default_schema=args.default_schema,
        tenant_columns=parse_tenant_columns(args.tenant_columns),
        fail_on=args.fail_on,
        baseline=load_baseline(args.baseline),
    )
    result = analyze(state, options)
    if args.write_baseline:
        Path(args.write_baseline).write_text(
            json.dumps(
                {
                    "tool": PROJECT,
                    "attribution": ATTRIBUTION,
                    "fingerprints": sorted(f.fingerprint for f in result.findings),
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
    if args.format == "json":
        output = render_json(result)
    elif args.format == "sarif":
        output = render_sarif(result)
    else:
        output = render_text(result)
    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 1 if result.gate_failed else 0


def run_witness(args: argparse.Namespace) -> int:
    files = collect_sql_files(args.paths)
    state = replay(files)
    table = state.tables.get(args.table)
    if table is None:
        raise CliError(f"table not found in migration: {args.table} (known: {', '.join(sorted(state.tables))})")
    tenant_col = args.tenant_column or tenant_column_of(table, parse_tenant_columns(None))
    command = args.command
    policies = applicable_policies(
        [p for p in state.policies.values() if p.table == table.key],
        table.key,
        command,
        args.role,
    )
    position = "check" if command in {"INSERT", "UPDATE"} else "using"
    expr = effective_predicate(policies, command, position)
    if expr is None:
        payload = {
            "tool": PROJECT,
            "attribution": ATTRIBUTION,
            "table": table.key,
            "command": command,
            "role": args.role,
            "rlsEnabled": table.rls_enabled,
            "rlsForced": table.rls_forced,
            "bypass": state.is_bypass_role(args.role),
            "verdict": "DENY (no applicable policy)",
            "allowed": False,
        }
    else:
        refs: set[str] = set()
        for policy in policies:
            if policy.using_expr is not None:
                refs.update(identity_refs(policy.using_expr))
            if policy.check_expr is not None:
                refs.update(identity_refs(policy.check_expr))
        row = {tenant_col: args.victim, "id": "row-victim"}
        if state.is_bypass_role(args.role) or not table.rls_enabled:
            verdict: bool | None = True
            ctx = make_context(refs, args.actor, row, args.role, tenant_col)
            branch = "BYPASSRLS/SUPERUSER" if state.is_bypass_role(args.role) else "RLS disabled"
        else:
            verdict, ctx = eval_boundary(expr, refs, row, args.actor, args.role, tenant_col)
            branch = f"effective {position.upper()}"
        allowed = verdict is True
        witness = build_witness(
            table.key,
            command,
            args.role,
            tenant_col,
            args.victim,
            args.actor,
            branch,
            (
                f"Actor {args.actor} is ALLOWED to {command} row {tenant_col}={args.victim} via {branch}."
                if allowed
                else f"Actor {args.actor} is DENIED {command} on row {tenant_col}={args.victim} "
                f"(3VL verdict={'UNKNOWN' if verdict is UNKNOWN else 'FALSE'})."
            ),
            table.rls_loc or table.loc,
            ctx,
        )
        payload = {
            "tool": PROJECT,
            "attribution": ATTRIBUTION,
            "table": table.key,
            "command": command,
            "role": args.role,
            "rlsEnabled": table.rls_enabled,
            "rlsForced": table.rls_forced,
            "verdict": "ALLOW" if allowed else "DENY",
            "allowed": allowed,
            "witness": {
                "actorTenant": witness.actor_tenant,
                "victimTenant": witness.victim_tenant,
                "row": witness.row,
                "identityBindings": witness.identity_bindings,
                "satisfiedBranch": witness.satisfied_branch,
                "explanation": witness.explanation,
            },
        }
    if args.format == "json":
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(
            f"{PROJECT} v{__version__} adversarial witness — {ATTRIBUTION}\n"
            f"table={payload['table']} command={command} role={args.role} "
            f"actor={args.actor} victim={args.victim} tenantKey={tenant_col}\n"
            f"verdict={payload['verdict']}\n"
        )
        if "witness" in payload:
            w = payload["witness"]
            sys.stdout.write(
                f"row={json.dumps(w['row'], sort_keys=True)} "
                f"bindings={json.dumps(w['identityBindings'], sort_keys=True)}\n"
                f"proof: {w['explanation']}\n"
            )
        sys.stdout.write(f"Attribution: {ATTRIBUTION} ({EMAIL})\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.subcommand == "scan":
            return run_scan(args)
        if args.subcommand == "rules":
            sys.stdout.write(render_rules(args.format))
            return 0
        if args.subcommand == "witness":
            return run_witness(args)
        raise CliError(f"unknown command: {args.subcommand}")
    except CliError as exc:
        sys.stderr.write(f"{PROJECT}: error: {exc}\n{ATTRIBUTION} | {EMAIL}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
