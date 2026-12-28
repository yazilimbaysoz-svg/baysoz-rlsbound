# Baysöz Labs <baysozlabs@proton.me>
"""Semantic rule and adversarial witness tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from pathlib import Path

from baysoz_rlsbound.analyzer import AnalysisOptions, analyze
from baysoz_rlsbound.ddl_parser import parse_migration

FIXTURES = Path(__file__).parent / "fixtures"


def load_dir(name: str):
    state = None
    for file in sorted((FIXTURES / name).rglob("*.sql")):
        state = parse_migration(file.read_text(encoding="utf-8"), str(file), state)
    return state


def test_clean_fixture_zero_findings():
    result = analyze(load_dir("clean"), AnalysisOptions(fail_on="low"))
    assert result.findings == []
    assert result.gate_failed is False


def test_vulnerable_fixture_produces_verified_witnesses():
    result = analyze(load_dir("vulnerable"))
    ids = {f.rule_id for f in result.findings}
    assert {"RLS001", "RLS003", "RLS004", "RLS005", "RLS006", "RLS008", "RLS009", "RLS010", "RLS015"} <= ids
    assert result.witnesses_generated >= 4
    assert result.gate_failed is True
    for finding in result.findings:
        if finding.witness is not None:
            assert finding.witness.table == finding.table
            assert finding.witness.satisfied_branch


def test_or_widening_restrictive_weakness_and_spoofable_guc():
    result = analyze(load_dir("algebra"))
    ids = {f.rule_id for f in result.findings}
    assert {"RLS007", "RLS009", "RLS010", "RLS011", "RLS013", "RLS014"} <= ids
    assert len(ids) == len([f.rule_id for f in result.findings])


def test_restrictive_policy_can_rescue_permissive_or():
    sql = """
    CREATE ROLE authenticated NOBYPASSRLS;
    CREATE TABLE public.t (id uuid, tenant_id uuid not null);
    ALTER TABLE public.t ENABLE ROW LEVEL SECURITY;
    GRANT SELECT ON public.t TO authenticated;
    CREATE POLICY p ON public.t FOR SELECT TO authenticated USING (true);
    CREATE POLICY r ON public.t AS RESTRICTIVE FOR SELECT TO authenticated
      USING (tenant_id = auth.uid());
    """
    result = analyze(parse_migration(sql, "safe.sql"))
    assert not [f for f in result.findings if f.rule_id in {"RLS004", "RLS007", "RLS011"}]


def test_baseline_suppression_and_stable_fingerprints():
    state = load_dir("vulnerable")
    first = analyze(state)
    baseline = frozenset(f.fingerprint for f in first.findings)
    second = analyze(state, AnalysisOptions(baseline=baseline))
    assert second.findings == []
    assert second.suppressed == len(first.findings)
    assert second.gate_failed is False
