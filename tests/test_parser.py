# Baysöz Labs <baysozlabs@proton.me>
"""Cross-file DDL replay tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from pathlib import Path

from baysoz_rlsbound.analyzer import analyze
from baysoz_rlsbound.ddl_parser import parse_migration

FIXTURES = Path(__file__).parent / "fixtures"


def test_cross_file_replay_resolves_enable_rls():
    state = parse_migration((FIXTURES / "cross_file/001_tables.sql").read_text(encoding="utf-8"), "001_tables.sql")
    assert state.tables["public.notes"].rls_enabled is False
    assert state.tables["public.notes"].columns["tenant_id"].nullable is False
    parse_migration((FIXTURES / "cross_file/002_enable.sql").read_text(encoding="utf-8"), "002_enable.sql", state)
    assert state.tables["public.notes"].rls_enabled is True
    assert state.tables["public.notes"].rls_forced is True
    result = analyze(state)
    assert result.findings == []


def test_policy_alter_drop_and_role_attributes():
    sql = """
    CREATE ROLE app NOBYPASSRLS;
    CREATE TABLE public.t (id int, tenant_id uuid not null);
    ALTER TABLE public.t ENABLE ROW LEVEL SECURITY;
    CREATE POLICY p ON public.t FOR SELECT TO app USING (tenant_id = auth.uid());
    ALTER POLICY p ON public.t TO PUBLIC USING (true);
    ALTER ROLE app BYPASSRLS;
    """
    state = parse_migration(sql, "m.sql")
    assert state.roles["app"].bypassrls is True
    assert state.policies[("public.t", "p")].roles == frozenset({"PUBLIC"})
    assert state.policies[("public.t", "p")].using_sql == "true"
    parse_migration("DROP POLICY p ON public.t;", "n.sql", state)
    assert ("public.t", "p") not in state.policies


def test_grant_revoke_and_function_search_path():
    sql = """
    CREATE TABLE public.t (id int, tenant_id uuid not null);
    GRANT SELECT, INSERT ON public.t TO anon;
    REVOKE ALL ON public.t FROM anon;
    CREATE FUNCTION public.f() RETURNS int LANGUAGE sql SECURITY DEFINER
      SET search_path = pg_catalog, trusted
      AS $$ SELECT 1 $$;
    """
    state = parse_migration(sql, "m.sql")
    assert state.effective_privileges("public.t", "anon") == set()
    assert state.functions[0].security == "DEFINER"
    assert state.functions[0].search_path == ("pg_catalog", "trusted")
