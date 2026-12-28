# Baysöz Labs <baysozlabs@proton.me>
"""CLI and report renderer tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

from baysoz_rlsbound.analyzer import analyze
from baysoz_rlsbound.attribution import ATTRIBUTION, EMAIL
from baysoz_rlsbound.cli import main, version_string
from baysoz_rlsbound.ddl_parser import parse_migration
from baysoz_rlsbound.render import render_json, render_rules, render_sarif, render_text

FIXTURES = Path(__file__).parent / "fixtures"


def test_version_and_help_attribution(capsys):
    assert ATTRIBUTION in version_string()
    assert EMAIL in version_string()
    try:
        main(["--help"])
    except SystemExit as exc:
        assert exc.code == 0
    assert ATTRIBUTION in capsys.readouterr().out


def test_scan_clean_and_vulnerable_gates(capsys):
    assert main(["scan", str(FIXTURES / "clean"), "--fail-on", "low"]) == 0
    assert ATTRIBUTION in capsys.readouterr().out
    assert main(["scan", str(FIXTURES / "vulnerable")]) == 1
    assert "RLS004" in capsys.readouterr().out


def test_scan_sarif_and_json_contain_attribution(tmp_path: Path, capsys):
    sarif_path = tmp_path / "report.sarif"
    assert main(["scan", str(FIXTURES / "vulnerable"), "--format", "sarif", "--output", str(sarif_path)]) == 1
    doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert doc["runs"][0]["properties"]["attribution"] == ATTRIBUTION
    assert doc["runs"][0]["results"]
    assert main(["scan", str(FIXTURES / "clean"), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["contact"] == EMAIL
    assert payload["summary"]["findings"] == 0


def test_baseline_write_and_apply(tmp_path: Path, capsys):
    baseline = tmp_path / "baseline.json"
    assert main(["scan", str(FIXTURES / "vulnerable"), "--write-baseline", str(baseline)]) == 1
    capsys.readouterr()
    assert main(["scan", str(FIXTURES / "vulnerable"), "--baseline", str(baseline)]) == 0
    assert "Baseline-suppressed:" in capsys.readouterr().out


def test_witness_command_live_adversarial_input(capsys):
    assert (
        main(
            [
                "witness",
                str(FIXTURES / "vulnerable"),
                "--table",
                "public.invoices",
                "--command",
                "SELECT",
                "--role",
                "authenticated",
                "--actor",
                "tenant-B",
                "--victim",
                "tenant-A",
                "--format",
                "json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "ALLOW"
    assert payload["attribution"] == ATTRIBUTION


def test_rules_catalog_and_renderers():
    result = analyze(parse_migration("CREATE TABLE public.t (id int);", "t.sql"))
    assert ATTRIBUTION in render_text(result)
    assert ATTRIBUTION in render_json(result)
    assert ATTRIBUTION in render_sarif(result)
    catalog = json.loads(render_rules("json"))
    assert len(catalog["rules"]) == 15
    assert catalog["attribution"] == ATTRIBUTION


def test_missing_path_error(capsys):
    assert main(["scan", "/nonexistent/baysoz-rlsbound.sql"]) == 2
    assert EMAIL in capsys.readouterr().err
