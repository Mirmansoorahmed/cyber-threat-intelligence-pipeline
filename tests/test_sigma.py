"""Fixture tests for the Sigma compile step and the lab evaluator."""
from pathlib import Path

import pytest
import yaml

from cti import detections
from cti.sigma_check import check_fixtures, condition_matches

LIBRARY = sorted(Path(detections.LIBRARY).glob("*.yml"))


@pytest.mark.parametrize("path", LIBRARY, ids=lambda p: p.stem)
def test_library_rule_compiles_to_kql_and_spl(path):
    out = detections.compile_sigma(path.read_text())
    assert out["kql"].startswith("DeviceProcessEvents")
    assert "where" in out["kql"]
    assert "Image" in out["spl"] or "CommandLine" in out["spl"]


def fixtures_for(path):
    folder = Path(detections.FIXTURES) / path.stem
    return (detections.read_jsonl(folder / "positive.jsonl"), detections.read_jsonl(folder / "negative.jsonl"))


def test_tight_rule_passes_its_fixtures():
    path = Path(detections.LIBRARY) / "lab_powershell_encoded_tight.yml"
    result = check_fixtures(yaml.safe_load(path.read_text()), *fixtures_for(path))
    assert result["passed"] and result["false_hits"] == 0


def test_broad_rule_fails_on_the_deployment_tool_event():
    path = Path(detections.LIBRARY) / "lab_powershell_encoded_broad.yml"
    result = check_fixtures(yaml.safe_load(path.read_text()), *fixtures_for(path))
    assert not result["passed"]
    assert result["false_hits"] == 1


def test_office_rule_filter_works():
    path = Path(detections.LIBRARY) / "lab_office_spawns_shell.yml"
    assert check_fixtures(yaml.safe_load(path.read_text()), *fixtures_for(path))["passed"]


def test_watchlist_rules_compile_for_ip_and_domain():
    items = [{"stix_id": "indicator--1", "value": "203.0.113.45", "value_type": "ip", "techniques": []},
             {"stix_id": "indicator--2", "value": "bad.example", "value_type": "domain", "techniques": []}]
    from cti.common import parse_time
    for candidate in detections.watchlist_rules(items, parse_time("2026-12-03")):
        out = detections.compile_sigma(yaml.safe_dump(candidate["rule"]))
        assert out["kql"].startswith("DeviceNetworkEvents")
        assert check_fixtures(candidate["rule"], candidate["positives"], candidate["negatives"])["passed"]


def test_rule_with_no_positive_fixture_does_not_pass():
    rule = {"detection": {"s": {"Image|endswith": "x.exe"}, "condition": "s"}}
    assert not check_fixtures(rule, [], [])["passed"]


def test_condition_parser():
    r = {"a": True, "b": False, "c": True}
    assert condition_matches("a and not b", r)
    assert not condition_matches("a and b", r)
    assert condition_matches("(a or b) and c", r)
    with pytest.raises(ValueError):
        condition_matches("a and zz", r)


def test_compile_failure_blocks_the_draft(make_ctx):
    ctx = make_ctx()
    candidate = {"kind": "sigma", "name": "broken", "rule_text": "title: x\nlogsource: {category: no_such_table}\n"
                 "detection: {s: {A: b}, condition: s}\n", "rule": {"title": "x", "detection": {"s": {"A": "b"}, "condition": "s"}},
                 "positives": [{"A": "b"}], "negatives": [], "stix_refs": [], "techniques": []}
    draft = detections.build_rule_draft(ctx, candidate, "2026-12-03T11:00:00.000Z")
    assert draft["status"] == "blocked"
    assert draft["blocked_reason"].startswith("compile failed")
