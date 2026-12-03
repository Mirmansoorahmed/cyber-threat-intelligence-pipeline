"""SigmaHQ import: unchanged files, licence and attribution, fixtures per rule."""
import hashlib

import pytest
import yaml

from cti.common import ROOT
from cti.detections import FIXTURES, SIGMAHQ, compile_sigma, read_jsonl, sigmahq_sources
from cti.sigma_check import check_fixtures, rule_matches

from conftest import draft_by

SOURCES = sigmahq_sources()


def test_there_is_a_small_vetted_import():
    assert 1 <= len(SOURCES) <= 5
    meta = yaml.safe_load((SIGMAHQ / "SOURCES.yaml").read_text())
    assert meta["licence"] == "DRL-1.1" and meta["licence_url"].startswith("https://github.com/SigmaHQ/")
    assert len(meta["upstream_commit"]) == 40


@pytest.mark.parametrize("name", sorted(SOURCES))
def test_file_is_byte_for_byte_upstream(name):
    assert hashlib.sha256((SIGMAHQ / name).read_bytes()).hexdigest() == SOURCES[name]["sha256"]


@pytest.mark.parametrize("name", sorted(SOURCES))
def test_attribution_is_kept(name):
    rule = yaml.safe_load((SIGMAHQ / name).read_text())
    licences = (ROOT / "docs" / "licences.md").read_text()
    assert rule["author"]
    assert SOURCES[name]["source_url"] in licences and rule["author"] in licences
    assert "Detection Rule License" in licences


@pytest.mark.parametrize("name", sorted(SOURCES))
def test_fixtures_pass_and_rule_compiles(name):
    rule_text = (SIGMAHQ / name).read_text()
    stem = name.removesuffix(".yml")
    result = check_fixtures(yaml.safe_load(rule_text), read_jsonl(FIXTURES / stem / "positive.jsonl"),
                            read_jsonl(FIXTURES / stem / "negative.jsonl"))
    assert result["passed"] and result["positives"] >= 2 and result["negatives"] >= 3, result
    compiled = compile_sigma(rule_text)
    assert compiled["kql"].startswith("DeviceProcessEvents") and compiled["spl"]


def test_imported_rules_become_drafts_with_authors(first_run):
    ctx, _ = first_run
    for name in SOURCES:
        d = draft_by(ctx, rule_name=name.removesuffix(".yml"))
        assert d["status"] == "awaiting-review" and d["origin"] == "SigmaHQ (DRL 1.1)"
        assert d["author"] and d["source_url"] == SOURCES[name]["source_url"]


def test_community_rule_is_broader_than_the_lab_rule():
    """Real finding: SigmaHQ's encoded-PowerShell rule also fires on the SCCM client case
    that the tight lab rule deliberately ignores. A reviewer has to know this."""
    rule = yaml.safe_load((SIGMAHQ / "proc_creation_win_powershell_base64_encoded_cmd.yml").read_text())
    sccm = read_jsonl(FIXTURES / "lab_powershell_encoded_tight" / "negative.jsonl")[0]
    assert "CcmExec" in sccm["ParentImage"] and rule_matches(rule, sccm)


def test_one_of_and_all_of_conditions():
    rule = {"detection": {"sel_a": {"x": "1"}, "sel_b": [{"y": "2"}, {"z": "3"}], "filter_c": {"w": "9"},
                          "condition": "all of sel_* and not 1 of filter_*"}}
    assert rule_matches(rule, {"x": "1", "z": "3"})
    assert not rule_matches(rule, {"x": "1", "z": "3", "w": "9"})
    assert not rule_matches(rule, {"x": "1"})


def test_unsupported_modifier_fails_closed():
    rule = {"detection": {"sel": {"CommandLine|windash": "-enc"}, "condition": "sel"}}
    with pytest.raises(ValueError, match="not supported"):
        rule_matches(rule, {"CommandLine": "-enc"})
