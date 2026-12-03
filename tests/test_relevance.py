import pytest

from cti import ingest, normalize, relevance
from cti.common import PipelineError, read_json


def items(ctx):
    return {i["title"]: i for i in read_json(ctx.path("scored.json"))["items"]}


def test_score_is_the_sum_of_its_reasons(first_run):
    ctx, _ = first_run
    for i in items(ctx).values():
        assert i["score"] == sum(r["points"] for r in i["reasons"])
        assert all(r["why"] for r in i["reasons"])


def test_internet_facing_vpn_ranks_first(first_run):
    ctx, _ = first_run
    top = read_json(ctx.path("scored.json"))["items"][0]
    assert "Connect Secure" in top["title"]
    assert top["assets"] == ["HLG-0001"]


def test_products_not_in_cmdb_are_kept_but_out_of_scope(first_run):
    ctx, _ = first_run
    typo3 = items(ctx)["CVE-2026-125160 TYPO3 CMS"]
    assert typo3["in_scope"] is False
    assert "not in the CMDB" in typo3["reasons"][0]["why"]


def test_macos_indicator_is_out_of_scope(first_run):
    ctx, _ = first_run
    assert items(ctx)["ip:port 203.0.113.200"]["in_scope"] is False


def test_old_cmdb_lowers_confidence(make_ctx):
    ctx = make_ctx(hours=24 * 40)  # CMDB export is now older than 30 days
    ingest.run(ctx)
    normalize.run(ctx)
    result = relevance.run(ctx)
    assert result["cmdb_stale"] is True
    assert {i["confidence"] for i in result["items"]} == {"low"}


@pytest.mark.parametrize("fault", ["cmdb-missing", "scorer"])
def test_scoring_failures_raise(make_ctx, fault):
    ctx = make_ctx(faults={fault})
    ingest.run(ctx)
    normalize.run(ctx)
    with pytest.raises(PipelineError):
        relevance.run(ctx)
