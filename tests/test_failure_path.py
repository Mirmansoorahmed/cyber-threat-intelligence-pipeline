"""One test per row of the failure table in docs/DESIGN.md section 7."""
from cti import gate, pipeline
from cti.common import read_json

from conftest import draft_by


def test_feed_down_with_cache_uses_cache(first_run, make_ctx):
    ctx = make_ctx(hours=2, feeds_down={"threatfox"})
    summary = pipeline.run(ctx)
    assert summary["health"]["threatfox"]["status"] == "CACHED"
    assert summary["report"]["degraded"]


def test_feed_down_without_cache_is_missing_and_nothing_is_invented(make_ctx):
    ctx = make_ctx(feeds_down={"threatfox"})
    summary = pipeline.run(ctx)
    assert summary["health"]["threatfox"]["status"] == "MISSING"
    bundle = read_json(ctx.path("stix", "bundle.json"))
    assert not [o for o in bundle["objects"] if o.get("x_source") == "threatfox"]


def test_stale_feed_gives_no_new_drafts_from_that_source(first_run, make_ctx):
    ctx = make_ctx(hours=48, feeds_down={"threatfox"})
    summary = pipeline.run(ctx)
    assert summary["health"]["threatfox"]["status"] == "STALE"
    assert summary["drafts"]["skipped_stale"]
    text = (ctx.work / summary["report"]["markdown"]).read_text()
    assert "**Status: DEGRADED**" in text and "STALE" in text


def test_every_feed_stale_still_ships_a_report(make_ctx):
    ctx = make_ctx(hours=24 * 10)
    summary = pipeline.run(ctx)
    assert {h["status"] for h in summary["health"].values()} == {"STALE"}
    assert summary["drafts"]["new"] == []
    assert (ctx.work / summary["report"]["markdown"]).exists()


def test_malformed_item_gets_no_draft(first_run):
    ctx, _ = first_run
    rules = " ".join((ctx.work / d["folder"] / "rule.sigma.yml").read_text()
                     for d in gate.load(ctx)["drafts"] if d["folder"])
    assert "999.12.4.1" not in rules and "10.20.0.5" not in rules


def test_scorer_failure_stops_before_drafting(make_ctx):
    ctx = make_ctx(faults={"scorer"})
    summary = pipeline.run(ctx)
    assert summary["scoring"].startswith("failed")
    assert summary["drafts"]["new"] == []
    assert gate.load(ctx)["drafts"] == []
    text = (ctx.work / summary["report"]["markdown"]).read_text()
    assert "scoring failed" in text and "unscored" in text


def test_missing_cmdb_is_fail_closed(make_ctx):
    ctx = make_ctx(faults={"cmdb-missing"})
    summary = pipeline.run(ctx)
    assert "CMDB export missing" in summary["scoring"]
    assert gate.load(ctx)["drafts"] == []


def test_earlier_decisions_survive_a_failed_run(first_run, make_ctx):
    ctx, _ = first_run
    tight = draft_by(ctx, rule_name="lab_powershell_encoded_tight")["draft_id"]
    gate.decide(ctx, tight, "accept", "j.becker")
    pipeline.run(make_ctx(hours=1, faults={"scorer"}))
    assert draft_by(ctx, draft_id=tight)["status"] == "accepted"


def test_heartbeat_written(first_run):
    ctx, _ = first_run
    assert read_json(ctx.path("heartbeat.json"))["scoring"] == "ok"
