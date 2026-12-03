import json

from cti import ingest, normalize
from cti.common import read_json


def bundle(ctx):
    return json.loads(ctx.path("stix", "bundle.json").read_text())["objects"]


def test_every_object_is_stix_21_with_source(first_run):
    ctx, _ = first_run
    objects = bundle(ctx)
    assert objects, "bundle should not be empty"
    for o in objects:
        assert o["spec_version"] == "2.1"
        assert o["x_source"] in {"cisa_kev", "threatfox", "misp_open", "certbund"}
        assert o["x_fetched_at"]


def test_malformed_and_never_block_items_are_quarantined(first_run):
    ctx, _ = first_run
    quarantine = read_json(ctx.path("quarantine.json"))
    values = {q["value"]: q["reason"] for q in quarantine}
    assert values["999.12.4.1:443"].startswith("malformed")
    assert "never-block" in values["10.20.0.5:443"]
    assert "never-block" in values["mail.havelbogen-logistik.example"]
    patterns = " ".join(o.get("pattern", "") for o in bundle(ctx))
    assert "10.20.0.5" not in patterns and "999.12.4.1" not in patterns


def test_indicators_expire(first_run):
    ctx, _ = first_run
    for o in bundle(ctx):
        if o["type"] == "indicator":
            assert o["valid_until"] > o["valid_from"]


def test_same_value_from_two_sources_is_one_object(first_run):
    ctx, _ = first_run
    hits = [o for o in bundle(ctx) if o["type"] == "indicator" and o["x_value"] == "203.0.113.45"]
    assert len(hits) == 1
    assert hits[0]["x_also_seen_in"] == ["misp_open"]


def test_ids_are_repeatable(make_ctx):
    a, b = make_ctx(), make_ctx()
    ingest.run(a)
    normalize.run(a)
    first = sorted(o["id"] for o in bundle(a))
    normalize.run(b)
    assert sorted(o["id"] for o in bundle(b)) == first


def test_never_block_matches_subdomains_and_ranges():
    nb = normalize.load_never_block()
    assert normalize.is_never_block("vpn.havelbogen-logistik.example", nb)
    assert normalize.is_never_block("192.168.4.4", nb)
    assert not normalize.is_never_block("203.0.113.45", nb)


def test_bundle_parses_with_the_stix2_library(first_run):
    import stix2
    ctx, _ = first_run
    parsed = stix2.parse(json.loads(ctx.path("stix", "bundle.json").read_text()), allow_custom=True)
    assert parsed.type == "bundle"
