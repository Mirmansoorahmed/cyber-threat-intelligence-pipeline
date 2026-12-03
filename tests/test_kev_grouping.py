"""KEV exposure drafts are grouped: one draft (one ticket) per CMDB asset."""
from cti import detections, gate
from cti.common import read_json


def vuln(n, assets, score=70):
    return {"stix_id": f"vulnerability--{n}", "kind": "vulnerability", "assets": assets, "score": score,
            "techniques": [{"id": "T1190"}], "title": f"CVE-{n}"}


def objects(*ns):
    return {f"vulnerability--{n}": {"name": f"CVE-2026-{n}", "x_vendor": "Microsoft", "x_product": "Office"} for n in ns}


def test_many_cves_on_one_asset_become_one_draft(make_ctx):
    ctx = make_ctx()
    items = [vuln(n, ["HLG-0004"], score=60 + n) for n in range(1, 31)]
    drafts = detections.exposure_drafts(ctx, items, objects(*range(1, 31)), "2026-12-03T11:00:00Z")
    assert len(drafts) == 1
    (d,) = drafts
    assert d["assets"] == ["HLG-0004"] and len(d["cves"]) == 30 and len(d["stix_refs"]) == 30
    assert d["score"] == 90 and d["cves"][0] == "CVE-2026-30"  # highest score first
    assert d["title"].startswith("Patch or mitigate 30 exploited vulnerabilities on wks-fleet-office (HLG-0004)")
    assert d["asset_owner"] == "Workplace"


def test_a_cve_on_two_assets_appears_in_both_drafts(make_ctx):
    ctx = make_ctx()
    drafts = detections.exposure_drafts(ctx, [vuln(1, ["HLG-0004", "HLG-0006"]), vuln(2, ["HLG-0004"])],
                                        objects(1, 2), "t")
    by_asset = {d["assets"][0]: d for d in drafts}
    assert set(by_asset) == {"HLG-0004", "HLG-0006"}
    assert len(by_asset["HLG-0004"]["cves"]) == 2 and by_asset["HLG-0006"]["cves"] == ["CVE-2026-1"]


def test_draft_id_is_stable_for_the_same_set(make_ctx):
    ctx = make_ctx()
    a = detections.exposure_drafts(ctx, [vuln(1, ["HLG-0004"]), vuln(2, ["HLG-0004"])], objects(1, 2), "t")
    b = detections.exposure_drafts(ctx, [vuln(2, ["HLG-0004"]), vuln(1, ["HLG-0004"])], objects(1, 2), "t")
    c = detections.exposure_drafts(ctx, [vuln(1, ["HLG-0004"])], objects(1), "t")
    assert a[0]["draft_id"] == b[0]["draft_id"] != c[0]["draft_id"]


def test_offline_run_has_one_exposure_draft_per_asset(first_run):
    ctx, _ = first_run
    exposures = [d for d in gate.load(ctx)["drafts"] if d["kind"] == "exposure"]
    assets = [d["assets"][0] for d in exposures]
    assert len(assets) == len(set(assets)) == 5


def test_grouped_ticket_lists_cves_and_owner(first_run):
    ctx, _ = first_run
    d = next(d for d in gate.load(ctx)["drafts"] if d["kind"] == "exposure" and "vpn-gw-01" in d["title"])
    accepted = gate.decide(ctx, d["draft_id"], "accept", "s.yilmaz")
    ticket = read_json(ctx.work / "outbox" / "itsm" / f"{accepted['ticket_id']}.json")
    assert ticket["cves"] == ["CVE-2026-111357"] and ticket["asset_owner"] == "Network Team"
    assert ticket["assignment_group"] == "Vulnerability Management"
