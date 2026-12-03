"""Stage 3: score every vulnerability and indicator against the CMDB export.

The score is a plain sum. Every point has a written reason, so an analyst can
check it by hand. Items under the cut-off are kept and marked "not in scope".

If the CMDB export is missing, or the scorer breaks, this stage raises
PipelineError. The pipeline then stops before drafting anything (fail-closed).

Output: work/scored.json
"""
import csv
import json

from .common import ROOT, PipelineError, parse_time, read_json, settings, write_json

CMDB_CSV = ROOT / "data" / "cmdb" / "havelbogen_cmdb.csv"
CMDB_META = ROOT / "data" / "cmdb" / "cmdb_meta.json"


def load_cmdb(ctx):
    if "cmdb-missing" in ctx.faults or not CMDB_CSV.exists():
        raise PipelineError("CMDB export missing")
    with open(CMDB_CSV, newline="", encoding="utf-8") as f:
        assets = list(csv.DictReader(f))
    meta = read_json(CMDB_META, {})
    age_days = (ctx.as_of - parse_time(meta["exported_at"])).days
    return assets, meta, age_days


def score_vulnerability(v, assets, cert_reports, as_of):
    reasons = []
    hits = [a for a in assets
            if a["vendor"].lower() == v["x_vendor"].lower() and a["product"].lower() == v["x_product"].lower()]
    if hits:
        reasons.append((40, f"{v['x_vendor']} {v['x_product']} is in the CMDB ({', '.join(a['asset_id'] for a in hits)})"))
        if any(a["internet_facing"] == "yes" for a in hits):
            reasons.append((20, "at least one matching asset is internet-facing"))
        top = max(int(a["criticality"]) for a in hits)
        if top >= 3:
            reasons.append((15, "a matching asset has criticality 3 (highest)"))
        elif top == 2:
            reasons.append((8, "a matching asset has criticality 2"))
    else:
        reasons.append((0, f"{v['x_vendor']} {v['x_product']} is not in the CMDB"))
    reasons.append((15, "listed in CISA KEV: exploited in the wild"))
    if v.get("x_known_ransomware") == "Known":
        reasons.append((5, "KEV says known use in ransomware campaigns"))
    if v["id"] in cert_reports:
        reasons.append((5, f"also named in CERT-Bund advisory {cert_reports[v['id']]}"))
    if (as_of - parse_time(v["x_kev_date_added"])).days <= 30:
        reasons.append((5, "added to KEV in the last 30 days"))
    return reasons, hits


def score_indicator(i, platforms, as_of):
    reasons = []
    platform = i.get("x_platform", "unknown")
    if platform in platforms:
        reasons.append((30, f"targets {platform}, which runs in the estate ({platforms[platform]} CMDB assets)"))
    else:
        reasons.append((0, f"targets {platform}, not in the estate"))
    threat = i.get("x_threat_type")
    if threat == "botnet_cc":
        reasons.append((20, "command-and-control server"))
    elif threat in ("payload_delivery", "campaign"):
        reasons.append((15, "delivery infrastructure" if threat == "payload_delivery" else "part of a reported campaign"))
    confidence = i.get("x_confidence")
    if confidence is None or confidence >= 75:
        reasons.append((10, "source confidence high" if confidence else "curated campaign report"))
    if (as_of - parse_time(i["valid_from"])).days <= 7:
        reasons.append((5, "first seen in the last 7 days"))
    if len(i.get("x_also_seen_in", [])) > 0:
        reasons.append((5, f"seen in a second source ({', '.join(i['x_also_seen_in'])})"))
    return reasons


def run(ctx) -> dict:
    if "scorer" in ctx.faults:
        raise PipelineError("scorer crashed (simulated fault)")
    assets, meta, cmdb_age = load_cmdb(ctx)
    cfg = settings()
    stale_cmdb = cmdb_age > cfg["cmdb_max_age_days"]
    bundle = json.loads(ctx.path("stix", "bundle.json").read_text(encoding="utf-8"))
    objects = bundle.get("objects", [])

    cert_reports = {}
    for o in objects:
        if o["type"] == "report" and o.get("x_source") == "certbund":
            for ref in o["object_refs"]:
                cert_reports[ref] = o["x_advisory_id"]
    platforms = {}
    for a in assets:
        platforms[a["platform"]] = platforms.get(a["platform"], 0) + 1

    items = []
    for o in objects:
        if o["type"] == "vulnerability":
            reasons, hits = score_vulnerability(o, assets, cert_reports, ctx.as_of)
            product = o["x_product"] if o["x_product"].startswith(o["x_vendor"]) else f"{o['x_vendor']} {o['x_product']}"
            title, kind = f"{o['name']} {product}", "vulnerability"
            asset_ids = [a["asset_id"] for a in hits]
        elif o["type"] == "indicator":
            reasons = score_indicator(o, platforms, ctx.as_of)
            title, kind, asset_ids = o["name"], "indicator", []
        else:
            continue
        score = sum(p for p, _ in reasons)
        in_scope = score >= cfg["relevance_cutoff"] and (kind == "indicator" or bool(asset_ids))
        items.append({
            "stix_id": o["id"], "kind": kind, "title": title, "score": score, "in_scope": in_scope,
            "reasons": [{"points": p, "why": w} for p, w in reasons],
            "assets": asset_ids, "source": o["x_source"], "source_stale": o.get("x_source_stale", False),
            "confidence": "low" if stale_cmdb else "normal",
        })
    items.sort(key=lambda x: (-x["score"], x["title"]))
    result = {"status": "ok", "cmdb_age_days": cmdb_age, "cmdb_stale": stale_cmdb,
              "cutoff": cfg["relevance_cutoff"], "items": items}
    write_json(ctx.path("scored.json"), result)
    return result


def write_failure(ctx, reason: str) -> dict:
    """Called by the pipeline when this stage fails: nothing is prioritised."""
    result = {"status": "failed", "reason": reason, "items": []}
    write_json(ctx.path("scored.json"), result)
    return result
