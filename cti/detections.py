"""Stage 5: draft detections. Deterministic only; no model writes rules.

Three paths:
 a) in-scope indicators -> watchlist Sigma rules built from a fixed template
 b) in-scope ATT&CK techniques -> shortlist of rules from rules/library/ (lab-made)
    and rules/sigmahq/ (a few community rules, DRL 1.1, authors kept)
 c) in-scope KEV vulnerabilities -> exposure drafts for vulnerability management,
    grouped into one draft (one ticket) per CMDB asset
Every Sigma rule is compiled to KQL (Sentinel) and SPL (Splunk lab) with pySigma
and must pass its positive and negative log fixtures. A rule that fails to
compile or fails a fixture is "blocked" and can never be accepted.
Items from a STALE source produce no new drafts.

Output: work/drafts.json, work/rules/<draft_id>/
"""
import csv
import json

import yaml

from .common import ROOT, days, iso, read_json, settings, short_hash, stable_id, write_json, write_text
from .sigma_check import check_fixtures

LIBRARY = ROOT / "rules" / "library"
SIGMAHQ = ROOT / "rules" / "sigmahq"
FIXTURES = ROOT / "rules" / "fixtures"


def compile_sigma(rule_text: str) -> dict:
    """Return {'kql': ..., 'spl': ...}. Each backend gets a fresh copy of the rule."""
    from sigma.backends.kusto import KustoBackend
    from sigma.backends.splunk import SplunkBackend
    from sigma.collection import SigmaCollection
    from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
    from sigma.pipelines.splunk import splunk_windows_pipeline

    kql = KustoBackend(processing_pipeline=microsoft_xdr_pipeline()).convert(SigmaCollection.from_yaml(rule_text))
    spl = SplunkBackend(processing_pipeline=splunk_windows_pipeline()).convert(SigmaCollection.from_yaml(rule_text))
    return {"kql": "\n".join(kql), "spl": "\n".join(spl)}


def read_jsonl(path) -> list:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def watchlist_rules(items, as_of) -> list:
    """One rule for IPs, one for domains. Fixtures are made from the same values (template self-test).

    Both use the network_connection log source: the Kusto backend's Defender XDR
    pipeline has no table for dns_query, so a DNS-based rule did not compile.
    """
    rules = []
    ips = sorted({i["value"] for i in items if i["value_type"] == "ip"})
    domains = sorted({i["value"] for i in items if i["value_type"] == "domain"})
    groups = [("ip", ips, "network_connection", "DestinationIp", "192.0.2.10"),
              ("domain", domains, "network_connection", "DestinationHostname", "intranet.havelbogen-logistik.example")]
    for value_type, values, category, field, benign in groups:
        if not values:
            continue
        rule = {
            "title": f"CTI watchlist: {value_type} indicators (week of {as_of.date()})",
            "id": stable_id("x", "watchlist", value_type, ",".join(values)).split("--")[1],
            "status": "experimental",
            "description": "Generated from in-scope indicators by the CTI pipeline template.",
            "author": "CTI pipeline template (reviewed by a human before use)",
            "tags": ["attack.command-and-control"],
            "logsource": {"category": category, "product": "windows"},
            "detection": {"selection": {field: values}, "condition": "selection"},
            "level": "high",
        }
        positives = [{field: v} for v in values]
        negatives = [{field: benign}]
        stix_refs = [i["stix_id"] for i in items if i["value"] in values]
        rules.append({"kind": "watchlist", "name": f"watchlist_{value_type}", "rule": rule,
                      "positives": positives, "negatives": negatives, "stix_refs": stix_refs,
                      "techniques": sorted({t["id"] for i in items if i["value"] in values for t in i["techniques"]})})
    return rules


def sigmahq_sources() -> dict:
    """file name -> source entry from rules/sigmahq/SOURCES.yaml (empty if not present)."""
    path = SIGMAHQ / "SOURCES.yaml"
    if not path.exists():
        return {}
    meta = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {r["file"]: {**r, "licence": meta["licence"]} for r in meta["rules"]}


def library_rules(techniques: dict) -> list:
    """Shortlist library rules whose ATT&CK tags match an in-scope technique."""
    found = []
    sources = sigmahq_sources()
    paths = sorted(LIBRARY.glob("*.yml")) + [SIGMAHQ / name for name in sorted(sources)]
    for path in paths:
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        source = sources.get(path.name)
        tags = {t.replace("attack.", "").upper() for t in rule.get("tags", []) if t.startswith("attack.t")}
        matched = sorted(tags & set(techniques))
        if matched:
            found.append({"kind": "sigma", "name": path.stem, "rule": rule,
                          "rule_text": path.read_text(encoding="utf-8"),
                          "positives": read_jsonl(FIXTURES / path.stem / "positive.jsonl"),
                          "negatives": read_jsonl(FIXTURES / path.stem / "negative.jsonl"),
                          "stix_refs": sorted({r for t in matched for r in techniques[t]}),
                          "techniques": matched,
                          "origin": "SigmaHQ (DRL 1.1)" if source else "lab",
                          "source_url": source["source_url"] if source else None})
    return found


def build_rule_draft(ctx, candidate, created) -> dict:
    rule_text = candidate.get("rule_text") or yaml.safe_dump(candidate["rule"], sort_keys=False, allow_unicode=True)
    draft_id = "D-" + short_hash(candidate["name"], rule_text)
    folder = ctx.path("rules", draft_id, "x").parent
    write_text(folder / "rule.sigma.yml", rule_text)
    status, blocked_reason, compiled = "awaiting-review", "", {}
    try:
        compiled = compile_sigma(rule_text)
        write_text(folder / "rule.kql", compiled["kql"] + "\n")
        write_text(folder / "rule.spl", compiled["spl"] + "\n")
    except Exception as error:
        first_line = str(error).strip().splitlines()[0]
        status, blocked_reason = "blocked", f"compile failed: {first_line}"
    try:
        fixture = check_fixtures(candidate["rule"], candidate["positives"], candidate["negatives"])
    except ValueError as error:  # the lab evaluator cannot read this rule: fail closed
        fixture = {"passed": False, "positives": len(candidate["positives"]),
                   "negatives": len(candidate["negatives"]), "missed": 0, "false_hits": 0, "error": str(error)}
    write_text(folder / "positive.jsonl", "".join(json.dumps(e) + "\n" for e in candidate["positives"]))
    write_text(folder / "negative.jsonl", "".join(json.dumps(e) + "\n" for e in candidate["negatives"]))
    if status != "blocked" and not fixture["passed"]:
        status = "blocked"
        if fixture.get("error"):
            blocked_reason = f"fixture test could not run: {fixture['error']}"
        elif not fixture["positives"]:
            blocked_reason = "fixture test failed: no positive log sample"
        else:
            blocked_reason = (f"fixture test failed: {fixture['missed']} missed positive(s), "
                              f"{fixture['false_hits']} negative(s) matched")
    return {"draft_id": draft_id, "kind": candidate["kind"], "title": candidate["rule"]["title"],
            "rule_name": candidate["name"], "techniques": candidate["techniques"],
            "stix_refs": candidate["stix_refs"], "status": status, "blocked_reason": blocked_reason,
            "fixture": fixture, "compiled": bool(compiled), "folder": str(folder.relative_to(ctx.work)),
            "author": candidate["rule"].get("author", ""), "origin": candidate.get("origin", "lab template"),
            "source_url": candidate.get("source_url"), "level": candidate["rule"].get("level", "medium"),
            "created_at": created, "expires_at": iso(ctx.as_of + days(settings()["draft_expiry_days"]))}


def exposure_drafts(ctx, vulns, by_id, created) -> list:
    """One exposure draft per CMDB asset, listing every in-scope KEV entry for that asset.

    A live KEV pull gave 47 separate drafts; grouped by asset it is one ticket per
    owner-facing system. A CVE that hits two assets appears in both drafts.
    """
    from .relevance import CMDB_CSV
    with open(CMDB_CSV, newline="", encoding="utf-8") as f:
        cmdb = {a["asset_id"]: a for a in csv.DictReader(f)}
    groups = {}
    for item in vulns:
        for asset_id in item["assets"] or ["unmatched"]:
            groups.setdefault(asset_id, []).append(item)
    drafts = []
    for asset_id, items in sorted(groups.items()):
        items = sorted(items, key=lambda i: (-i["score"], i["stix_id"]))
        asset = cmdb.get(asset_id, {"name": "no CMDB match", "owner": "Vulnerability Management"})
        cves = [by_id[i["stix_id"]]["name"] for i in items]
        products = sorted({f"{by_id[i['stix_id']]['x_vendor']} {by_id[i['stix_id']]['x_product']}" for i in items})
        count = f"{len(items)} exploited vulnerabilit{'y' if len(items) == 1 else 'ies'}"
        drafts.append({
            "draft_id": "D-" + short_hash("exposure", asset_id, *sorted(i["stix_id"] for i in items)),
            "kind": "exposure",
            "title": f"Patch or mitigate {count} on {asset['name']} ({asset_id}): {', '.join(products)}",
            "rule_name": None, "techniques": sorted({t["id"] for i in items for t in i["techniques"]}),
            "stix_refs": [i["stix_id"] for i in items], "assets": [asset_id], "asset_name": asset["name"],
            "asset_owner": asset["owner"], "cves": cves, "score": items[0]["score"],
            "status": "awaiting-review", "blocked_reason": "", "fixture": None, "compiled": False,
            "folder": None, "created_at": created,
            "expires_at": iso(ctx.as_of + days(settings()["draft_expiry_days"]))})
    return drafts


def run(ctx) -> dict:
    mapped = read_json(ctx.path("mapped.json"))
    bundle = json.loads(ctx.path("stix", "bundle.json").read_text(encoding="utf-8"))
    by_id = {o["id"]: o for o in bundle["objects"]}
    usable = [i for i in mapped["items"] if i["in_scope"] and not i["source_stale"]]
    skipped_stale = [i["title"] for i in mapped["items"] if i["in_scope"] and i["source_stale"]]
    created = iso(ctx.as_of)

    indicators = []
    techniques = {}
    for item in usable:
        for t in item["techniques"]:
            techniques.setdefault(t["id"], []).append(item["stix_id"])
        if item["kind"] == "indicator":
            obj = by_id[item["stix_id"]]
            value_type = "ip" if obj["pattern"].startswith("[ipv4") else "domain" if "domain-name" in obj["pattern"] else "other"
            indicators.append({**item, "value": obj["x_value"], "value_type": value_type})

    new = [build_rule_draft(ctx, c, created) for c in watchlist_rules(indicators, ctx.as_of) + library_rules(techniques)]
    new += exposure_drafts(ctx, [i for i in usable if i["kind"] == "vulnerability"], by_id, created)

    # Keep decisions from earlier runs: a draft id that already exists keeps its status and dates.
    existing = {d["draft_id"]: d for d in read_json(ctx.path("drafts.json"), {"drafts": []})["drafts"]}
    added = []
    for d in new:
        if d["draft_id"] not in existing:
            existing[d["draft_id"]] = d
            added.append(d["draft_id"])
    drafts = sorted(existing.values(), key=lambda d: (d["kind"], d["draft_id"]))
    write_json(ctx.path("drafts.json"), {"drafts": drafts, "skipped_stale": skipped_stale})
    return {"new": added, "skipped_stale": skipped_stale}
