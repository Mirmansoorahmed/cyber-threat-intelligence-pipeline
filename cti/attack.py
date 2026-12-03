"""Stage 4: attach MITRE ATT&CK technique ids to the scored items.

Only three sources of mapping, all visible files:
- MISP event tags (x_attack_ids on the indicator)
- config/threat_type_attack.yaml for ThreatFox threat types (author's judgement)
- data/attack/cve_to_attack.lab.json, a hand-made lab mapping (licence of a published
  mapping still to be checked)
Anything else is "unmapped". Nothing is guessed.

Output: work/mapped.json
"""
import json

from .common import ROOT, load_yaml, read_json, write_json

TECHNIQUES = read_json(ROOT / "data" / "attack" / "techniques.json")
CVE_MAP = read_json(ROOT / "data" / "attack" / "cve_to_attack.lab.json")
THREAT_MAP = load_yaml(ROOT / "config" / "threat_type_attack.yaml")


def techniques_for(obj: dict) -> tuple:
    if obj["type"] == "vulnerability":
        ids = CVE_MAP.get(obj["name"], [])
        return ids, "lab CVE mapping" if ids else "unmapped"
    ids = list(obj.get("x_attack_ids", []))
    basis = "MISP tag" if ids else ""
    extra = THREAT_MAP.get(obj.get("x_threat_type"), [])
    if extra:
        ids += [t for t in extra if t not in ids]
        basis = (basis + " + " if basis else "") + "threat-type mapping"
    return ids, basis or "unmapped"


def run(ctx) -> dict:
    scored = read_json(ctx.path("scored.json"))
    bundle = json.loads(ctx.path("stix", "bundle.json").read_text(encoding="utf-8"))
    by_id = {o["id"]: o for o in bundle["objects"]}
    for item in scored["items"]:
        ids, basis = techniques_for(by_id[item["stix_id"]])
        item["techniques"] = [{"id": t, "name": TECHNIQUES.get(t, {}).get("name", "?")} for t in ids]
        item["mapping_basis"] = basis
    write_json(ctx.path("mapped.json"), scored)
    return scored
