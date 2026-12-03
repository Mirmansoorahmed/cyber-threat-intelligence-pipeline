"""Handoff pack for the separate SOC Bench repository.

Contract "cti-handoff/1": one folder per accepted detection rule with the STIX
objects it came from, the rule in Sigma, KQL and SPL, a playbook, the ticket,
and the log fixtures. manifest.json lists every file with its SHA-256.
The SOC Bench replays the rule on its logs and sends back: fires, noisy or missed.

Output: work/handoff/<date>/<draft_id>/
"""
import json
import shutil
from pathlib import Path

from .common import iso, read_json, sha256_file, stable_id, write_json, write_text

FORMAT = "cti-handoff/1"


def build_one(ctx, draft, objects) -> str:
    folder = ctx.path("handoff", ctx.as_of.date().isoformat(), draft["draft_id"], "x").parent
    pack = ctx.work / draft["rule_pack"]
    for name in ("rule.sigma.yml", "rule.kql", "rule.spl", "playbook.md"):
        shutil.copy(pack / name, folder / name)
    (folder / "fixtures").mkdir(exist_ok=True)
    for name in ("positive.jsonl", "negative.jsonl"):
        shutil.copy(pack / name, folder / "fixtures" / name)
    refs = [objects[r] for r in draft["stix_refs"] if r in objects]
    write_json(folder / "stix-bundle.json", {"type": "bundle", "id": stable_id("bundle", "handoff", draft["draft_id"]),
                                             "objects": refs})
    ticket = read_json(ctx.work / "outbox" / "itsm" / f"{draft['ticket_id']}.json") or \
        read_json(ctx.work / "outbox" / "pending" / f"{draft['ticket_id']}.json")
    write_json(folder / "ticket.json", ticket)
    write_text(folder / "README.md", (
        f"# Handoff {draft['draft_id']}\n\n{draft['title']}\n\n"
        f"Accepted by {draft['decided_by']} ({draft['role']}), ticket {draft['ticket_id']}.\n"
        "Replay `rule.sigma.yml` (or the KQL/SPL) on your logs and answer in the ticket: "
        "fires / too noisy / missed.\n"))
    files = sorted(p for p in folder.rglob("*") if p.is_file() and p.name != "manifest.json")
    write_json(folder / "manifest.json", {
        "format": FORMAT, "created_at": iso(ctx.as_of), "draft_id": draft["draft_id"],
        "ticket_id": draft["ticket_id"], "techniques": draft["techniques"],
        "files": {str(p.relative_to(folder)): sha256_file(p) for p in files}})
    return str(folder.relative_to(ctx.work))


def run(ctx) -> list:
    data = read_json(ctx.path("drafts.json"), {"drafts": []})
    bundle = json.loads(ctx.path("stix", "bundle.json").read_text(encoding="utf-8"))
    objects = {o["id"]: o for o in bundle["objects"]}
    return [build_one(ctx, d, objects) for d in data["drafts"]
            if d["status"] == "accepted" and d["kind"] != "exposure" and d.get("rule_pack")]


def verify(folder) -> bool:
    """True if every file still matches the manifest."""
    folder = Path(folder)
    manifest = read_json(folder / "manifest.json")
    return manifest["format"] == FORMAT and all(
        (folder / name).exists() and sha256_file(folder / name) == digest for name, digest in manifest["files"].items())
