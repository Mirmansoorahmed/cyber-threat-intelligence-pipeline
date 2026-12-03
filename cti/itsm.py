"""Stage 7: after an accept, open an ITSM ticket and export the rule pack.

ITSM: the default adapter writes the ticket as JSON into work/outbox/itsm/.
If ITSM is down, the ticket waits in work/outbox/pending/ and is sent by
`cti itsm-retry`. The accept stays valid either way.

SIEM: the rule pack is copied into the SOC's detection repo folder
(work/soc-detection-repo/). The pipeline never enables a rule. If the SIEM side
is down, the status is "export pending", never "deployed".
"""
import shutil

from .common import iso, read_json, settings, short_hash, write_json, write_text

PLAYBOOK = """# Playbook: {title}

Draft {draft_id}, accepted by {by} ({role}) at {at}.
ATT&CK: {techniques}
Rule origin: {origin}. Rule author(s): {author}.{source}

1. Confirm the alert: open the matching events in {siem}. Check host, user and parent process.
2. Scope: search the same value or pattern over the last 7 days.
3. Contain if confirmed: isolate the host via EDR, block the indicator at proxy/firewall.
4. Record the outcome in the ticket. If the rule is noisy, send it back to CTI as "needs-tune".
5. The rule ships disabled. The SOC enables it after one week of review.
"""


def ticket_for(draft: dict) -> dict:
    exposure = draft["kind"] == "exposure"
    return {
        "ticket_id": "HLG-CTI-" + short_hash("ticket", draft["draft_id"], length=6).upper(),
        "type": "vulnerability-exposure" if exposure else "detection-rule",
        "assignment_group": "Vulnerability Management" if exposure else "SOC Detection Engineering",
        "short_description": draft["title"],
        "draft_id": draft["draft_id"],
        "approved_by": draft["decided_by"], "approver_role": draft["role"], "approved_at": draft["decided_at"],
        "stix_refs": draft["stix_refs"], "techniques": draft["techniques"],
        "assets": draft.get("assets", []),
        "cves": draft.get("cves", []),
        "asset_owner": draft.get("asset_owner"), "score": draft.get("score"),
        "rule_author": draft.get("author"), "rule_origin": draft.get("origin"), "rule_source": draft.get("source_url"),
        "rule_pack": None if exposure else f"rulepacks/{draft['draft_id']}",
        "note": draft.get("note", ""),
    }


def write_rule_pack(ctx, draft: dict) -> str:
    source = ctx.work / draft["folder"]
    pack = ctx.path("rulepacks", draft["draft_id"], "x").parent
    for name in ("rule.sigma.yml", "rule.kql", "rule.spl", "positive.jsonl", "negative.jsonl"):
        if (source / name).exists():
            shutil.copy(source / name, pack / name)
    write_text(pack / "playbook.md", PLAYBOOK.format(
        title=draft["title"], draft_id=draft["draft_id"], by=draft["decided_by"], role=draft["role"],
        at=draft["decided_at"], techniques=", ".join(draft["techniques"]) or "unmapped",
        siem=settings()["siem_name"], origin=draft.get("origin", "lab"), author=draft.get("author") or "unknown",
        source=f"\nSource: {draft['source_url']} (Detection Rule License 1.1)" if draft.get("source_url") else ""))
    return str(pack.relative_to(ctx.work))


def export_to_siem(ctx, draft: dict) -> str:
    if "siem-down" in ctx.faults:
        return "export pending (SIEM side unreachable)"
    target = ctx.path("soc-detection-repo", "rules", draft["draft_id"], "x").parent
    shutil.copytree(ctx.work / "rulepacks" / draft["draft_id"], target, dirs_exist_ok=True)
    return "exported to SOC detection repo (disabled; SOC enables)"


def send_ticket(ctx, ticket: dict) -> str:
    if "itsm-down" in ctx.faults:
        write_json(ctx.path("outbox", "pending", f"{ticket['ticket_id']}.json"), {**ticket, "status": "pending"})
        return "pending (ITSM unreachable, held in outbox)"
    write_json(ctx.path("outbox", "itsm", f"{ticket['ticket_id']}.json"), {**ticket, "status": "new"})
    return "sent"


def hand_over(ctx, draft: dict) -> dict:
    result = {}
    if draft["kind"] != "exposure":
        result["rule_pack"] = write_rule_pack(ctx, draft)
        result["siem_status"] = export_to_siem(ctx, {**draft, **result})
    ticket = ticket_for({**draft, **result})
    result["ticket_id"] = ticket["ticket_id"]
    result["ticket_status"] = send_ticket(ctx, ticket)
    return result


def retry(ctx) -> list:
    """Send tickets and rule packs that waited. Call when ITSM / SIEM are back."""
    sent = []
    data = read_json(ctx.path("drafts.json"), {"drafts": []})
    if "siem-down" not in ctx.faults:
        for d in data["drafts"]:
            if str(d.get("siem_status", "")).startswith("export pending"):
                d["siem_status"] = export_to_siem(ctx, d) + " (after retry)"
                sent.append(f"rule pack {d['draft_id']} exported")
    pending_dir = ctx.work / "outbox" / "pending"
    paths = [] if "itsm-down" in ctx.faults or not pending_dir.exists() else sorted(pending_dir.glob("*.json"))
    for path in paths:
        ticket = read_json(path)
        ticket["status"] = "new"
        ticket["sent_after_retry_at"] = iso(ctx.as_of)
        write_json(ctx.path("outbox", "itsm", path.name), ticket)
        path.unlink()
        sent.append(f"ticket {ticket['ticket_id']} sent")
        for d in data["drafts"]:
            if d.get("ticket_id") == ticket["ticket_id"]:
                d["ticket_status"] = "sent (after retry)"
    write_json(ctx.path("drafts.json"), data)
    return sent
