"""Stage 6: the human approval gate.

Rules (all enforced here, in one place):
- only the approver or the deputy from config/approvers.yaml may decide
- the pipeline itself can never decide
- blocked drafts (failed compile or fixture) can never be accepted
- a draft past its expiry date becomes "expired"; nothing is ever auto-accepted
- every decision is appended to work/decisions.jsonl, each line chained to the
  previous one by a SHA-256 hash, so edits after the fact are visible

Accepting a draft hands it to itsm.py (ticket + rule pack).
"""
import hashlib
import json

from .common import ROOT, PipelineError, iso, load_yaml, parse_time, read_json, write_json
from . import itsm

ACTIONS = {"accept": "accepted", "reject": "rejected", "tune": "needs-tune"}


def people() -> dict:
    return load_yaml(ROOT / "config" / "approvers.yaml")


def load(ctx) -> dict:
    return read_json(ctx.path("drafts.json"), {"drafts": [], "skipped_stale": []})


def save(ctx, data):
    write_json(ctx.path("drafts.json"), data)


def append_decision(ctx, record: dict) -> dict:
    log = ctx.path("decisions.jsonl")
    previous = "0" * 64
    if log.exists():
        lines = [line for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
        if lines:
            previous = json.loads(lines[-1])["hash"]
    record = {**record, "prev_hash": previous}
    record["hash"] = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
    return record


def verify_log(ctx) -> bool:
    """True if no line in decisions.jsonl was changed or removed from the middle."""
    log = ctx.path("decisions.jsonl")
    if not log.exists():
        return True
    previous = "0" * 64
    for line in log.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        claimed = record.pop("hash")
        if record["prev_hash"] != previous:
            return False
        if hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest() != claimed:
            return False
        previous = claimed
    return True


def expire(ctx) -> list:
    """Mark drafts nobody reviewed in time as expired. Returns their ids."""
    data = load(ctx)
    expired = []
    for d in data["drafts"]:
        if d["status"] == "awaiting-review" and ctx.as_of > parse_time(d["expires_at"]):
            d["status"] = "expired"
            expired.append(d["draft_id"])
            append_decision(ctx, {"draft_id": d["draft_id"], "action": "expire", "by": "pipeline",
                                  "at": iso(ctx.as_of), "note": "no decision before expiry"})
    save(ctx, data)
    return expired


def decide(ctx, draft_id: str, action: str, by: str, note: str = "") -> dict:
    if action not in ACTIONS:
        raise PipelineError(f"unknown action {action}; use accept, reject or tune")
    who = people()
    if by == "pipeline":
        raise PipelineError("refused: the pipeline cannot approve its own drafts")
    if by not in (who["approver"], who["deputy"]):
        raise PipelineError(f"refused: {by} is not the approver ({who['approver']}) or deputy ({who['deputy']})")
    data = load(ctx)
    draft = next((d for d in data["drafts"] if d["draft_id"] == draft_id), None)
    if draft is None:
        raise PipelineError(f"no draft {draft_id}")
    if draft["status"] == "awaiting-review" and ctx.as_of > parse_time(draft["expires_at"]):
        expire(ctx)
        raise PipelineError(f"refused: {draft_id} expired on {draft['expires_at']}; run the pipeline again for a fresh draft")
    if draft["status"] == "blocked" and action == "accept":
        raise PipelineError(f"refused: {draft_id} is blocked ({draft['blocked_reason']})")
    if draft["status"] not in ("awaiting-review", "blocked"):
        raise PipelineError(f"refused: {draft_id} is already {draft['status']}")

    draft["status"] = ACTIONS[action]
    draft["decided_by"] = by
    draft["role"] = "approver" if by == who["approver"] else "deputy"
    draft["decided_at"] = iso(ctx.as_of)
    draft["note"] = note
    save(ctx, data)
    append_decision(ctx, {"draft_id": draft_id, "action": action, "by": by, "role": draft["role"],
                          "at": draft["decided_at"], "note": note})
    if action == "accept":
        draft.update(itsm.hand_over(ctx, draft))
        save(ctx, data)
    return draft
