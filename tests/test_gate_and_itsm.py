import json

import pytest

from cti import gate, itsm
from cti.common import PipelineError, read_json

from conftest import draft_by


def tight(ctx):
    return draft_by(ctx, rule_name="lab_powershell_encoded_tight")["draft_id"]


def test_pipeline_cannot_approve(first_run):
    ctx, _ = first_run
    with pytest.raises(PipelineError, match="cannot approve"):
        gate.decide(ctx, tight(ctx), "accept", "pipeline")


def test_only_approver_or_deputy(first_run):
    ctx, _ = first_run
    with pytest.raises(PipelineError, match="not the approver"):
        gate.decide(ctx, tight(ctx), "accept", "m.mueller")


def test_blocked_draft_cannot_be_accepted(first_run):
    ctx, _ = first_run
    broad = draft_by(ctx, rule_name="lab_powershell_encoded_broad")
    assert broad["status"] == "blocked"
    with pytest.raises(PipelineError, match="blocked"):
        gate.decide(ctx, broad["draft_id"], "accept", "j.becker")


def test_accept_writes_ticket_and_rule_pack(first_run):
    ctx, _ = first_run
    d = gate.decide(ctx, tight(ctx), "accept", "j.becker")
    assert d["ticket_status"] == "sent"
    ticket = read_json(ctx.work / "outbox" / "itsm" / f"{d['ticket_id']}.json")
    assert ticket["approved_by"] == "j.becker" and ticket["type"] == "detection-rule"
    pack = ctx.work / d["rule_pack"]
    for name in ("rule.sigma.yml", "rule.kql", "rule.spl", "playbook.md"):
        assert (pack / name).exists()
    assert (ctx.work / "soc-detection-repo" / "rules" / d["draft_id"] / "rule.kql").exists()
    assert "deployed" not in d["siem_status"]


def test_deputy_can_decide_and_role_is_recorded(first_run):
    ctx, _ = first_run
    exposure = draft_by(ctx, kind="exposure")
    d = gate.decide(ctx, exposure["draft_id"], "accept", "s.yilmaz")
    assert d["role"] == "deputy"
    assert read_json(ctx.work / "outbox" / "itsm" / f"{d['ticket_id']}.json")["assignment_group"] == "Vulnerability Management"


def test_a_draft_is_decided_only_once(first_run):
    ctx, _ = first_run
    gate.decide(ctx, tight(ctx), "reject", "j.becker", "noise")
    with pytest.raises(PipelineError, match="already rejected"):
        gate.decide(ctx, tight(ctx), "accept", "s.yilmaz")


def test_drafts_expire_and_are_never_auto_accepted(first_run, make_ctx):
    ctx, _ = first_run
    later = make_ctx(hours=24 * 8)
    expired = gate.expire(later)
    assert tight(ctx) in expired
    statuses = {d["status"] for d in gate.load(later)["drafts"]}
    assert "accepted" not in statuses
    with pytest.raises(PipelineError, match="expired"):
        gate.decide(later, tight(ctx), "accept", "j.becker")


def test_expired_check_happens_at_decision_time(first_run, make_ctx):
    ctx, _ = first_run
    later = make_ctx(hours=24 * 8)  # nobody ran expire(); decide() must still refuse
    with pytest.raises(PipelineError, match="expired"):
        gate.decide(later, tight(ctx), "accept", "j.becker")


def test_decision_log_is_hash_chained(first_run):
    ctx, _ = first_run
    gate.decide(ctx, tight(ctx), "accept", "j.becker")
    gate.decide(ctx, draft_by(ctx, rule_name="lab_office_spawns_shell")["draft_id"], "tune", "s.yilmaz")
    assert gate.verify_log(ctx)
    log = ctx.path("decisions.jsonl")
    lines = log.read_text().splitlines()
    first = json.loads(lines[0])
    first["by"] = "someone.else"
    log.write_text("\n".join([json.dumps(first)] + lines[1:]) + "\n")
    assert not gate.verify_log(ctx)


def test_itsm_down_holds_ticket_then_retry_sends(first_run):
    ctx, _ = first_run
    ctx.faults = {"itsm-down"}
    d = gate.decide(ctx, tight(ctx), "accept", "j.becker")
    assert d["ticket_status"].startswith("pending")
    assert (ctx.work / "outbox" / "pending" / f"{d['ticket_id']}.json").exists()
    assert itsm.retry(ctx) == []  # still down: nothing sent
    ctx.faults = set()
    assert itsm.retry(ctx) == [f"ticket {d['ticket_id']} sent"]
    assert (ctx.work / "outbox" / "itsm" / f"{d['ticket_id']}.json").exists()


def test_siem_down_means_export_pending_never_deployed(first_run):
    ctx, _ = first_run
    ctx.faults = {"siem-down"}
    d = gate.decide(ctx, tight(ctx), "accept", "j.becker")
    assert d["siem_status"].startswith("export pending")
    assert not (ctx.work / "soc-detection-repo").exists()
    ctx.faults = set()
    itsm.retry(ctx)
    assert draft_by(ctx, draft_id=d["draft_id"])["siem_status"].endswith("(after retry)")
