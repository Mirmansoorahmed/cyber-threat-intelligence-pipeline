import pytest
import json

from cti import citations, gate, handoff, report
from cti.common import read_json

from conftest import draft_by


def objects(ctx):
    return {o["id"]: o for o in json.loads(ctx.path("stix", "bundle.json").read_text())["objects"]}


def scores(ctx):
    return {i["stix_id"]: {"score": i["score"]} for i in read_json(ctx.path("scored.json"))["items"]}


def test_citation_check_keeps_supported_and_drops_the_rest(first_run):
    ctx, _ = first_run
    objs = objects(ctx)
    vid = next(i for i, o in objs.items() if o.get("name") == "CVE-2026-111357")
    text = (f"CVE-2026-111357 scores 95 [{vid}]. "
            f"CVE-2026-111357 scores 61 [{vid}]. "
            f"CVE-2099-0001 is bad [{vid}]. "
            "No source here. "
            "Unknown id [vulnerability--00000000-0000-0000-0000-000000000000].")
    result = citations.check(text, objs, scores(ctx))
    assert result["kept"] == [f"CVE-2026-111357 scores 95 [{vid}]."]
    reasons = [d["reason"] for d in result["dropped"]]
    assert "'61' is not in the cited object" in reasons
    assert "'CVE-2099-0001' is not in the cited object" in reasons
    assert "no citation" in reasons
    assert any(r.startswith("cites unknown id") for r in reasons)


def test_report_without_llm_has_no_llm_section(first_run):
    ctx, _ = first_run
    text = (ctx.work / report.run(ctx)["markdown"]).read_text()
    assert "LLM" not in text.split("## Technical annex")[0]
    assert "**Status: OK**" in text


def test_replay_llm_passes_check_and_drops_two(first_run):
    ctx, _ = first_run
    ctx.llm = "replay"
    report.run(ctx)
    check = read_json(ctx.path("report", "llm_check.json"))
    assert check["used"] is True
    assert len(check["kept"]) == 3 and len(check["dropped"]) == 2


def test_unreachable_llm_falls_back_to_plain_report(first_run, monkeypatch):
    ctx, _ = first_run
    from cti import llm

    def broken(prompt):
        raise ConnectionError("Ollama not running")
    monkeypatch.setitem(llm.ADAPTERS, "ollama", broken)
    ctx.llm = "ollama"
    text = (ctx.work / report.run(ctx)["markdown"]).read_text()
    assert "LLM summary unavailable" in text
    assert "What matters to us this week" in text


def test_prompt_has_no_host_names(first_run):
    ctx, _ = first_run
    from cti import llm
    prompt = llm.build_prompt(read_json(ctx.path("mapped.json"))["items"])
    for host in ("vpn-gw-01", "sap-erp-01", "HLG-0001"):
        assert host not in prompt


def test_html_render(first_run):
    ctx, _ = first_run
    out = report.run(ctx, make_html=True)
    html = (ctx.work / out["html"]).read_text()
    assert "<table>" in html and "<h1>" in html


def test_handoff_pack_has_contract_files_and_verifies(first_run):
    ctx, _ = first_run
    d = draft_by(ctx, rule_name="lab_powershell_encoded_tight")
    gate.decide(ctx, d["draft_id"], "accept", "j.becker")
    folders = handoff.run(ctx)
    assert len(folders) == 1
    folder = ctx.work / folders[0]
    manifest = read_json(folder / "manifest.json")
    assert manifest["format"] == "cti-handoff/1"
    for name in ("rule.sigma.yml", "rule.kql", "rule.spl", "playbook.md", "ticket.json", "stix-bundle.json",
                 "fixtures/positive.jsonl", "fixtures/negative.jsonl"):
        assert name in manifest["files"]
    assert handoff.verify(folder)
    (folder / "rule.kql").write_text("tampered")
    assert not handoff.verify(folder)


def test_lagebild_pdf_renders_with_weasyprint(first_run):
    pytest.importorskip("weasyprint")
    ctx, _ = first_run
    result = report.run(ctx, make_pdf=True)
    pdf = ctx.work / result["pdf"]
    assert pdf.read_bytes()[:5] == b"%PDF-" and pdf.stat().st_size > 10_000


def test_pdf_problem_never_stops_the_markdown_report(first_run, monkeypatch):
    ctx, _ = first_run

    def broken(*a, **k):
        raise RuntimeError("PDF needs WeasyPrint")
    monkeypatch.setattr(report, "to_pdf", broken)
    result = report.run(ctx, make_pdf=True)
    assert "pdf" not in result and "WeasyPrint" in result["pdf_error"]
    assert (ctx.work / result["markdown"]).exists()
