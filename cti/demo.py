"""`cti demo`: the whole story offline, in the order of the 15-minute demo.

All decisions below are scripted so the demo is repeatable. In real use a person
runs `cti review accept|reject|tune`. Outputs go to <work>/demo/ (wiped first).
"""
import os
import shutil
from datetime import timedelta

from . import gate, handoff, itsm, pipeline, push, report
from .common import Context, PipelineError, parse_time, read_json, settings
from .cli import print_run


def say(title):
    print("\n" + "=" * 72 + f"\n{title}\n" + "=" * 72)


def find(ctx, kind=None, rule=None, text=None):
    for d in gate.load(ctx)["drafts"]:
        if (kind is None or d["kind"] == kind) and (rule is None or d["rule_name"] == rule) \
                and (text is None or text in d["title"]):
            return d["draft_id"]
    raise PipelineError(f"demo could not find draft kind={kind} rule={rule} text={text}")


def attempt(ctx, draft_id, action, by, note=""):
    try:
        d = gate.decide(ctx, draft_id, action, by, note)
        line = f"  {by:<10} {action:<6} {draft_id} -> {d['status']}"
        if d["status"] == "accepted":
            line += f"; ticket {d['ticket_id']} {d['ticket_status']}"
            if d.get("siem_status"):
                line += f"; SIEM {d['siem_status']}"
        print(line)
    except PipelineError as error:
        print(f"  {by:<10} {action:<6} {draft_id} -> {error}")


def main(work_root, llm_replay=True):
    work = work_root / "demo"
    if work.exists():
        shutil.rmtree(work)
    snapshots = work / "snapshots"
    t0 = parse_time(settings()["demo_as_of"])
    ctx = Context(work=work, as_of=t0)

    say("ACT 1  Thu 3 Dec 2026, 12:00 Berlin: weekly run on offline fixtures")
    print_run(pipeline.run(ctx))
    scored = read_json(ctx.path("mapped.json"))
    print("\n  Top of the relevance list (reason per point):")
    for i in [x for x in scored["items"] if x["in_scope"]][:3]:
        print(f"   {i['score']:>3}  {i['title']}")
        for r in i["reasons"]:
            if r["points"]:
                print(f"         +{r['points']:<3} {r['why']}")
    out = next(x for x in scored["items"] if not x["in_scope"])
    print(f"\n  Kept but not in scope: {out['score']}  {out['title']} ({out['reasons'][0]['why']})")
    print("\n  Quarantine:")
    for q in read_json(ctx.path("quarantine.json")):
        print(f"   {q['source']}: {q['value']} -> {q['reason']}")

    say("ACT 2  Human gate: only approver j.becker or deputy s.yilmaz may decide")
    for d in gate.load(ctx)["drafts"]:
        print(f"  {d['draft_id']}  {d['status']:<15} {d['kind']:<9} {d['title']}")
    tight = find(ctx, rule="lab_powershell_encoded_tight")
    broad = find(ctx, rule="lab_powershell_encoded_broad")
    print()
    attempt(ctx, tight, "accept", "pipeline")
    attempt(ctx, tight, "accept", "m.mueller")
    attempt(ctx, broad, "accept", "j.becker")
    attempt(ctx, tight, "accept", "j.becker", "tight parent-child pair; ship disabled for one week")
    attempt(ctx, find(ctx, rule="watchlist_ip"), "accept", "j.becker", "two C2 IPs from LabLoader")
    attempt(ctx, find(ctx, rule="proc_creation_win_certutil_download"), "accept", "j.becker",
            "SigmaHQ community rule, authors kept (DRL 1.1)")
    attempt(ctx, find(ctx, kind="exposure", text="Connect Secure"), "accept", "s.yilmaz", "VPN gateway, internet-facing")
    attempt(ctx, find(ctx, rule="lab_office_spawns_shell"), "reject", "j.becker", "already covered by an existing SOC rule")

    say("ACT 3  ITSM outbox, rule pack, SOC Bench handoff")
    for path in sorted((work / "outbox" / "itsm").glob("*.json")):
        t = read_json(path)
        print(f"  {t['ticket_id']}  {t['type']:<22} -> {t['assignment_group']}: {t['short_description']}")
    print("\n  KQL for Sentinel (rule pack " + tight + "):")
    print("   " + (work / "rulepacks" / tight / "rule.kql").read_text().strip().replace("\n", "\n   "))
    print("  SPL for the Splunk lab:")
    print("   " + (work / "rulepacks" / tight / "rule.spl").read_text().strip())
    for folder in handoff.run(ctx):
        print(f"  handoff pack {folder}: manifest verified = {handoff.verify(work / folder)}")
    print("\n  Optional adapters, dry run (nothing is sent; no credentials needed):")
    for line in push.run(ctx, live=False, env={}):
        print("   " + line)
    certutil = find(ctx, rule="proc_creation_win_certutil_download")
    arm = read_json(work / "adapters" / "sentinel" / f"{certutil}.arm.json")["resources"][0]
    print(f"  Sentinel ARM ({certutil}): kind={arm['kind']}, enabled={arm['properties']['enabled']}, "
          f"severity={arm['properties']['severity']}, tactics={arm['properties']['tactics']}")
    print("   description: " + arm["properties"]["description"][:150] + "...")
    conf = (work / "adapters" / "splunk" / "savedsearches.conf").read_text(encoding="utf-8")
    stanza = next(s for s in conf.split("\n\n") if certutil in s.splitlines()[0])
    print("  Splunk stanza:\n   " + "\n   ".join(line[:110] for line in stanza.splitlines()[:4]))
    print("  live mode with no credentials fails closed:")
    for line in push.run(ctx, only=["servicenow"], live=True, env={}):
        print("   " + line)

    say("ACT 4  Weekly Lagebild" + (" + LLM citation-check drill (replay text, no model)" if llm_replay else ""))
    if llm_replay:
        ctx.llm = "replay"
    r = report.run(ctx, make_html=True, make_pdf=True)
    ctx.llm = "off"
    text = (work / r["markdown"]).read_text(encoding="utf-8")
    snapshots.mkdir(parents=True, exist_ok=True)
    shutil.copy(work / r["markdown"], snapshots / "act4-lagebild.md")
    shutil.copy(work / r["html"], snapshots / "act4-lagebild.html")
    if r.get("pdf"):
        shutil.copy(work / r["pdf"], snapshots / "act4-lagebild.pdf")
        print(f"  PDF rendered with WeasyPrint: {r['pdf']}")
    else:
        print(f"  PDF skipped: {r['pdf_error']}")
    for line in text.splitlines()[:16]:
        print("  | " + line)
    if llm_replay:
        check = read_json(ctx.path("report", "llm_check.json"))
        print(f"\n  citation check: kept {len(check['kept'])}, dropped {len(check['dropped'])}, used in report = {check['used']}")
        for x in check["dropped"]:
            print(f"   dropped: \"{x['sentence'][:70]}\" ({x['reason'][:60]})")

    say("ACT 5  Sat 5 Dec: ThreatFox down, ITSM down, SIEM side down")
    ctx = Context(work=work, as_of=t0 + timedelta(days=2), feeds_down={"threatfox"}, faults={"itsm-down", "siem-down"})
    summary = pipeline.run(ctx)
    print_run(summary)
    drafts = {d["draft_id"]: d for d in gate.load(ctx)["drafts"]}
    for draft_id in summary["drafts"]["new"]:
        print(f"  new draft {draft_id}: {drafts[draft_id]['title']} (built from fresh sources only)")
    attempt(ctx, find(ctx, kind="exposure", text="NetWeaver"), "accept", "s.yilmaz", "SAP Basis to patch")
    attempt(ctx, summary["drafts"]["new"][0], "accept", "j.becker", "delivery domain from the MISP event")
    ctx.faults = set()
    print("  ITSM and SIEM are back -> cti itsm-retry")
    print("  sent after retry: " + ", ".join(itsm.retry(ctx)))
    shutil.copy(work / pipeline.report.run(ctx)["markdown"], snapshots / "act5-lagebild-degraded.md")

    say("ACT 6  Sat 5 Dec: CMDB export missing -> fail-closed")
    ctx = Context(work=work, as_of=t0 + timedelta(days=2), faults={"cmdb-missing"})
    print_run(pipeline.run(ctx))

    say("ACT 7  Fri 11 Dec: drafts nobody reviewed expire, never auto-accepted")
    ctx = Context(work=work, as_of=t0 + timedelta(days=8))
    print_run(pipeline.run(ctx))
    attempt(ctx, find(ctx, kind="exposure", text="vCenter"), "accept", "j.becker")
    print(f"  decision log hash chain intact: {gate.verify_log(ctx)}")
    print(f"\nAll outputs: {os.path.relpath(work)}")
