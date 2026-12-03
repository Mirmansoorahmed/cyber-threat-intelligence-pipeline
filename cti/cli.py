"""Command line: `cti demo`, `cti run`, `cti review ...`, `cti itsm-retry`, `cti handoff`.

Examples
  cti demo                                   # full offline demo, about a minute
  cti run                                    # one pipeline run on the offline fixtures
  cti run --live                             # fetch public feeds that support it
  cti run --feed-down threatfox --fault itsm-down
  cti review list
  cti review accept D-1234abcd --by j.becker
  cti push                                   # dry run: ServiceNow request, Sentinel ARM, Splunk conf
  cti push --only servicenow --live          # really send (needs CTI_SN_* environment variables)
"""
import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import gate, handoff, itsm, pipeline, push
from .common import Context, PipelineError, parse_time, read_json, settings

FAULTS = ["scorer", "cmdb-missing", "itsm-down", "siem-down"]


def make_context(args) -> Context:
    if args.as_of:
        as_of = parse_time(args.as_of)
    elif getattr(args, "live", False):
        as_of = datetime.now(timezone.utc)
    else:
        as_of = parse_time(settings()["demo_as_of"])
    return Context(work=Path(args.work).resolve(), as_of=as_of, live=getattr(args, "live", False),
                   feeds_down=set(getattr(args, "feed_down", None) or []), faults=set(args.fault or []),
                   llm=getattr(args, "llm", "off"))


def print_run(summary):
    for h in summary["health"].values():
        print(f"  feed {h['source']:<10} {h['status']:<8} age {h['age_hours']} h  {h['note']}")
    n = summary["normalize"]
    print(f"  STIX objects: {n['objects']}, quarantined: {n['quarantined']}")
    print(f"  scoring: {summary['scoring']}")
    d = summary["drafts"]
    print(f"  new drafts: {len(d['new'])}" + (f"; no draft for {len(d['skipped_stale'])} item(s) from stale sources" if d["skipped_stale"] else "")
          + (f"; {d['note']}" if d.get("note") else ""))
    if summary["expired"]:
        print(f"  expired drafts: {', '.join(summary['expired'])}")
    r = summary["report"]
    print(f"  Lagebild: {r['markdown']}  ({'DEGRADED' if r['degraded'] else 'OK'})")
    if r.get("pdf"):
        print(f"  Lagebild PDF: {r['pdf']}")
    if r.get("pdf_error"):
        print(f"  Lagebild PDF skipped: {r['pdf_error']}")


def cmd_run(args):
    print_run(pipeline.run(make_context(args), make_html=args.html, make_pdf=args.pdf))


def cmd_review(args):
    ctx = make_context(args)
    if args.action == "list":
        for d in gate.load(ctx)["drafts"]:
            print(f"{d['draft_id']}  {d['status']:<15} {d['kind']:<9} {d['title']}"
                  + (f"  [{d['blocked_reason']}]" if d["blocked_reason"] else ""))
        return
    if not args.draft_id or not args.by:
        sys.exit("review accept/reject/tune needs DRAFT_ID and --by NAME")
    try:
        d = gate.decide(ctx, args.draft_id, args.action, args.by, args.note or "")
    except PipelineError as error:
        sys.exit(str(error))
    print(f"{d['draft_id']} -> {d['status']} by {d['decided_by']} ({d['role']})")
    if d["status"] == "accepted":
        print(f"  ticket {d['ticket_id']}: {d['ticket_status']}" + (f"; SIEM: {d['siem_status']}" if d.get("siem_status") else ""))


def cmd_retry(args):
    sent = itsm.retry(make_context(args))
    print("sent after retry: " + (", ".join(sent) if sent else "nothing waiting"))


def cmd_handoff(args):
    for folder in handoff.run(make_context(args)):
        print(f"handoff pack: {folder}")


def cmd_push(args):
    for line in push.run(make_context(args), only=args.only, live=args.live):
        print("  " + line)


def cmd_demo(args):
    from . import demo
    demo.main(Path(args.work).resolve(), llm_replay=not args.no_llm_check)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="cti", description="Cyber Threat Intelligence Pipeline (lab)")
    parser.add_argument("--work", default="work", help="folder for all outputs (default: ./work)")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("--as-of", help="pretend the time is this ISO timestamp (default: fixture time)")
        p.add_argument("--fault", action="append", choices=FAULTS, help="simulate a failure (repeatable)")

    p = sub.add_parser("run", help="one pipeline run")
    common(p)
    p.add_argument("--live", action="store_true", help="fetch public feeds that support it")
    p.add_argument("--feed-down", action="append", help="simulate an outage of this source (repeatable)")
    p.add_argument("--llm", choices=["off", "ollama", "replay"], default="off", help="optional summary (default off)")
    p.add_argument("--html", action="store_true", help="also write the Lagebild as HTML")
    p.add_argument("--pdf", action="store_true", help="also render the Lagebild as PDF (needs the [pdf] extra)")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("review", help="human gate: list, accept, reject, tune")
    common(p)
    p.add_argument("action", choices=["list", "accept", "reject", "tune"])
    p.add_argument("draft_id", nargs="?")
    p.add_argument("--by", help="your user name (approver or deputy)")
    p.add_argument("--note")
    p.set_defaults(func=cmd_review)

    p = sub.add_parser("itsm-retry", help="send tickets / rule packs that waited while ITSM or SIEM was down")
    common(p)
    p.set_defaults(func=cmd_retry)

    p = sub.add_parser("handoff", help="write SOC Bench handoff packs for accepted rules")
    common(p)
    p.set_defaults(func=cmd_handoff)

    p = sub.add_parser("push", help="optional adapters: ServiceNow, Sentinel, Splunk (dry run unless --live)")
    common(p)
    p.add_argument("--only", action="append", choices=list(push.ADAPTERS), help="only this adapter (repeatable)")
    p.add_argument("--live", action="store_true", help="really send; tokens come from environment variables")
    p.set_defaults(func=cmd_push)

    p = sub.add_parser("demo", help="the full offline demo, end to end")
    p.add_argument("--no-llm-check", action="store_true", help="skip the citation-check drill")
    p.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
