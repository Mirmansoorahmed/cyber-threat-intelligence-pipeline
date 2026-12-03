"""`cti push`: hand accepted work to ServiceNow, Sentinel and Splunk.

Optional and never automatic. Default is a dry run that writes, per adapter:
  work/adapters/servicenow/<ticket_id>.request.json   (token removed)
  work/adapters/sentinel/<draft_id>.arm.json          (ARM template, enabled=false)
  work/adapters/splunk/savedsearches.conf             (all stanzas, disabled = 1)
--live sends for real, using tokens from environment variables (see each adapter).
Every result is appended to work/adapters/push_log.jsonl.

Fail-closed: if one adapter fails, its items are reported as failed and nothing
is marked as sent; the other adapters still run. The outbox stays the record.
"""
import json
import os

from .adapters import http, sentinel, servicenow, splunk
from .common import iso, read_json, settings, write_json, write_text

ADAPTERS = ("servicenow", "sentinel", "splunk")


def accepted_rules(ctx) -> list:
    drafts = read_json(ctx.path("drafts.json"), {"drafts": []})["drafts"]
    out = []
    for d in drafts:
        pack = ctx.work / "rulepacks" / d["draft_id"]
        if d["status"] == "accepted" and d["kind"] != "exposure" and pack.exists():
            out.append((d, pack))
    return out


def log(ctx, record: dict):
    path = ctx.path("adapters", "push_log.jsonl")
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps({**record, "at": iso(ctx.as_of)}) + "\n")


def push_servicenow(ctx, live, env) -> list:
    lines = []
    for path in sorted((ctx.work / "outbox" / "itsm").glob("*.json")):
        ticket = read_json(path)
        result = servicenow.push(ticket, live, env)
        if result["status"] == "dry-run":
            write_json(ctx.path("adapters", "servicenow", f"{ticket['ticket_id']}.request.json"), result["request"])
        lines.append(f"servicenow {ticket['ticket_id']}: {result['status']}"
                     + (f" {result['ref']}" if result.get("ref") else ""))
        log(ctx, {"adapter": "servicenow", "item": ticket["ticket_id"], "status": result["status"],
                  "ref": result.get("ref")})
    return lines


def push_sentinel(ctx, live, env) -> list:
    lines = []
    for draft, pack in accepted_rules(ctx):
        kql = (pack / "rule.kql").read_text(encoding="utf-8").strip()
        result = sentinel.push(draft, kql, live, env)
        write_json(ctx.path("adapters", "sentinel", f"{draft['draft_id']}.arm.json"), result["template"])
        lines.append(f"sentinel {draft['draft_id']}: {result['status']} (enabled=false)")
        log(ctx, {"adapter": "sentinel", "item": draft["draft_id"], "status": result["status"],
                  "ref": result.get("ref")})
    return lines


def push_splunk(ctx, live, env) -> list:
    lines, stanzas = [], []
    prefix = (settings().get("adapters") or {}).get("splunk_search_prefix", "")
    for draft, pack in accepted_rules(ctx):
        spl = (pack / "rule.spl").read_text(encoding="utf-8").strip()
        result = splunk.push(draft, spl, live, env, prefix)
        stanzas.append(result["stanza"])
        lines.append(f"splunk {draft['draft_id']}: {result['status']} (disabled = 1)")
        log(ctx, {"adapter": "splunk", "item": draft["draft_id"], "status": result["status"],
                  "ref": result.get("ref")})
    if stanzas:
        write_text(ctx.path("adapters", "splunk", "savedsearches.conf"), "\n".join(stanzas))
    return lines


def run(ctx, only=None, live=False, env=None) -> list:
    env = os.environ if env is None else env
    steps = {"servicenow": push_servicenow, "sentinel": push_sentinel, "splunk": push_splunk}
    lines = []
    for name in only or ADAPTERS:
        try:
            lines += steps[name](ctx, live, env) or [f"{name}: nothing accepted to push"]
        except http.AdapterError as error:
            lines.append(f"{name}: FAILED, nothing marked as sent ({error})")
            log(ctx, {"adapter": name, "item": None, "status": "failed", "error": str(error)})
    return lines
