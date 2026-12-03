"""ServiceNow Table API: one incident per CTI ticket from the outbox.

Live mode needs:
  CTI_SN_INSTANCE  e.g. https://<your-instance>.service-now.com
  CTI_SN_TOKEN     an OAuth bearer token for an integration user that may only
                   read and create incidents (scoped role, no admin)
The ticket id goes into correlation_id. Before creating, the adapter looks for an
incident with that correlation_id, so running `cti push` twice makes no duplicate.
"""
import json
import urllib.parse

from . import http

FIELDS = "sys_id,number"


def incident_body(ticket: dict) -> dict:
    exposure = ticket["type"] == "vulnerability-exposure"
    lines = [f"CTI pipeline ticket {ticket['ticket_id']} for draft {ticket['draft_id']}.",
             f"Approved by {ticket['approved_by']} ({ticket['approver_role']}) at {ticket['approved_at']}.",
             f"ATT&CK: {', '.join(ticket['techniques']) or 'unmapped'}",
             f"STIX references: {', '.join(ticket['stix_refs'])}"]
    if ticket.get("cves"):
        lines.append(f"CVEs: {', '.join(ticket['cves'])}")
    if ticket.get("assets"):
        lines.append(f"Assets: {', '.join(ticket['assets'])} (owner: {ticket.get('asset_owner') or 'see CMDB'})")
    if ticket.get("rule_pack"):
        lines.append(f"Rule pack: {ticket['rule_pack']} (ships disabled)")
    if ticket.get("rule_author"):
        lines.append(f"Rule author(s): {ticket['rule_author']}")
    if ticket.get("rule_source"):
        lines.append(f"Rule source: {ticket['rule_source']} (Detection Rule License 1.1)")
    if ticket.get("note"):
        lines.append(f"Reviewer note: {ticket['note']}")
    return {
        "short_description": ticket["short_description"][:160],
        "description": "\n".join(lines),
        "assignment_group": ticket["assignment_group"],
        "urgency": "1" if exposure and ticket.get("score", 0) >= 90 else "2",
        "impact": "2",
        "correlation_id": ticket["ticket_id"],
        "correlation_display": "CTI pipeline",
    }


def headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}", "Accept": "application/json", "Content-Type": "application/json"}


def find_existing(instance: str, token: str, ticket_id: str):
    query = urllib.parse.urlencode({"sysparm_query": f"correlation_id={ticket_id}",
                                    "sysparm_fields": FIELDS, "sysparm_limit": "1"})
    status, body = http.send("GET", f"{instance}/api/now/table/incident?{query}", headers(token))
    if status != 200:
        raise http.AdapterError(f"ServiceNow lookup failed: HTTP {status}")
    found = body.get("result") or []
    return found[0] if found else None


def create(instance: str, token: str, ticket: dict) -> dict:
    query = urllib.parse.urlencode({"sysparm_input_display_value": "true",
                                    "sysparm_exclude_reference_link": "true", "sysparm_fields": FIELDS})
    status, body = http.send("POST", f"{instance}/api/now/table/incident?{query}", headers(token),
                             json.dumps(incident_body(ticket)).encode())
    if status != 201:
        raise http.AdapterError(f"ServiceNow create failed: HTTP {status}")
    return body["result"]


def push(ticket: dict, live: bool, env: dict) -> dict:
    if not live:
        return {"status": "dry-run", "request": {
            "method": "POST", "url": "<CTI_SN_INSTANCE>/api/now/table/incident",
            "headers": http.redact(headers("x")), "body": incident_body(ticket)}}
    cfg = http.need_env(env, "CTI_SN_INSTANCE", "CTI_SN_TOKEN")
    instance = cfg["CTI_SN_INSTANCE"].rstrip("/")
    existing = find_existing(instance, cfg["CTI_SN_TOKEN"], ticket["ticket_id"])
    if existing:
        return {"status": "exists", "ref": existing.get("number"), "sys_id": existing.get("sys_id")}
    made = create(instance, cfg["CTI_SN_TOKEN"], ticket)
    return {"status": "created", "ref": made.get("number"), "sys_id": made.get("sys_id")}
