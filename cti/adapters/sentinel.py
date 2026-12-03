"""Microsoft Sentinel: an accepted KQL rule as a scheduled analytics rule, DISABLED.

Always writes an ARM template (deploy it yourself with `az deployment group create`).
Live mode PUTs the same rule through the Azure REST API. It needs:
  CTI_AZURE_SUBSCRIPTION, CTI_AZURE_RESOURCE_GROUP, CTI_SENTINEL_WORKSPACE
  CTI_AZURE_TOKEN  a management-plane token, e.g. from
                   `az account get-access-token --resource https://management.azure.com`
                   for an identity with the "Microsoft Sentinel Contributor" role only
enabled is forced to false here and checked again just before sending.
"""
import json
import uuid

from . import http
from ..common import ROOT, read_json

API_VERSION = "2025-09-01"
SEVERITY = {"critical": "High", "high": "High", "medium": "Medium", "low": "Low", "informational": "Informational"}
TACTIC = {"initial-access": "InitialAccess", "execution": "Execution", "persistence": "Persistence",
          "privilege-escalation": "PrivilegeEscalation", "defense-evasion": "DefenseEvasion",
          "credential-access": "CredentialAccess", "discovery": "Discovery", "lateral-movement": "LateralMovement",
          "collection": "Collection", "command-and-control": "CommandAndControl",
          "exfiltration": "Exfiltration", "impact": "Impact"}


def rule_id(draft_id: str) -> str:
    """Same draft -> same Sentinel rule id, so a second push updates instead of duplicating."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"cti-pipeline/{draft_id}"))


def description(draft: dict) -> str:
    text = (f"CTI pipeline draft {draft['draft_id']}, accepted by {draft['decided_by']} ({draft['role']}). "
            f"Rule origin: {draft.get('origin', 'lab')}. Rule author(s): {draft.get('author') or 'unknown'}.")
    if draft.get("source_url"):
        text += f" Source: {draft['source_url']} (Detection Rule License 1.1)."
    return text + " Created disabled; the SOC enables it after one week of review."


def rule_properties(draft: dict, kql: str) -> dict:
    techniques_meta = read_json(ROOT / "data" / "attack" / "techniques.json", {})
    tactics = sorted({TACTIC[techniques_meta[t]["tactic"]] for t in draft["techniques"]
                      if t in techniques_meta and techniques_meta[t]["tactic"] in TACTIC})
    return {
        "displayName": f"CTI: {draft['title']}"[:256],
        "description": description(draft),
        "severity": SEVERITY.get(draft.get("level", "medium"), "Medium"),
        "enabled": False,
        "query": kql,
        "queryFrequency": "PT1H",
        "queryPeriod": "PT1H",
        "triggerOperator": "GreaterThan",
        "triggerThreshold": 0,
        "suppressionDuration": "PT5H",
        "suppressionEnabled": False,
        "tactics": tactics,
        "techniques": sorted({t.split(".")[0] for t in draft["techniques"]}),  # this API takes parent IDs
    }


def arm_template(draft: dict, kql: str) -> dict:
    return {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {"workspace": {"type": "string", "metadata": {"description": "Sentinel workspace name"}}},
        "resources": [{
            "type": "Microsoft.SecurityInsights/alertRules",
            "apiVersion": API_VERSION,
            "name": rule_id(draft["draft_id"]),
            "scope": "[concat('Microsoft.OperationalInsights/workspaces/', parameters('workspace'))]",
            "kind": "Scheduled",
            "properties": rule_properties(draft, kql),
        }],
    }


def push(draft: dict, kql: str, live: bool, env: dict) -> dict:
    template = arm_template(draft, kql)
    if not live:
        return {"status": "dry-run", "template": template}
    cfg = http.need_env(env, "CTI_AZURE_SUBSCRIPTION", "CTI_AZURE_RESOURCE_GROUP",
                        "CTI_SENTINEL_WORKSPACE", "CTI_AZURE_TOKEN")
    body = {"kind": "Scheduled", "properties": rule_properties(draft, kql)}
    if body["properties"]["enabled"] is not False:  # belt and braces: never create an enabled rule
        raise http.AdapterError("refused: Sentinel rule would be enabled")
    url = (f"https://management.azure.com/subscriptions/{cfg['CTI_AZURE_SUBSCRIPTION']}"
           f"/resourceGroups/{cfg['CTI_AZURE_RESOURCE_GROUP']}/providers/Microsoft.OperationalInsights"
           f"/workspaces/{cfg['CTI_SENTINEL_WORKSPACE']}/providers/Microsoft.SecurityInsights"
           f"/alertRules/{rule_id(draft['draft_id'])}?api-version={API_VERSION}")
    headers = {"Authorization": f"Bearer {cfg['CTI_AZURE_TOKEN']}", "Content-Type": "application/json"}
    status, answer = http.send("PUT", url, headers, json.dumps(body).encode())
    if status not in (200, 201):
        message = answer.get("error", {}).get("message", "") if isinstance(answer, dict) else ""
        raise http.AdapterError(f"Sentinel PUT failed: HTTP {status} {message}".strip())
    enabled = answer.get("properties", {}).get("enabled") if isinstance(answer, dict) else None
    return {"status": "created" if status == 201 else "updated", "ref": rule_id(draft["draft_id"]),
            "enabled": enabled, "template": template}
