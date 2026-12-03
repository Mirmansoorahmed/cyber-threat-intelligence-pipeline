"""Splunk: an accepted SPL rule as a savedsearches.conf stanza, DISABLED.

Always writes the stanza (copy it into an app's local/savedsearches.conf).
Live mode creates the saved search through the Splunk REST API. It needs:
  CTI_SPLUNK_URL    management URL, e.g. https://splunk.lab.example:8089
  CTI_SPLUNK_TOKEN  a Splunk authentication token for a role that may only write
                    saved searches in one app
  CTI_SPLUNK_APP    optional, default "search"
  CTI_SPLUNK_CA     optional CA bundle file for a lab certificate
If a saved search with the same name exists, it is left alone (no overwrite).
"""
import re
import urllib.parse

from . import http

SEVERITY = {"critical": "5", "high": "4", "medium": "3", "low": "2", "informational": "1"}


def search_name(draft: dict) -> str:
    title = re.sub(r"[\[\]\r\n]", " ", draft["title"]).strip()
    return f"CTI - {title} ({draft['draft_id']})"


def settings_for(draft: dict, spl: str, prefix: str = "") -> dict:
    """Saved search settings, as REST parameter names. disabled is always 1."""
    author = draft.get("author") or "unknown"
    source = f" Source: {draft['source_url']} (Detection Rule License 1.1)." if draft.get("source_url") else ""
    return {
        "search": " ".join(f"{prefix} {spl}".split()),
        "description": (f"CTI pipeline draft {draft['draft_id']}, accepted by {draft['decided_by']}. "
                        f"Rule author(s): {author}.{source} Created disabled."),
        "disabled": "1",
        "is_scheduled": "1",
        "cron_schedule": "0 * * * *",
        "dispatch.earliest_time": "-60m@m",
        "dispatch.latest_time": "now",
        "alert_type": "number of events",
        "alert_comparator": "greater than",
        "alert_threshold": "0",
        "alert.severity": SEVERITY.get(draft.get("level", "medium"), "3"),
        "alert.track": "1",
    }


CONF_NAMES = {"is_scheduled": "enableSched", "alert_type": "counttype",
              "alert_comparator": "relation", "alert_threshold": "quantity"}


def stanza(draft: dict, spl: str, prefix: str = "") -> str:
    lines = [f"[{search_name(draft)}]"]
    for key, value in settings_for(draft, spl, prefix).items():
        lines.append(f"{CONF_NAMES.get(key, key)} = {value}")
    return "\n".join(lines) + "\n"


def push(draft: dict, spl: str, live: bool, env: dict, prefix: str = "") -> dict:
    text = stanza(draft, spl, prefix)
    if not live:
        return {"status": "dry-run", "stanza": text}
    cfg = http.need_env(env, "CTI_SPLUNK_URL", "CTI_SPLUNK_TOKEN")
    base = cfg["CTI_SPLUNK_URL"].rstrip("/")
    app = env.get("CTI_SPLUNK_APP") or "search"
    ca = env.get("CTI_SPLUNK_CA") or None
    headers = {"Authorization": f"Bearer {cfg['CTI_SPLUNK_TOKEN']}"}
    name = search_name(draft)
    root = f"{base}/servicesNS/nobody/{urllib.parse.quote(app)}/saved/searches"
    status, _ = http.send("GET", f"{root}/{urllib.parse.quote(name, safe='')}?output_mode=json", headers, ca_file=ca)
    if status == 200:
        return {"status": "exists", "ref": name, "stanza": text}
    if status != 404:
        raise http.AdapterError(f"Splunk lookup failed: HTTP {status}")
    fields = settings_for(draft, spl, prefix)
    if fields["disabled"] != "1":  # never create an enabled search
        raise http.AdapterError("refused: Splunk saved search would be enabled")
    form = urllib.parse.urlencode({"name": name, **fields}).encode()
    status, _ = http.send("POST", f"{root}?output_mode=json",
                          {**headers, "Content-Type": "application/x-www-form-urlencoded"}, form, ca_file=ca)
    if status != 201:
        raise http.AdapterError(f"Splunk create failed: HTTP {status}")
    return {"status": "created", "ref": name, "stanza": text}
