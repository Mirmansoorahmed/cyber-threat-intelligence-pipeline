"""Optional adapters against MOCKED HTTP only. No test talks to a real tenant."""
import json
import urllib.parse

import pytest

from cti import gate, push
from cti.adapters import http, sentinel, servicenow, splunk
from cti.common import read_json

from conftest import draft_by

SN_ENV = {"CTI_SN_INSTANCE": "https://lab-instance.service-now.example", "CTI_SN_TOKEN": "sn-secret-token"}
AZ_ENV = {"CTI_AZURE_SUBSCRIPTION": "00000000-0000-0000-0000-000000000000", "CTI_AZURE_RESOURCE_GROUP": "rg-lab",
          "CTI_SENTINEL_WORKSPACE": "law-lab", "CTI_AZURE_TOKEN": "az-secret-token"}
SPLUNK_ENV = {"CTI_SPLUNK_URL": "https://splunk.lab.example:8089", "CTI_SPLUNK_TOKEN": "splunk-secret-token"}


class FakeHttp:
    """Records every request and answers from a list of (status, body)."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, method, url, headers, body=None, timeout=20, ca_file=None):
        self.calls.append({"method": method, "url": url, "headers": headers, "body": body})
        return self.answers.pop(0)


@pytest.fixture
def accepted(first_run):
    """Accept one lab rule, one SigmaHQ rule and one exposure, as a reviewer would."""
    ctx, _ = first_run
    for match in ({"rule_name": "lab_powershell_encoded_tight"}, {"rule_name": "proc_creation_win_certutil_download"},
                  {"kind": "exposure"}):
        gate.decide(ctx, draft_by(ctx, **match)["draft_id"], "accept", "j.becker", "test")
    return ctx


def fake(monkeypatch, answers):
    f = FakeHttp(answers)
    monkeypatch.setattr(http, "send", f)
    return f


def test_dry_run_sends_nothing_and_needs_no_credentials(accepted, monkeypatch):
    f = fake(monkeypatch, [])
    lines = push.run(accepted, live=False, env={})
    assert f.calls == []
    assert all("dry-run" in line for line in lines) and len(lines) == 3 + 2 + 2
    out = accepted.work / "adapters"
    assert len(list((out / "servicenow").glob("*.request.json"))) == 3
    assert len(list((out / "sentinel").glob("*.arm.json"))) == 2
    assert (out / "splunk" / "savedsearches.conf").read_text().count("disabled = 1") == 2


def test_dry_run_files_never_contain_a_token(accepted, monkeypatch):
    fake(monkeypatch, [])
    push.run(accepted, live=False, env={**SN_ENV, **AZ_ENV, **SPLUNK_ENV})
    for path in (accepted.work / "adapters").rglob("*"):
        if path.is_file():
            text = path.read_text()
            assert "secret-token" not in text and "Bearer" not in text


def test_live_without_env_fails_closed_before_any_request(accepted, monkeypatch):
    f = fake(monkeypatch, [])
    lines = push.run(accepted, live=True, env={})
    assert f.calls == []
    assert len(lines) == 3 and all("FAILED, nothing marked as sent" in line for line in lines)
    log = [json.loads(x) for x in (accepted.work / "adapters" / "push_log.jsonl").read_text().splitlines()]
    assert {r["status"] for r in log} == {"failed"}


def test_servicenow_creates_incident_with_correlation_id(accepted, monkeypatch):
    tickets = sorted((accepted.work / "outbox" / "itsm").glob("*.json"))
    answers = []
    for i, _ in enumerate(tickets):
        answers += [(200, {"result": []}), (201, {"result": {"sys_id": f"abc{i}", "number": f"INC00100{i}"}})]
    f = fake(monkeypatch, answers)
    lines = push.run(accepted, only=["servicenow"], live=True, env=SN_ENV)
    assert lines[0].endswith("created INC001000")
    lookup, create = f.calls[0], f.calls[1]
    assert lookup["method"] == "GET" and "correlation_id%3DHLG-CTI-" in lookup["url"]
    assert create["method"] == "POST" and create["url"].startswith(SN_ENV["CTI_SN_INSTANCE"] + "/api/now/table/incident?")
    assert create["headers"]["Authorization"] == "Bearer sn-secret-token"
    body = json.loads(create["body"])
    ticket = read_json(tickets[0])
    assert body["correlation_id"] == ticket["ticket_id"] and body["assignment_group"] == ticket["assignment_group"]


def test_servicenow_second_push_finds_existing_and_does_not_duplicate(accepted, monkeypatch):
    n = len(list((accepted.work / "outbox" / "itsm").glob("*.json")))
    f = fake(monkeypatch, [(200, {"result": [{"sys_id": "x", "number": "INC0009"}]})] * n)
    lines = push.run(accepted, only=["servicenow"], live=True, env=SN_ENV)
    assert all("exists INC0009" in line for line in lines)
    assert {c["method"] for c in f.calls} == {"GET"}


def test_servicenow_http_error_is_reported_not_hidden(accepted, monkeypatch):
    fake(monkeypatch, [(200, {"result": []}), (403, {"error": {"message": "ACL"}})])
    lines = push.run(accepted, only=["servicenow"], live=True, env=SN_ENV)
    assert lines == ["servicenow: FAILED, nothing marked as sent (ServiceNow create failed: HTTP 403)"]


def test_servicenow_ticket_keeps_sigmahq_authors(accepted):
    ticket = next(read_json(p) for p in (accepted.work / "outbox" / "itsm").glob("*.json")
                  if read_json(p)["short_description"].startswith("Suspicious Download Via Certutil"))
    body = servicenow.incident_body(ticket)
    assert "Florian Roth" in body["description"] and "Detection Rule License 1.1" in body["description"]


def test_sentinel_arm_template_is_disabled_and_well_formed(accepted, monkeypatch):
    fake(monkeypatch, [])
    push.run(accepted, only=["sentinel"], env={})
    for path in (accepted.work / "adapters" / "sentinel").glob("*.arm.json"):
        template = read_json(path)
        assert template["$schema"].endswith("deploymentTemplate.json#")
        (rule,) = template["resources"]
        assert rule["type"] == "Microsoft.SecurityInsights/alertRules" and rule["kind"] == "Scheduled"
        assert rule["apiVersion"] == sentinel.API_VERSION
        props = rule["properties"]
        assert props["enabled"] is False
        assert props["query"].startswith("DeviceProcessEvents")
        assert all("." not in t for t in props["techniques"])  # parent technique IDs only
        for key in ("displayName", "severity", "queryFrequency", "queryPeriod", "triggerOperator",
                    "triggerThreshold", "suppressionDuration", "suppressionEnabled"):
            assert key in props


def test_sentinel_live_put_is_disabled_and_idempotent(accepted, monkeypatch):
    f = fake(monkeypatch, [(201, {"properties": {"enabled": False}}), (201, {"properties": {"enabled": False}})])
    lines = push.run(accepted, only=["sentinel"], live=True, env=AZ_ENV)
    assert all("created" in line for line in lines)
    put = f.calls[0]
    assert put["method"] == "PUT" and put["url"].startswith("https://management.azure.com/subscriptions/0000")
    assert "/providers/Microsoft.SecurityInsights/alertRules/" in put["url"]
    assert put["url"].endswith(f"?api-version={sentinel.API_VERSION}")
    assert json.loads(put["body"])["properties"]["enabled"] is False
    assert sentinel.rule_id("D-1") == sentinel.rule_id("D-1") != sentinel.rule_id("D-2")


def test_sentinel_refuses_if_a_rule_would_be_enabled(accepted, monkeypatch):
    f = fake(monkeypatch, [])
    original = sentinel.rule_properties
    monkeypatch.setattr(sentinel, "rule_properties", lambda d, k: {**original(d, k), "enabled": True})
    lines = push.run(accepted, only=["sentinel"], live=True, env=AZ_ENV)
    assert f.calls == [] and "refused: Sentinel rule would be enabled" in lines[0]


def test_splunk_stanza_is_disabled_and_keeps_authors(accepted, monkeypatch):
    fake(monkeypatch, [])
    push.run(accepted, only=["splunk"], env={})
    conf = (accepted.work / "adapters" / "splunk" / "savedsearches.conf").read_text()
    stanzas = [s for s in conf.split("\n\n") if s.strip()]
    assert len(stanzas) == 2
    for s in stanzas:
        lines = s.splitlines()
        assert lines[0].startswith("[CTI - ") and lines[0].endswith(")]")
        assert "disabled = 1" in lines and "enableSched = 1" in lines
        assert all("\n" not in line for line in lines)
    assert "Florian Roth" in conf


def test_splunk_live_creates_disabled_search_and_skips_existing(accepted, monkeypatch):
    f = fake(monkeypatch, [(404, {}), (201, {}), (200, {})])
    lines = push.run(accepted, only=["splunk"], live=True, env=SPLUNK_ENV)
    assert "created" in lines[0] and "exists" in lines[1]
    post = f.calls[1]
    assert post["method"] == "POST" and "/servicesNS/nobody/search/saved/searches" in post["url"]
    form = urllib.parse.parse_qs(post["body"].decode())
    assert form["disabled"] == ["1"] and form["name"][0].startswith("CTI - ")
    assert post["headers"]["Authorization"] == "Bearer splunk-secret-token"


def test_http_refuses_plain_http():
    with pytest.raises(http.AdapterError, match="not https"):
        http.send("GET", "http://lab-instance.example/api", {})


def test_unreachable_host_becomes_adapter_error(monkeypatch):
    import urllib.error
    import urllib.request

    def boom(*a, **k):
        raise urllib.error.URLError("no route")
    monkeypatch.setattr(urllib.request, "urlopen", boom)
    with pytest.raises(http.AdapterError, match="could not reach"):
        http.send("GET", "https://lab-instance.example/api", {})


def test_splunk_search_name_strips_brackets():
    name = splunk.search_name({"title": "bad [title]\nx", "draft_id": "D-1"})
    assert "[" not in name and "]" not in name and "\n" not in name
