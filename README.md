# Cyber Threat Intelligence Pipeline

Public threat feeds in; reviewed detections, tickets and a weekly Lagebild out. Built for an existing SOC, not as a new platform.
Lab project for the fictional client **Havelbogen Logistik GmbH**. All client data is fictional.

**Problem.** A mid-size company gets advisories and feeds every week. Nobody can say which ones concern *its* systems, and nothing turns into a detection or a ticket on a schedule.

**What it does.** It collects CISA KEV, abuse.ch ThreatFox, a MISP feed and CERT-Bund advisories, converts them to STIX 2.1, and quarantines bad items. It scores each item against the CMDB, with a reason for every point, and maps it to MITRE ATT&CK. It then drafts Sigma rules, compiles them to KQL (Sentinel) and SPL (Splunk lab) and tests them on log fixtures. A named human accepts or rejects each draft. An accept writes an ITSM ticket and a rule pack. Optional adapters hand them to ServiceNow, Microsoft Sentinel and Splunk, always as disabled rules; they are dry-run tested against mocked APIs only. Every week it writes a Lagebild in Markdown, HTML and PDF. When a feed, the scorer, the CMDB, the ITSM or the SIEM fails, the pipeline degrades and says so; it never invents data or enables a rule.

**Run it in 3 steps** (Python 3.10+, no network needed)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"     # add ,pdf for the Lagebild PDF: pip install -e ".[test,pdf]"
cti demo            # or: make demo
```

**Result.** `cti demo` runs seven acts on offline fixtures in a few seconds, with no credentials. The full output from one run is in [`examples/demo-output.txt`](examples/demo-output.txt).
- **Act 1:** 16 STIX objects are built and 3 feed items are quarantined: one malformed IP, our own private IP and our own mail domain. The internet-facing VPN gateway CVE ranks first with score 95, and its five reasons are printed. A macOS indicator is kept but marked "not in scope".
- **Act 2:** 12 drafts: 5 exposure drafts (one per affected asset), 5 Sigma rules (3 lab-made, 2 from SigmaHQ) and 2 watchlists. The broad encoded-PowerShell rule is **blocked**, because its negative fixture (a software-deployment agent) fired. The gate refuses the pipeline itself and an unknown user. The approver accepts the tight Office→PowerShell rule, the IP watchlist and the SigmaHQ certutil rule, and the deputy accepts the VPN exposure ticket.
- **Act 3:** tickets in the ITSM outbox, the compiled KQL and SPL, and SOC Bench handoff packs whose manifest hashes verify. Then the adapters in **dry-run** mode: a ServiceNow incident request (token removed), a Sentinel analytics-rule ARM template with `enabled: false` and a Splunk `savedsearches.conf` stanza with `disabled = 1`. Samples: [`examples/adapters-dry-run/`](examples/adapters-dry-run/). Live mode with no credentials fails closed before sending anything.
- **Act 4:** the Lagebild in [Markdown](examples/lagebild-2026-W49.md), HTML and [PDF](examples/lagebild-2026-W49.pdf) (rendered with WeasyPrint; skipped with a note if WeasyPrint is not installed). A citation-check drill on fixed replay text (no model) drops 2 of 5 sentences: one has no source, one states a score that is not in the cited object.
- **Acts 5–7:** ThreatFox down, so its cached copy goes STALE and gives no new drafts. With ITSM and the SIEM side down, the ticket waits in the outbox and the rule pack is "export pending"; both go out on retry. A missing CMDB means no drafts at all (fail-closed). After 8 days, unreviewed drafts expire and an expired draft can't be accepted. See the [degraded Lagebild](examples/lagebild-2026-W49-degraded.md).

Tests: `python3 -m pytest -q` runs 85 tests (85 passed on Python 3.10 and 3.13 with the `pdf` extra; without it, the PDF test is skipped). They cover the Sigma compile step, the log fixtures, each row of the failure table, KEV grouping, the SigmaHQ import and the adapters against mocked HTTP.

**Case-study report (PDF):** [`docs/report.pdf`](docs/report.pdf): the problem, the design, the results of the tests and the demo, and the limits.

![Architecture](docs/architecture-simple.png)

Diagram source: [`docs/architecture.html`](docs/architecture.html). Design and review agenda: [`docs/DESIGN.md`](docs/DESIGN.md). Demo script (EN + DE): [`docs/demo-script.md`](docs/demo-script.md).

---

## How it plugs into an existing enterprise

| Existing system | What the pipeline does with it |
|---|---|
| SIEM: Microsoft Sentinel (production), Splunk (lab) | Writes accepted rule packs (Sigma, KQL, SPL, playbook) into the SOC's detection repo folder. `cti push` can also write a Sentinel analytics-rule ARM template and a Splunk saved search, and with `--live` create them through the Azure and Splunk REST APIs. **Always disabled; it never enables a rule.** |
| ITSM: ServiceNow | Writes one JSON ticket per accept into an outbox (the record). `cti push` can create the incident through the ServiceNow Table API, with the ticket id as `correlation_id` so a second push makes no duplicate. |
| CMDB | Reads a CSV export. If the export is older than 30 days, the score confidence drops to "low"; if it is missing, nothing is drafted. |
| SOC team | Owns the gate: `cti review accept / reject / tune`, as approver or deputy only. |
| ISMS (ISO 27001 A.5.7, NIS2 Art. 21) | The weekly Lagebild and the hash-chained decision log are the evidence trail. |

## Commands

```bash
cti run                                  # one run on offline fixtures (fixed demo time)
cti run --live                           # live CISA KEV; ThreatFox if ABUSECH_AUTH_KEY is set
cti run --feed-down threatfox --fault itsm-down --as-of 2026-12-05T12:00:00+01:00
cti run --llm ollama                     # optional summary from a local model; off by default
cti review list
cti review accept D-5b3c5e5d --by j.becker --note "ship disabled for one week"
cti itsm-retry                           # send tickets / rule packs that waited
cti handoff                              # SOC Bench packs for accepted rules
cti run --pdf                            # also render the Lagebild PDF (needs the pdf extra)
cti push                                 # dry run of all adapters: writes work/adapters/, sends nothing
cti push --only servicenow --live        # really send; see "Adapters" below
```

Every output is a file in `work/`: `raw/`, `stix/bundle.json`, `quarantine.json`, `scored.json`, `drafts.json`, `rules/`, `rulepacks/`, `outbox/`, `decisions.jsonl`, `handoff/`, `report/`.

## Adapters (optional, off by default)

The pipeline never calls an adapter by itself. `cti push` runs them; without `--live` it is a dry run. With `--live`, each adapter reads its settings and token from environment variables only, refuses plain `http://`, and stops before sending anything if a variable is missing. Tokens are never written to disk.

| Adapter | Live mode needs | What it sends | Safety |
|---|---|---|---|
| ServiceNow (`cti/adapters/servicenow.py`) | `CTI_SN_INSTANCE`, `CTI_SN_TOKEN` (OAuth bearer, scoped integration user) | `POST /api/now/table/incident`, after a `GET` by `correlation_id` | No duplicate incidents |
| Microsoft Sentinel (`cti/adapters/sentinel.py`) | `CTI_AZURE_SUBSCRIPTION`, `CTI_AZURE_RESOURCE_GROUP`, `CTI_SENTINEL_WORKSPACE`, `CTI_AZURE_TOKEN` | `PUT .../Microsoft.SecurityInsights/alertRules/{id}?api-version=2025-09-01` (scheduled rule) | `enabled: false`, checked again before sending; stable rule id per draft |
| Splunk (`cti/adapters/splunk.py`) | `CTI_SPLUNK_URL`, `CTI_SPLUNK_TOKEN`, optional `CTI_SPLUNK_APP`, `CTI_SPLUNK_CA` | `POST /servicesNS/nobody/<app>/saved/searches` | `disabled = 1`; an existing search is never overwritten |

**Tested against mocked HTTP only** (`tests/test_adapters.py`). None of the adapters has been run against a real ServiceNow instance, Azure tenant or Splunk server.

## Code map (one small module per stage)

| Stage | File | Reads → writes |
|---|---|---|
| 1 Collect | `cti/ingest.py` | fixtures or live feeds → `raw/`, `feed_health.json` |
| 2 Normalize | `cti/normalize.py` | `raw/` → `stix/bundle.json`, `quarantine.json` |
| 3 Relevance | `cti/relevance.py` | bundle + `data/cmdb/` → `scored.json` |
| 4 ATT&CK | `cti/attack.py` | `scored.json` → `mapped.json` |
| 5 Detections | `cti/detections.py`, `cti/sigma_check.py` | `mapped.json` + `rules/library/` + `rules/sigmahq/` → `drafts.json`, `rules/` |
| 6 Human gate | `cti/gate.py` | `drafts.json` → `decisions.jsonl` |
| 7 ITSM + rule pack | `cti/itsm.py` | accepted draft → `outbox/`, `rulepacks/`, `soc-detection-repo/` |
| 8 Lagebild | `cti/report.py`, `cti/citations.py`, `cti/llm.py` | everything → `report/` |
| Handoff | `cti/handoff.py` | accepted rules → `handoff/<date>/` |
| Adapters (optional) | `cti/push.py`, `cti/adapters/` | outbox + rule packs → `adapters/` (dry run) or ServiceNow, Sentinel, Splunk (`--live`) |
| Order and fail-closed | `cti/pipeline.py` | runs stages 1–5 and 8 |

## Limits (honest list)

- **Offline by default.** Only CISA KEV is a real public snapshot: 8 of the entries, CC0. The ThreatFox, MISP and CERT-Bund fixtures are hand-made and fictional. Live fetch exists for KEV, and for ThreatFox when you supply your own free key. MISP and CERT-Bund live fetch is not built.
- **ATT&CK mapping** for CVEs comes from a small hand-made lab file. It is not a published dataset.
- **Rule library** has three lab-authored Sigma rules and two unchanged SigmaHQ rules (DRL 1.1). The SigmaHQ log fixtures were written for this repo; they are not SigmaHQ's own regression data.
- The **Sigma evaluator** behind the fixture tests is a small lab tool. It supports `contains`, `startswith`, `endswith`, `|all`, lists of maps and `and/or/not/1 of/all of`; any other modifier makes the rule fail closed. It is not a SIEM, so KQL and SPL were compiled but **not run** in Sentinel or Splunk.
- **KEV grouping:** a live KEV run on 3 Dec 2026 gave 47 in-scope KEV entries against the sample CMDB. Grouped by asset, that became 5 drafts. One of them, the Office fleet, still lists 30 CVEs, so a very large group may need splitting by product version later. A new CVE on an asset makes a new draft for that asset next week; the old one expires if nobody reviews it.
- **Adapters** are built but tested only against mocked APIs. Sentinel's API takes parent technique IDs only (`T1059`, not `T1059.001`). Splunk searches have no index prefix unless you set `adapters.splunk_search_prefix`. No adapter has been run against a real tenant.
- No performance numbers are claimed. Latency and volume are **TO BE MEASURED**.

## How I built this

### What I owned
- The problem framing and the design in [`docs/DESIGN.md`](docs/DESIGN.md): buy-vs-build, the enterprise fit, the failure table and the single-point-of-failure review agenda.
- The decisions: Sentinel stays the production SIEM, one approver plus a deputy with draft expiry, the LLM off by default, and deterministic rule drafting only.
- The fictional Havelbogen client, its CMDB, the feed fixtures and the rule library with their positive and negative log samples.
- The demo story and its acceptance: each act maps to one design claim.
- The safety rules for the adapters (dry run by default, tokens only from the environment, rules always disabled, no duplicates) and the choice of which community rules to import and under which licence terms.

### What didn't work
1. **DNS watchlist rule did not compile to KQL.** The Kusto backend's Defender XDR pipeline has no table for the Sigma `dns_query` log source, so the domain watchlist was blocked with "Unable to determine table name". The gate did its job, but the rule was useless. Fix: domain watchlists now use `network_connection` / `DestinationHostname`, which maps to `DeviceNetworkEvents`.
2. **One Sigma object for two backends gave wrong SPL.** Converting the same parsed rule first to KQL and then to SPL produced SPL with Defender field names (`FolderPath`, `ProcessCommandLine`), because the first pipeline changes the rule in place. Fix: each backend parses its own fresh copy (`compile_sigma` in `cti/detections.py`).
3. **The live KEV run took about 146 seconds** for about 1,800 objects. Almost all of that time was the stix2 library's pretty printer. Fix: objects are still built and validated with stix2, but the bundle JSON is written with the standard library. The same live run then took 1.4 seconds on the lab machine.
4. **The lab Sigma evaluator silently ignored modifiers it did not know.** While importing SigmaHQ rules it became clear that a modifier such as `|windash` would have been treated as an exact match, so a fixture test could pass or fail for the wrong reason. Fix: unknown modifiers now raise an error, and the draft is blocked with "fixture test could not run". The evaluator also had no `1 of` / `all of`, which both imported rules need; that was added with tests.
5. **The SigmaHQ encoded-PowerShell rule fires on our software-deployment negative.** The community rule matches the SCCM client case (`CcmExec.exe` starting `powershell -enc JAB…`) that the tight lab rule deliberately ignores. It still passes its own fixtures, so the gate lets a reviewer accept it, but it would be noisy here. It is left awaiting review in the demo, and a test documents the overlap.
6. **`pip install .` (not editable) broke the demo.** The code looked for `config/` next to the installed package, inside `site-packages`, and crashed with `FileNotFoundError`. Fix: if `config/` is not next to the package, the repo folder you run from is used, or `CTI_ROOT` if set.

## Data and licences

See [`docs/licences.md`](docs/licences.md). In short: CISA KEV is CC0. The two files in `rules/sigmahq/` are SigmaHQ rules under the **Detection Rule License 1.1**, copied unchanged with their authors; attribution and links are in `docs/licences.md` and `rules/sigmahq/SOURCES.yaml`. The abuse.ch terms and any published CVE-to-ATT&CK mapping are **pending licence checks**, so only small hand-made fixtures are committed for them. MITRE ATT&CK® is a trademark of The MITRE Corporation. Code: Apache-2.0 (the SigmaHQ rules stay under DRL 1.1).
