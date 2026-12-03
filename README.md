# Cyber Threat Intelligence Pipeline

Public threat feeds in; reviewed detections, tickets and a weekly Lagebild out. Built for an existing SOC, not as a new platform.
Lab project for the fictional client **Havelbogen Logistik GmbH**. All client data is fictional.

**Problem.** A mid-size company gets advisories and feeds every week. Nobody can say which ones concern *its* systems, and nothing turns into a detection or a ticket on a schedule.

**What it does.** It collects CISA KEV, abuse.ch ThreatFox, a MISP feed and CERT-Bund advisories, converts them to STIX 2.1, and quarantines bad items. It scores each item against the CMDB, with a reason for every point, and maps it to MITRE ATT&CK. It then drafts Sigma rules, compiles them to KQL (Sentinel) and SPL (Splunk lab) and tests them on log fixtures. A named human accepts or rejects each draft. An accept writes an ITSM ticket and a rule pack. Every week it writes a Lagebild. When a feed, the scorer, the CMDB, the ITSM or the SIEM fails, the pipeline degrades and says so; it never invents data or enables a rule.

**Run it in 3 steps** (Python 3.10+, no network needed)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"
cti demo            # or: make demo
```

**Result.** `cti demo` runs seven acts on offline fixtures in a few seconds. The full output from one run is in [`examples/demo-output.txt`](examples/demo-output.txt).
- **Act 1:** 16 STIX objects are built and 3 feed items are quarantined: one malformed IP, our own private IP and our own mail domain. The internet-facing VPN gateway CVE ranks first with score 95, and its five reasons are printed. A macOS indicator is kept but marked "not in scope".
- **Act 2:** 10 drafts. The broad encoded-PowerShell rule is **blocked**, because its negative fixture (a software-deployment agent) fired. The gate refuses the pipeline itself and an unknown user. The approver accepts the tight Office→PowerShell rule and the IP watchlist, and the deputy accepts the VPN exposure ticket.
- **Act 3:** tickets in the ITSM outbox, the compiled KQL and SPL, and a SOC Bench handoff pack whose manifest hashes verify.
- **Act 4:** the Lagebild in [Markdown](examples/lagebild-2026-W49.md), plus HTML. A citation-check drill on fixed replay text (no model) drops 2 of 5 sentences: one has no source, one states a score that is not in the cited object.
- **Acts 5–7:** ThreatFox down, so its cached copy goes STALE and gives no new drafts. With ITSM and the SIEM side down, the ticket waits in the outbox and the rule pack is "export pending"; both go out on retry. A missing CMDB means no drafts at all (fail-closed). After 8 days, unreviewed drafts expire and an expired draft can't be accepted. See the [degraded Lagebild](examples/lagebild-2026-W49-degraded.md).

Tests: `python3 -m pytest -q` runs 52 tests. They cover the Sigma compile step, the log fixtures and each row of the failure table.

![Architecture](docs/architecture-simple.png)

Diagram source: [`docs/architecture.html`](docs/architecture.html). Design and review agenda: [`docs/DESIGN.md`](docs/DESIGN.md). Demo script (EN + DE): [`docs/demo-script.md`](docs/demo-script.md).

---

## How it plugs into an existing enterprise

| Existing system | What the pipeline does with it |
|---|---|
| SIEM: Microsoft Sentinel (production), Splunk (lab) | Writes accepted rule packs (Sigma, KQL, SPL, playbook) into the SOC's detection repo folder. **It never enables a rule.** |
| ITSM (ServiceNow-style) | Writes one JSON ticket per accept into an outbox. A real ServiceNow adapter is not built in v1. |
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
```

Every output is a file in `work/`: `raw/`, `stix/bundle.json`, `quarantine.json`, `scored.json`, `drafts.json`, `rules/`, `rulepacks/`, `outbox/`, `decisions.jsonl`, `handoff/`, `report/`.

## Code map (one small module per stage)

| Stage | File | Reads → writes |
|---|---|---|
| 1 Collect | `cti/ingest.py` | fixtures or live feeds → `raw/`, `feed_health.json` |
| 2 Normalize | `cti/normalize.py` | `raw/` → `stix/bundle.json`, `quarantine.json` |
| 3 Relevance | `cti/relevance.py` | bundle + `data/cmdb/` → `scored.json` |
| 4 ATT&CK | `cti/attack.py` | `scored.json` → `mapped.json` |
| 5 Detections | `cti/detections.py`, `cti/sigma_check.py` | `mapped.json` + `rules/library/` → `drafts.json`, `rules/` |
| 6 Human gate | `cti/gate.py` | `drafts.json` → `decisions.jsonl` |
| 7 ITSM + rule pack | `cti/itsm.py` | accepted draft → `outbox/`, `rulepacks/`, `soc-detection-repo/` |
| 8 Lagebild | `cti/report.py`, `cti/citations.py`, `cti/llm.py` | everything → `report/` |
| Handoff | `cti/handoff.py` | accepted rules → `handoff/<date>/` |
| Order and fail-closed | `cti/pipeline.py` | runs stages 1–5 and 8 |

## Limits (honest list)

- **Offline by default.** Only CISA KEV is a real public snapshot: 8 of the entries, CC0. The ThreatFox, MISP and CERT-Bund fixtures are hand-made and fictional. Live fetch exists for KEV, and for ThreatFox when you supply your own free key. MISP and CERT-Bund live fetch is not built.
- **ATT&CK mapping** for CVEs comes from a small hand-made lab file. It is not a published dataset.
- **Rule library** has three lab-authored Sigma rules. No SigmaHQ rules are imported yet.
- The **Sigma evaluator** behind the fixture tests is a small lab tool. It supports `contains`, `startswith`, `endswith` and `and/or/not`. It is not a SIEM, so KQL and SPL were compiled but **not run** in Sentinel or Splunk.
- One **live KEV run** (3 Dec 2026) produced 47 exposure drafts against the sample CMDB, which is too many to review one by one. Grouping by asset is a later step.
- Sentinel, Splunk and ServiceNow **adapters** are not built. The file adapters stand in for them.
- No performance numbers are claimed. Latency and volume are **TO BE MEASURED**.

## How I built this

### What I owned
- The problem framing and the design in [`docs/DESIGN.md`](docs/DESIGN.md): buy-vs-build, the enterprise fit, the failure table and the single-point-of-failure review agenda.
- The decisions: Sentinel stays the production SIEM, one approver plus a deputy with draft expiry, the LLM off by default, and deterministic rule drafting only.
- The fictional Havelbogen client, its CMDB, the feed fixtures and the rule library with their positive and negative log samples.
- The demo story and its acceptance: each act maps to one design claim.

### What didn't work
1. **DNS watchlist rule did not compile to KQL.** The Kusto backend's Defender XDR pipeline has no table for the Sigma `dns_query` log source, so the domain watchlist was blocked with "Unable to determine table name". The gate did its job, but the rule was useless. Fix: domain watchlists now use `network_connection` / `DestinationHostname`, which maps to `DeviceNetworkEvents`.
2. **One Sigma object for two backends gave wrong SPL.** Converting the same parsed rule first to KQL and then to SPL produced SPL with Defender field names (`FolderPath`, `ProcessCommandLine`), because the first pipeline changes the rule in place. Fix: each backend parses its own fresh copy (`compile_sigma` in `cti/detections.py`).
3. **The live KEV run took about 146 seconds** for about 1,800 objects. Almost all of that time was the stix2 library's pretty printer. Fix: objects are still built and validated with stix2, but the bundle JSON is written with the standard library. The same live run then took 1.4 seconds on the lab machine.

## Data and licences

See [`docs/licences.md`](docs/licences.md). In short: CISA KEV is CC0. The abuse.ch terms and any published CVE-to-ATT&CK mapping are **pending licence checks**, so only small hand-made fixtures are committed for them. MITRE ATT&CK® is a trademark of The MITRE Corporation. Code: Apache-2.0.
