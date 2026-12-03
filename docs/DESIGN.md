# Cyber Threat Intelligence Pipeline: design

**Case study:** Northwind Advisory for Havelbogen Logistik GmbH (fictional). **Author:** Mir Mansoor Ahmed. **Status:** v0.2 lab build, 3 Dec 2026 (Europe/Berlin): v1 plus optional ServiceNow, Sentinel and Splunk adapters (dry-run tested against mocked APIs only), KEV exposure grouping by asset and two SigmaHQ community rules; see the README for what runs today. Defaults decided: Sentinel is the production SIEM and Splunk is lab only; one approver plus a deputy with draft expiry; LLM summary off by default. Anything not measured is **TO BE MEASURED**. This is a portfolio design, not legal advice and not a conformity assessment.
*Earlier working name: "Enterprise CTI Detection Pipeline".*

![Architecture](architecture-simple.png)
*Diagram source: `architecture.html` (rough.js, self-contained). Numbers in the diagram match section 4; SPOF n matches section 8.*

## 1. Client brief
Havelbogen is a mid-size logistics firm in Düsseldorf. It already runs a SOC on Microsoft Sentinel (a Splunk lab sits beside it), a ServiceNow-style ITSM, a CMDB and an ISMS. The CISO's words: *"Every week we get advisories and feeds. Nobody can say which of them concern us, and nothing turns into a detection or a ticket on a schedule."* Ask: a repeatable path from public threat intelligence to a reviewed detection and a weekly briefing, on the tools already in place.

## 2. Diagnosis
- **As-is:** feeds are read by hand when someone has time. Relevance is judged from memory. CMDB, SOC and ISMS do not share one view of "what matters to us".
- **Risk if unchanged:** exploited vulnerabilities in the estate are noticed late, detections depend on one person, and ISO 27001:2022 A.5.7 (threat intelligence) has no evidence behind it.
- **Requirements (IDs only, illustrative, not a classification):** NIS2 Art. 21(2) (incident handling, vulnerability handling, effectiveness of measures); ISO 27001:2022 A.5.7, A.8.8, A.8.16.
- **Stakeholders who can block:** CISO, SOC lead, ITSM owner, CMDB owner, DPO (no internal data leaves), Betriebsrat (no analyst monitoring; the pipeline reads no user data).

## 3. Options and decision
| Option | Strength | Weakness |
|---|---|---|
| A. Buy a commercial TIP or feed | Breadth, support | Licence cost; still needs mapping to *our* inventory and a human gate; check what current licences already include (**TO VERIFY**) |
| B. Build on open source only (self-run MISP/OpenCTI) | No licence cost, standard formats | A platform to operate; it is not a relevance or approval workflow |
| **C. Hybrid (chosen)** | Thin pipeline on open standards (STIX 2.1, Sigma); MISP/OpenCTI and commercial feeds can plug in later; reuses SIEM, ITSM, CMDB | We own the glue code and its tests |

## 4. Solution flow (numbers match the diagram)
1. **Collect** licence-clean public sources: CISA KEV, abuse.ch (free key, terms **TO VERIFY**), MISP open feeds, BSI/CERT-Bund advisories (link and short quote, never a full mirror). Optional OTX with Mir's own key, kept in a secret store. A source register records licence and rate limit per feed.
2. **Normalize to STIX 2.1** (vulnerability, indicator, malware, report). Every object keeps source URL and fetch time. Bad objects go to *quarantine*. Indicators get a `valid_until`.
3. **Score relevance** against a versioned CMDB export: product and version match, internet exposure, asset criticality, exploited-in-the-wild flag, source confidence, freshness. The score is a plain sum with a written reason per point. Out-of-scope items are kept and marked.
4. **Map to ATT&CK** from public mappings (MITRE ATT&CK STIX data; CVE-to-technique mappings where licence allows). No public mapping means "unmapped", never a guess.
5. **Draft detections, deterministic only.** (a) Indicators become watchlist rules from templates. (b) Techniques shortlist existing Sigma rules for review (a small lab-authored library plus two unchanged SigmaHQ rules under DRL 1.1, authors kept in every draft, ticket and SIEM description). (c) A KEV hit on an in-scope product is an *exposure ticket* for vulnerability management, not a rule; all KEV hits on one CMDB asset share one ticket. Sigma is compiled to KQL and SPL and **tested on a positive and a negative log fixture**. The LLM never writes rules.
6. **Human approval gate.** The analyst chooses accept, reject or tune. Accept opens an ITSM ticket and writes the rule pack to the SOC's own detection repo. **Nothing is auto-enabled.** Drafts nobody reviews expire and are listed in the Lagebild.
7. **Weekly Lagebild:** one exec page and a technical annex (sources, STIX IDs, scores, open tickets, feed health). Optional LLM summary (local model): every sentence must cite a STIX ID, and the checker verifies that the ID exists *and* that each CVE, product or number in the sentence appears in the cited object. Failed sentences are dropped. Too many failures means the deterministic text ships.

## 5. Enterprise integration (not greenfield)
| Existing | Pipeline touchpoint |
|---|---|
| SIEM (Sentinel; Splunk lab) | Receives reviewed rule packs and IOC watchlists via the SOC's own repo. Optional adapter creates *disabled* draft rules only |
| ITSM (ServiceNow-style) | Ticket per accepted rule or exposure; ticket state is the audit trail. Default adapter writes a JSON outbox |
| CMDB / asset inventory | Read-only periodic export in; owner named; export age is checked |
| SOC team | Owns the approval, tuning and the handoff pack |
| ISMS (ISO 27001, NIS2 programme) | Weekly Lagebild plus ticket history is the A.5.7 evidence. Findings feed the risk register by the ISMS owner, not by the pipeline |

## 6. Security, CIA, latency, deployment
- **Access:** pipeline holds read-only internet egress to an allow-list of feed hosts and no inbound port. Adapter tokens are scoped (ITSM create-only on one table and group; SIEM draft-only). The pipeline cannot approve its own drafts; approver identity comes from ITSM SSO.
- **Confidentiality:** the CMDB export stays inside Havelbogen. The LLM sees only public intel text and category labels, never hostnames. Feed text is treated as data (prompt-injection risk); the model has no tools. Source TLP markings are kept; only TLP:CLEAR is quoted outward.
- **Integrity:** STIX store is Git (signed commits, hash per bundle); pinned versions of the Sigma backends; fixtures prove rule logic.
- **Availability and latency:** batch, not real time. Design targets, **TO BE MEASURED**: KEV and abuse.ch daily, CERT-Bund daily, Lagebild weekly. Stale or missing inputs degrade the output, they never stop it.
- **Deployment:** one Python package and one scheduled job (cron or CI runner) on an internal VM or container; same code runs from fixtures in CI. Core is cloud-agnostic; **Sentinel, Splunk, ServiceNow and MISP/OpenCTI export are optional adapters**. No paid API is needed on the default path.

## 7. Failure path (second layer in the diagram, fail-closed)
| What fails | What the pipeline does | What degrades |
|---|---|---|
| A feed is down or stale | Uses last good cache, stamps age per source; past max age marks the source STALE | Report banner; no new drafts from a stale source; nothing invented |
| Malformed or poisoned item | Quarantine, no score, no draft | Item missing from report, logged |
| CMDB export old or missing | Confidence lowered, banner; no new drafts if missing | Ranking less sharp |
| Scorer crashes | Run stops before drafting; annex lists items "unscored" | No prioritisation, no tickets |
| LLM down or verification fails | Ship deterministic Lagebild | Less readable, still correct |
| SIEM unreachable | Rule pack stays in Git, status "export pending", never "deployed" | Rules arrive later |
| ITSM unreachable | Ticket held in outbox and retried; the accept stays valid | Ticket late; shown in the report |
| Approver absent | Drafts expire after N days; deputy can approve | Slower, never auto-accept |

## 8. Review agenda: single points of failure
1. **Approver:** one human gate. Fix: named deputy, expiry, report of waiting drafts.
2. **CMDB export:** sole input to relevance. Fix: age check, owner, fixture for tests.
3. **Scheduler/runner:** one job. Fix: heartbeat file; missing heartbeat is visible in the SOC.
4. **STIX store (Git):** system of record. Fix: remote mirror, signed commits.
5. **Sigma compiler/backends:** a wrong translation is silent. Fix: pinned versions, positive and negative fixtures.
6. **ITSM adapter/ticket:** the only acceptance record. Fix: outbox plus Git decision file.
7. **CISA KEV:** only "exploited" signal. Fix: label it, show a gap when stale, add other sources later.
8. **Secrets store:** one for feed and adapter tokens. Fix: scoped, rotated, never in Git.

Not an SPOF: the LLM (fallback exists) and any TIP (consumer only).

## 9. Handoff pack to the separate SOC Bench repo
Folder `handoff/<date>/`: STIX bundle, one promoted Sigma rule with its KQL and SPL, a short playbook, the ticket reference, and a log fixture. The bench replays it: the rule fires, is too noisy, or misses, and goes back to CTI with that result. The CTI repo carries its own small fixture so the demo works if the bench is still private. The contract is a versioned file layout, nothing more.

## 10. Demo (15 min), milestones, stack
**Demo:** 1 context and two PIRs (ransomware on Windows, VPN appliance CVEs) 2 min; 2 ingest KEV + abuse.ch + CERT-Bund to STIX 3; 3 relevance, one in scope, one out 2; 4 draft rule, reject a noisy one, accept a tight one, show ticket 3; 5 handoff and replay on fixture 2; 6 Lagebild and a dropped LLM sentence 2; 7 failure: disable a feed, see STALE and closed promotion 1.

**Milestones (order, no dates):** M0 design signed off; M1 skeleton, fixtures, KEV to STIX; M2 other feeds, CMDB, scoring; M3 ATT&CK, Sigma compile and tests; M4 approval gate, ITSM outbox, handoff pack; M5 Lagebild and LLM check; M6 failure-path tests, README, demo recording; M7 optional adapters.

**Stack (simple on purpose):** Python 3.10+; `stix2`; `pySigma` with the Kusto and Splunk backends; `PyYAML`; `pytest`; standard-library `urllib` and `argparse` (v1 dropped httpx, pydantic, jinja2 and typer to stay small); files for storage; optional Ollama. Language level: Mir reads code but does not write it, so **each stage is one small file with one function, reads files and writes files, no async, no database server, no framework**. Every stage can be run and inspected alone, and each has a test with a plain-language name.

## 11. Architect's self-review (what was weak, what changed)
- *Sigma from a KEV entry made no sense* (a CVE is not a behaviour). Changed to three deterministic paths in step 5, with exposure tickets for vulnerability management.
- *"Citation check" on IDs alone is weak.* Now also checks that facts in the sentence appear in the cited object.
- *Approval was itself a SPOF* and could rot. Added deputy and expiry.
- *Relevance depended on a stale CMDB silently.* Added age check and banner.
- *Prompt injection via feed text* and *internal names to a model* were unaddressed. Added data-only handling and category labels.
- *Feed terms and ATT&CK mappings were assumed.* Added the source register and "unmapped".
- *Thresholds* (max age, expiry days, score cut-off) are starting values to tune, not findings.
