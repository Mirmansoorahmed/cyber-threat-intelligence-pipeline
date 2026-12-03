# Data, sources and licences

| Item in this repo | Origin | Licence / status |
|---|---|---|
| `data/fixtures/feeds/cisa_kev.json` | 8 entries trimmed from the CISA KEV catalog, taken 3 Dec 2026 | CC0 1.0, as stated in the cisagov/kev-data repository. No CISA logo used. |
| `data/fixtures/feeds/threatfox.json` | Hand-made, ThreatFox API shape, fictional values (documentation IP ranges, `.example` domains) | **PENDING:** check the abuse.ch terms before committing any real abuse.ch data. Live mode needs the user's own free Auth-Key and does not store the result in Git. |
| `data/fixtures/feeds/misp_feed.json` | Hand-made MISP event, fictional | Own work. A real feed must be picked and its licence checked before live use. |
| `data/fixtures/feeds/certbund.json` | Synthetic advisories with lab IDs (`LAB-CB-…`) | Own work. Live CERT-Bund use: link and short quote only, never mirror. Not built in v1. |
| `data/attack/cve_to_attack.lab.json` | Author's own judgement for 4 CVEs | **PENDING:** a published CVE-to-ATT&CK mapping may replace it once its licence is checked. |
| `data/attack/techniques.json` | 7 ATT&CK technique IDs and names, typed by hand | MITRE ATT&CK terms of use; trademark notice in the report footer. |
| `rules/library/*.yml` | Lab-authored Sigma rules | Apache-2.0 with the code. |
| `rules/sigmahq/*.yml` | 2 community rules from SigmaHQ, unchanged (see below) | Detection Rule License (DRL) 1.1. **Not** Apache-2.0. |
| `rules/fixtures/proc_creation_win_*` | Log samples written for this repo to test the SigmaHQ rules | Own work, fictional values. |
| `docs/architecture.html` | Diagram source; inlines rough.js and a few Simple Icons paths | rough.js: MIT. Simple Icons: CC0. |
| `data/cmdb/*` | Fictional Havelbogen inventory | Own work. |

## SigmaHQ rules (Detection Rule License 1.1)

The files in `rules/sigmahq/` are copied unchanged from the SigmaHQ rule set,
https://github.com/SigmaHQ/sigma, commit `9688134317a26242bf6e3a1a047e2a4451fcd648`, on 3 Dec 2026.
They are licensed under the **Detection Rule License (DRL) 1.1**:
https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md

What DRL 1.1 asks, and how this repo does it:
- keep the rule authors: each file keeps its `author` field, and the table below names them;
- link to the rule: the table below links each rule at the exact upstream commit;
- say the rules are under DRL 1.1 and link the licence: this section and `rules/sigmahq/SOURCES.yaml`;
- keep the authors in messages based on matches: drafts, tickets, playbooks, the Sentinel rule
  description and the Splunk saved-search description built from these rules all carry the
  `author` field and the source link.

`tests/test_sigmahq.py` checks that each file is byte-for-byte the upstream file (SHA-256)
and that this page names its authors and source.

| Rule | SigmaHQ id | Author(s) | Source |
|---|---|---|---|
| Suspicious Encoded PowerShell Command Line | `ca2092a1-c273-4878-9b4b-0d60115bf5ea` | Florian Roth (Nextron Systems), Markus Neis, Jonhnathan Ribeiro, Daniil Yugoslavskiy, Anton Kutepov, oscd.community | https://github.com/SigmaHQ/sigma/blob/9688134317a26242bf6e3a1a047e2a4451fcd648/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml |
| Suspicious Download Via Certutil.EXE | `19b08b1c-861d-4e75-a1ef-ea0c1baf202b` | Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community, Nasreddine Bencherchali (Nextron Systems) | https://github.com/SigmaHQ/sigma/blob/9688134317a26242bf6e3a1a047e2a4451fcd648/rules/windows/process_creation/proc_creation_win_certutil_download.yml |
