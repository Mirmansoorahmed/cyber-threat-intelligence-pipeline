# Data, sources and licences

| Item in this repo | Origin | Licence / status |
|---|---|---|
| `data/fixtures/feeds/cisa_kev.json` | 8 entries trimmed from the CISA KEV catalog, taken 3 Dec 2026 | CC0 1.0, as stated in the cisagov/kev-data repository. No CISA logo used. |
| `data/fixtures/feeds/threatfox.json` | Hand-made, ThreatFox API shape, fictional values (documentation IP ranges, `.example` domains) | **PENDING:** check the abuse.ch terms before committing any real abuse.ch data. Live mode needs the user's own free Auth-Key and does not store the result in Git. |
| `data/fixtures/feeds/misp_feed.json` | Hand-made MISP event, fictional | Own work. A real feed must be picked and its licence checked before live use. |
| `data/fixtures/feeds/certbund.json` | Synthetic advisories with lab IDs (`LAB-CB-…`) | Own work. Live CERT-Bund use: link and short quote only, never mirror. Not built in v1. |
| `data/attack/cve_to_attack.lab.json` | Author's own judgement for 4 CVEs | **PENDING:** a published CVE-to-ATT&CK mapping may replace it once its licence is checked. |
| `data/attack/techniques.json` | 7 ATT&CK technique IDs and names, typed by hand | MITRE ATT&CK terms of use; trademark notice in the report footer. |
| `rules/library/*.yml` | Lab-authored Sigma rules | Apache-2.0 with the code. No SigmaHQ rules are included. |
| `docs/architecture.html` | Diagram source; inlines rough.js and a few Simple Icons paths | rough.js: MIT. Simple Icons: CC0. |
| `data/cmdb/*` | Fictional Havelbogen inventory | Own work. |
