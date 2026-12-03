# Lagebild KW 49/2026: Havelbogen Logistik GmbH (fictional lab)

As of 03 Dec 2026, 12:00 (Europe/Berlin). Audience: CISO, SOC lead, ISMS owner.

**Status: OK**

## What matters to us this week

1. **CVE-2026-111357 Ivanti Connect Secure**, score 95: Ivanti Connect Secure is in the CMDB (HLG-0001); at least one matching asset is internet-facing; a matching asset has criticality 3 (highest); listed in CISA KEV: exploited in the wild; also named in CERT-Bund advisory LAB-CB-2026-0141.
2. **CVE-2025-42884 SAP NetWeaver**, score 80: SAP NetWeaver is in the CMDB (HLG-0002); a matching asset has criticality 3 (highest); listed in CISA KEV: exploited in the wild; also named in CERT-Bund advisory LAB-CB-2026-0188; added to KEV in the last 30 days.
3. **CVE-2026-123890 Broadcom VMware vCenter**, score 75: Broadcom VMware vCenter is in the CMDB (HLG-0003); a matching asset has criticality 3 (highest); listed in CISA KEV: exploited in the wild; added to KEV in the last 30 days.
4. **ip:port 203.0.113.45**, score 70: targets windows, which runs in the estate (3 CMDB assets); command-and-control server; source confidence high; first seen in the last 7 days; seen in a second source (misp_open).
5. **CVE-2026-123158 OpenBSD OpenSSH**, score 68: OpenBSD OpenSSH is in the CMDB (HLG-0005); a matching asset has criticality 2; listed in CISA KEV: exploited in the wild; added to KEV in the last 30 days.

**Summary (replay text, no model; every sentence passed the citation check)**

- The VPN gateway vulnerability CVE-2026-111357 is the top item this week with a score of 95 [vulnerability--5b9246f4-b548-5bad-a107-e8bbb0c96b72].
- SAP NetWeaver is affected by CVE-2025-42884 and is listed in CISA KEV [vulnerability--789d09b7-51b8-51f8-8ac7-7a057038d137].
- The lab campaign Lieferavis uses supplier-themed lures and encoded PowerShell [report--d6bd33f2-9477-577c-98d7-6728eb97f538].

*2 sentence(s) dropped by the citation check, listed in annex A6.*

## Decisions and tickets

- `D-59eb688f` **accepted**: Patch or mitigate 1 exploited vulnerability on vpn-gw-01 (HLG-0001): Ivanti Connect Secure by s.yilmaz (deputy); ticket HLG-CTI-B459C4: sent
- `D-5b3c5e5d` **accepted**: Encoded PowerShell started by an Office application by j.becker (approver); ticket HLG-CTI-268D61: sent; SIEM: exported to SOC detection repo (disabled; SOC enables)
- `D-e0b48a34` **accepted**: Suspicious Download Via Certutil.EXE by j.becker (approver); ticket HLG-CTI-0B0B62: sent; SIEM: exported to SOC detection repo (disabled; SOC enables)
- `D-682e6ac1` **accepted**: CTI watchlist: ip indicators (week of 2026-12-03) by j.becker (approver); ticket HLG-CTI-0B2401: sent; SIEM: exported to SOC detection repo (disabled; SOC enables)
- `D-1daeafb3` **awaiting-review**: Patch or mitigate 1 exploited vulnerability on vc-01 (HLG-0003): Broadcom VMware vCenter, expires 2026-12-10
- `D-7a38f06b` **awaiting-review**: Patch or mitigate 1 exploited vulnerability on wks-fleet-office (HLG-0004): Microsoft Office, expires 2026-12-10
- `D-7b8d1d91` **awaiting-review**: Patch or mitigate 1 exploited vulnerability on sap-erp-01 (HLG-0002): SAP NetWeaver, expires 2026-12-10
- `D-85bb6adf` **awaiting-review**: Patch or mitigate 1 exploited vulnerability on jump-01 (HLG-0005): OpenBSD OpenSSH, expires 2026-12-10
- `D-c0219074` **awaiting-review**: Suspicious Encoded PowerShell Command Line, expires 2026-12-10
- `D-f232caab` **awaiting-review**: CTI watchlist: domain indicators (week of 2026-12-03), expires 2026-12-10
- `D-e39b8b5e` **rejected**: Office application starts a script host or shell by j.becker: already covered by an existing SOC rule
- `D-22e6c4c1` **blocked**: Any encoded PowerShell command: fixture test failed: 0 missed positive(s), 1 negative(s) matched

Nothing is enabled in the SIEM by this pipeline. Accepted rules ship disabled; the SOC enables them.

---

## Technical annex

### A1. Feed health

| Source | Status | Age (h) | Max (h) | Licence status | Note |
|---|---|---|---|---|---|
| CISA Known Exploited Vulnerabilities | OK | 4.0 | 72 | clear | - |
| abuse.ch ThreatFox | OK | 4.0 | 24 | PENDING check; fixture is hand-made and fictional | - |
| MISP open feed (event format) | OK | 4.0 | 72 | fixture is hand-made; pick a feed and check its licence before live use | - |
| BSI / CERT-Bund advisories | OK | 4.0 | 72 | fixture is synthetic; live fetch not built in v1 | - |

### A2. STIX bundle

16 objects in `stix/bundle.json` (8 vulnerabilities, 5 indicators, 3 reports).

### A3. Relevance scores (cut-off 50)

| Score | In scope | Item | ATT&CK | STIX id |
|---|---|---|---|---|
| 95 | yes | CVE-2026-111357 Ivanti Connect Secure | T1190 | `vulnerability--5b9246f4-b548-5bad-a107-e8bbb0c96b72` |
| 80 | yes | CVE-2025-42884 SAP NetWeaver | T1190 | `vulnerability--789d09b7-51b8-51f8-8ac7-7a057038d137` |
| 75 | yes | CVE-2026-123890 Broadcom VMware vCenter | T1210 | `vulnerability--892779c8-e67e-5f1c-a13e-a0ea313f698e` |
| 70 | yes | ip:port 203.0.113.45 | T1566.002, T1059.001, T1071.001 | `indicator--e2a1b909-a12c-5b1c-80ae-ad6d8e10a307` |
| 68 | yes | CVE-2026-123158 OpenBSD OpenSSH | unmapped | `vulnerability--10b6bae3-d4cd-5ca6-b4ac-b8abb5da8c4c` |
| 68 | yes | CVE-2026-124194 Microsoft Office | T1203 | `vulnerability--0868c4da-e463-5aa5-a99d-e3718448e62e` |
| 65 | yes | ip:port 198.51.100.23 | T1071.001 | `indicator--8fd7070f-c432-5932-8b54-93bbcfbe4aa3` |
| 60 | yes | domain cdn-lieferavis.example | T1105 | `indicator--d8e9126e-a3b4-508a-a5da-32587e43a77f` |
| 60 | yes | domain lieferavis-portal.example | T1566.002, T1059.001 | `indicator--e39678fe-6863-5345-9922-e72b455fe30e` |
| 35 | no | ip:port 203.0.113.200 | T1071.001 | `indicator--4c69f29a-3b5d-5dae-a18e-207b1840099a` |
| 25 | no | CVE-2024-10441 Synology DiskStation Manager (DSM) | unmapped | `vulnerability--41dfdef3-362f-5f84-bc09-0829dd3e6545` |
| 20 | no | CVE-2025-41450 Danfoss AK-SM 800A Series | unmapped | `vulnerability--0de27a1b-2b3f-5586-98cc-65da6fd3a565` |
| 20 | no | CVE-2026-125160 TYPO3 CMS | unmapped | `vulnerability--74e6b07b-5bd1-5047-b91f-90317056570c` |

### A4. Quarantine

- threatfox `999.12.4.1:443`: malformed: '999.12.4.1' does not appear to be an IPv4 or IPv6 address
- threatfox `10.20.0.5:443`: matches never-block list (own asset or resolver)
- threatfox `mail.havelbogen-logistik.example`: matches never-block list (own asset or resolver)

### A5. Rule drafts

| Draft | Kind | Status | Compiled (KQL+SPL) | Fixtures (pos/neg, missed, false hits) |
|---|---|---|---|---|
| `D-1daeafb3` | exposure | awaiting-review | n/a | n/a |
| `D-59eb688f` | exposure | accepted | n/a | n/a |
| `D-7a38f06b` | exposure | awaiting-review | n/a | n/a |
| `D-7b8d1d91` | exposure | awaiting-review | n/a | n/a |
| `D-85bb6adf` | exposure | awaiting-review | n/a | n/a |
| `D-22e6c4c1` | sigma | blocked | yes | 1/2, 0, 1 |
| `D-5b3c5e5d` | sigma | accepted | yes | 1/2, 0, 0 |
| `D-c0219074` | sigma | awaiting-review | yes | 3/4, 0, 0 |
| `D-e0b48a34` | sigma | accepted | yes | 2/3, 0, 0 |
| `D-e39b8b5e` | sigma | rejected | yes | 1/2, 0, 0 |
| `D-682e6ac1` | watchlist | accepted | yes | 2/1, 0, 0 |
| `D-f232caab` | watchlist | awaiting-review | yes | 2/1, 0, 0 |

### A6. LLM citation check

Mode: replay. Used: True.

- dropped: "Attackers are certainly already inside the Havelbogen network." (no citation)
- dropped: "CVE-2026-111357 has a score of 60 this week [vulnerability--5b9246f4-b548-5bad-a107-e8bbb0c96b72]." ('60' is not in the cited object)

*Sources: CISA KEV (CC0). abuse.ch, MISP and CERT-Bund items in offline mode are hand-made lab fixtures. MITRE ATT&CK® is a trademark of The MITRE Corporation.*
