# Demo script (3–5 minutes)

Setup before recording: `pip install -e ".[test]"`, then a terminal at a large font size and `examples/lagebild-2026-W49.md` open in a second tab. Run `cti demo` once before recording so the output is familiar. Every number you say must come from the run on screen.

---

## English

**0:00 Context (30 s).**
"Havelbogen Logistik is a fictional mid-size logistics firm. It already runs Sentinel, a ticketing system and a CMDB. The question every week is: which of these public advisories concern *us*, and what should the SOC detect? This pipeline answers that and plugs into the tools they already have."

**0:30 Act 1: ingest and relevance (60 s).** Run `cti demo` and scroll to ACT 1.
"Four feeds become STIX 2.1. Three items are quarantined: a malformed IP, our own private IP and our own mail domain, so the feed can't make us block ourselves. The VPN gateway CVE is first. The score is a plain sum, and every point has a reason: it's in the CMDB, it's internet-facing, it's critical, it's in KEV, and CERT-Bund named it too. The macOS indicator is kept but out of scope, because we run no Macs."

**1:30 Act 2: human gate (60 s).**
"Twelve drafts: one exposure ticket per affected asset, five Sigma rules (two of them unchanged SigmaHQ community rules, with their authors kept) and two watchlists. The broad PowerShell rule is blocked: its negative fixture, a deployment agent, fired, so nobody can accept it. The pipeline can't approve itself, and a random user can't either. The SOC lead accepts the tight Office-to-PowerShell rule and the SigmaHQ certutil rule, and the deputy accepts the VPN patch ticket. Nothing is enabled in the SIEM."

**2:30 Act 3–4: ticket, rule, Lagebild (60 s).**
"Here is the ticket in the outbox and the same rule compiled to KQL for Sentinel and SPL for the Splunk lab. The handoff pack for my SOC investigation bench has a hash manifest. The optional adapters run as a dry run: a ServiceNow incident request, a Sentinel analytics-rule template and a Splunk saved search, both rules disabled. Without credentials, live mode refuses before sending anything. These adapters are tested against mocked APIs, not a real tenant. The Lagebild has one page for the CISO and a technical annex. The LLM part is optional and off by default. In this drill, fixed text with two bad sentences goes through the citation check: one has no source, one claims a score that isn't in the data. Both are dropped."

**3:30 Acts 5–7: failure path (60 s).**
"Saturday: ThreatFox is down. Its cached copy is now STALE, so it gives no new drafts and the report says DEGRADED. ITSM and SIEM are down too: the ticket waits in the outbox, the rule is 'export pending', never 'deployed', and both go out on retry. With no CMDB export, nothing is drafted at all. A week later, drafts nobody reviewed expire; they're never auto-accepted."

**4:30 Close (20 s).**
"So it's not a new platform. It's a thin, tested path from public intel to a reviewed rule, built for the SOC, ITSM and ISMS a company already runs."

---

## Deutsch

**0:00 Kontext (30 s).**
„Havelbogen Logistik ist ein fiktives mittelständisches Logistikunternehmen. Es nutzt bereits Sentinel, ein Ticketsystem und eine CMDB. Die Frage jede Woche lautet: Welche öffentlichen Meldungen betreffen *uns*, und was soll das SOC erkennen? Diese Pipeline beantwortet das und passt in die vorhandenen Werkzeuge."

**0:30 Akt 1: Einlesen und Relevanz (60 s).** `cti demo` starten, zu ACT 1 scrollen.
„Vier Feeds werden in STIX 2.1 umgewandelt. Drei Einträge landen in Quarantäne: eine fehlerhafte IP, eine eigene private IP und unsere eigene Mail-Domain. So kann uns ein Feed nicht dazu bringen, uns selbst zu blockieren. Die VPN-Schwachstelle steht oben. Der Score ist eine einfache Summe, und jeder Punkt hat eine Begründung: in der CMDB, aus dem Internet erreichbar, kritisch, in KEV, und auch CERT-Bund nennt sie. Der macOS-Indikator bleibt erhalten, ist aber nicht relevant, weil wir keine Macs haben."

**1:30 Akt 2: Freigabe durch einen Menschen (60 s).**
„Zwölf Entwürfe: ein Expositions-Ticket pro betroffenem Asset, fünf Sigma-Regeln (zwei davon unveränderte SigmaHQ-Community-Regeln, Autoren bleiben erhalten) und zwei Watchlists. Die breite PowerShell-Regel ist gesperrt: Sie hat auf das Negativbeispiel, einen Softwareverteilungs-Agenten, ausgelöst, deshalb kann sie niemand freigeben. Die Pipeline darf sich nicht selbst freigeben, und ein beliebiger Benutzer auch nicht. Der SOC-Leiter gibt die enge Office-zu-PowerShell-Regel und die SigmaHQ-Certutil-Regel frei, die Vertretung das VPN-Patch-Ticket. Im SIEM wird nichts aktiviert."

**2:30 Akt 3–4: Ticket, Regel, Lagebild (60 s).**
„Hier ist das Ticket im Ausgang und dieselbe Regel als KQL für Sentinel und als SPL für das Splunk-Labor. Das Übergabepaket für meine SOC-Untersuchungsumgebung hat ein Manifest mit Hashwerten. Die optionalen Adapter laufen als Probelauf: eine ServiceNow-Incident-Anfrage, eine Sentinel-Analyseregel als Vorlage und eine Splunk-Saved-Search, beide Regeln deaktiviert. Ohne Zugangsdaten verweigert der Live-Modus, bevor etwas gesendet wird. Getestet sind die Adapter gegen nachgebildete APIs, nicht gegen einen echten Mandanten. Das Lagebild hat eine Seite für den CISO und einen technischen Anhang. Die LLM-Zusammenfassung ist optional und standardmäßig aus. In dieser Übung läuft ein fester Text mit zwei falschen Sätzen durch die Quellenprüfung: Einer hat keine Quelle, einer nennt einen Score, der nicht in den Daten steht. Beide werden entfernt."

**3:30 Akt 5–7: Fehlerpfad (60 s).**
„Samstag: ThreatFox ist nicht erreichbar. Die zwischengespeicherte Kopie ist jetzt veraltet (STALE), daraus entstehen keine neuen Entwürfe, und der Bericht steht auf DEGRADED. Auch ITSM und SIEM sind nicht erreichbar: Das Ticket wartet im Ausgang, die Regel steht auf ‚Export ausstehend', nie auf ‚ausgerollt', und beim erneuten Versuch geht beides raus. Ohne CMDB-Export entsteht gar kein Entwurf. Eine Woche später verfallen Entwürfe, die niemand geprüft hat; sie werden nie automatisch freigegeben."

**4:30 Abschluss (20 s).**
„Es ist also keine neue Plattform, sondern ein schlanker, getesteter Weg von öffentlichen Bedrohungsinformationen zu einer geprüften Regel, gebaut für das SOC, das ITSM und das ISMS, die ein Unternehmen schon betreibt."
