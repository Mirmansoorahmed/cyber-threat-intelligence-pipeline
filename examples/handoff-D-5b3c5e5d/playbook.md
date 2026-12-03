# Playbook: Encoded PowerShell started by an Office application

Draft D-5b3c5e5d, accepted by j.becker (approver) at 2026-12-03T11:00:00.000Z.
ATT&CK: T1059.001
Rule origin: lab. Rule author(s): Mir Mansoor Ahmed.

1. Confirm the alert: open the matching events in Microsoft Sentinel (production); Splunk is lab only. Check host, user and parent process.
2. Scope: search the same value or pattern over the last 7 days.
3. Contain if confirmed: isolate the host via EDR, block the indicator at proxy/firewall.
4. Record the outcome in the ticket. If the rule is noisy, send it back to CTI as "needs-tune".
5. The rule ships disabled. The SOC enables it after one week of review.
