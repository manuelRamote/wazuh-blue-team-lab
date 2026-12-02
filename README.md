# Wazuh Blue Team Lab

A hands-on SOC and detection engineering lab built with **Wazuh, Windows 11, and Sysmon**. The goal is to investigate endpoint telemetry, validate security detections, and document reproducible defensive use cases.

> **Project status:** Infrastructure deployed, Windows agent enrolled, and Sysmon telemetry flowing. Six validated detection scenarios are documented, including failed-logon correlation (LAB-006); additional tuning and negative controls are in progress.

**[Improvement roadmap / Plan de mejora](ROADMAP.md)** — prioritized tasks, acceptance criteria and current progress.

## Lab architecture

[![Wazuh Blue Team Lab — Architecture](architecture/wazuh-blue-team-architecture.svg)](architecture/wazuh-blue-team-architecture.svg)

**[View full-size architecture diagram](architecture/wazuh-blue-team-architecture.svg)** · **[Download SVG](architecture/wazuh-blue-team-architecture.svg)**

**Telemetry paths:** Sysmon (LAB-001–005) or Windows Security (LAB-006) → Wazuh Agent → Wazuh Manager → Filebeat → Indexer → Dashboard.

The two virtual machines run on **Oracle VirtualBox** and communicate through a private **Host-only** network. The analyst accesses the Dashboard over HTTPS from the host. A separate NAT adapter may be enabled temporarily for downloads and updates, then disabled for isolated testing.

## Implemented and verified

- [x] Wazuh Manager, Indexer, Filebeat, and Dashboard installed and operational.
- [x] HTTPS access to Wazuh Dashboard.
- [x] Windows 11 Enterprise LTSC evaluation VM deployed.
- [x] Windows Wazuh Agent enrolled and visible as **active** (agent ID `001`).
- [x] Sysmon installed and collecting Windows process creation events (Event ID `1`).
- [x] Sysmon Operational channel configured in the Wazuh Agent.
- [x] Wazuh Threat Hunting displays alerts from the Windows agent and the Sysmon channel.
- [x] Local `whoami.exe` process creation confirmed in Sysmon.
- [x] Custom `whoami.exe` detection tested end-to-end (LAB-001, rule `100120`, level 5).
- [x] LAB-002: PowerShell `-EncodedCommand` detection validated (rule `100121`, level 7, MITRE T1059.001).
- [x] LAB-003: Registry Run key modification detected with Sysmon Event ID 13 (rule `100122`, level 8).
- [x] LAB-003: RunOnce registry value modification independently validated with rule `100122`.
- [ ] Add negative-control tests and broader edge-case coverage.
- [x] Investigation write-ups and screenshot evidence for LAB-001 through LAB-005.
- [x] LAB-004: Sysmon Event ID 3 PowerShell connection detected (rule `100123`, level 6); curl.exe negative control observed in Sysmon.
- [x] LAB-005: Scheduled task creation command detected (Sysmon Event ID 1, rule `100124`, level 8); `/Query` negative control recorded by Sysmon.
- [x] LAB-006: Windows Security 4625 authentication failures correlated by custom Wazuh rule `100150` (level 10, MITRE T1110); positive test validated on 2026-12-01.
- [x] LAB-006: Four original lab screenshots uploaded to `evidence/` and embedded in the case report.
- [x] LAB-006: Four additional Wazuh Dashboard screenshots for temporal-window and cross-user negative controls embedded in the case report.
- [x] LAB-006: Independent negative tests for count threshold (4 failures), timeframe (5 failures separated >60 s), and cross-user grouping (2+3 failures).
- [ ] Detection tuning and broader coverage.

## Initial telemetry validation

**Source:** `Microsoft-Windows-Sysmon/Operational`

**Agent:** `Win11-SOC-LAB`

**Event:** Sysmon Event ID `1` (process creation). Running `whoami.exe` produces a local process creation record with executable path, command line, and user context.

Wazuh also shows alerts originating from the Windows agent and Sysmon channel. **A local Sysmon event does not automatically imply a Wazuh alert:** a matching detection rule and the alerting threshold are required.

## Repository structure

```text
wazuh-blue-team-lab/
├── README.md
├── detections/      # XML detection rules (LAB-001–LAB-006)
├── test-cases/      # Reproducible procedures and investigation notes
└── evidence/        # Sanitized screenshots and event details
```

Architecture diagrams and deployment notes can be added as separate folders as the project develops.

## Detection engineering workflow

1. **Generate** a controlled event on the isolated endpoint.
2. **Validate** the original Windows / Sysmon event.
3. **Ingest** the event through Wazuh Agent and Manager.
4. **Detect** it with a documented, testable Wazuh rule.
5. **Investigate** the alert, recording process lineage, command line, and context.
6. **Tune** for false positives and publish sanitized evidence.

## Security notes

This is a **defensive, isolated lab**. Do not commit credentials, private keys, `client.keys`, raw configuration archives, authentication tokens, or unredacted infrastructure details. All test activity should remain within authorized lab systems.

## Validated detections

**LAB-001 — whoami.exe process creation:** [Detection rule](detections/LAB-001-whoami.xml) · [Test case and investigation notes](test-cases/LAB-001-whoami.md). Validated end-to-end on 2026-11-27 (rule `100120`, alert level 5).

**LAB-002 — PowerShell EncodedCommand:** [Detection rule](detections/LAB-002-powershell.xml) · [Test case and investigation notes](test-cases/LAB-002-powershell.md). Validated end-to-end on 2026-11-27 (rule `100121`, alert level 7, MITRE ATT&CK `T1059.001`).


**LAB-003 — Windows Run-key persistence:** [Detection rule](detections/LAB-003-runkeys.xml) · [Test case and investigation notes](test-cases/LAB-003-runkeys.md). Verified with Windows Run value `WazuhLab003Regex` on 2026-12-01 (rule `100122`, level 8, MITRE ATT&CK `T1547.001`). Run and RunOnce both validated on 2026-12-01.

**LAB-004 — Process-aware network connection:** [Detection rule](detections/LAB-004-network.xml) · [Test case and visual evidence](test-cases/LAB-004-network.md). Sysmon Event ID `3`, rule `100123`, level `6`. Positive PowerShell alert confirmed; negative curl.exe test showed no matching custom alert in the Manager query. Manager-side ingestion for curl remains to be verified for full coverage.

**LAB-005 — Scheduled Task Creation:** [Detection rule](detections/LAB-005-scheduled-tasks.xml) · [Test case and visual evidence](test-cases/LAB-005-scheduled-tasks.md). Sysmon Event ID `1`, rule `100124`, severity `8`, ATT&CK `T1053.005`. A `schtasks.exe /Create` alert was confirmed in Wazuh Dashboard. A `/Query` test was observed in Sysmon and produced no matching `100124` alert; Manager-side ingestion for that negative event has not been independently confirmed. Task absence checked on 2026-12-01: no `WazuhLab005` task returned by `Get-ScheduledTask`.

**LAB-006 — Failed Logon Correlation / Possible Brute Force:** [Custom rule XML](detections/LAB-006-failed-logon-correlation.xml) · [Test case, findings and limitations](test-cases/LAB-006-failed-logons.md). Windows Security Event ID `4625`, Wazuh base rule `60122` (level 5), custom correlation rule `100150` (level 10, ATT&CK `T1110`), five simulated failures within 60 seconds. Positive correlation observed on 2026-12-01 at 19:05:55; four screenshot evidences linked in the report; four-attempt negative control validated and evidenced, and historical JSON verifies `targetUserName = WazuhLab006`; temporal-window negative control validated on 2026-12-02 (5×4625, 5×60122, 0×100150); cross-user negative control validated on 2026-12-02 (2+3 failures, 5×60122, 0×100150). Both temporary lab accounts were disabled and verified as `Enabled=False` on 2026-12-02. Four Wazuh Dashboard screenshots for the latest temporal and cross-user negative controls are now in `evidence/` and embedded in the case report.

**Next milestone:** LAB-006 functional verification, four negative-control Dashboard screenshots, and temporary-account cleanup are complete. Optionally add the final cleanup screenshot; continue M03 controls for LAB-001–005 and portfolio improvements M04–M07. LAB-003 Run/RunOnce is clean in the inspected HKCU, LAB-005 task is absent, and Wazuh archive settings are off.

---
*Work in progress — portfolio project focused on SOC analysis, threat hunting, and detection engineering.*
