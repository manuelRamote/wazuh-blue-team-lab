# LAB-001 — Detecting `whoami.exe` with Sysmon and Wazuh

## Objective
Demonstrate end-to-end endpoint telemetry collection and a custom Wazuh alert based on **Sysmon Event ID 1 — Process Create**. This is a **controlled detection-engineering exercise**, not proof of malicious activity.

## Environment
- Wazuh Manager / Indexer / Dashboard: **4.14.10**
- Filebeat: **7.10.2**
- Endpoint: **Windows 11 Enterprise LTSC 2024 Evaluation**
- Windows Wazuh Agent: **4.14.10**, agent ID `001`, hostname `Win11-SOC-LAB`
- Sysmon installed and collecting process creation telemetry
- Isolated VirtualBox lab with private host-only networking

## Detection
Rule source: [`detections/LAB-001-whoami.xml`](../detections/LAB-001-whoami.xml)

| Field | Value |
|---|---|
| Rule ID | `100120` |
| Alert level | `5` |
| Parent rule | `61603` (Sysmon process creation) |
| Field | `win.eventdata.image` |
| Match | Executable path ending in `\whoami.exe` (case-insensitive) |

> Wazuh only produces this alert if the agent receives a matching process creation event and the custom rule is loaded. A normal `whoami.exe` execution is common and does not, by itself, indicate compromise.

## Reproduction
1. Confirm Sysmon is recording Event ID `1` on the test Windows VM.
2. Confirm Wazuh Agent is collecting the `Microsoft-Windows-Sysmon/Operational` event channel and is listed as **active** in Wazuh Dashboard.
3. Add the XML group to `/var/ossec/etc/rules/local_rules.xml` on the Manager (without duplicating the rule ID).
4. Validate the ruleset:
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   ```
5. Restart the Manager after validation:
   ```bash
   sudo systemctl restart wazuh-manager
   ```
6. Run on the **isolated Windows VM**:
   ```powershell
   whoami.exe
   ```
7. In Wazuh Dashboard → **Threat Hunting → Events**, search:
   ```text
   agent.id: "001" AND rule.id: "100120"
   ```
   Select a time range that includes the test and refresh the results.

## Visual evidence

The following images are derived from the reviewed Wazuh Dashboard screenshots, with unnecessary rows removed and visual optimization for repository display. The source PDF is retained outside GitHub.

**Sysmon process details**

![Sysmon process creation evidence](../evidence/LAB-001-sysmon-captura-original-depurada.png)

**Wazuh detection alert**

![Wazuh custom detection LAB-001](../evidence/LAB-001-wazuh-alert-captura-original.png)

## Observed results
On **2026-11-27**, Wazuh Threat Hunting displayed:
- **Agent:** `Win11-SOC-LAB`
- **Rule ID:** `100120`
- **Level:** `5`
- **Description:** `LAB-001 - Ejecucion de whoami.exe detectada mediante Sysmon`

The alert was visibly returned in the dashboard. Earlier validation also confirmed that Windows Sysmon locally produced Event ID `1` for `C:\Windows\System32\whoami.exe`.

## Limitations and tuning
- **High false-positive potential:** `whoami.exe` is a standard administrative and diagnostic utility. Alerting on every execution is useful for learning, but noisy in production.
- Potential improvements: correlate with unusual parent processes, execution user, command-line patterns, unexpected execution context, or neighboring suspicious activity.
- No malicious intent is claimed for this test.
- The 3-page dashboard event export was reviewed. A sanitized field-level evidence record is available in [evidence/LAB-001-event-details.md](../evidence/LAB-001-event-details.md). The original PDF is deliberately not committed, because it contains host-specific identifiers. No credentials or agent keys should be committed.
