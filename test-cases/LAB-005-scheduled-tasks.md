# LAB-005 — Scheduled task creation with schtasks.exe

| Field | Verified information |
|---|---|
| Data source | Sysmon Event ID `1` (Process Create) |
| Custom rule / level | `100124` / **8** |
| MITRE ATT&CK | [T1053.005 — Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) |
| Validation | Positive **2026-12-01**; Manager-confirmed `/Query` negative **2026-12-03** |

> **Scope:** Authorized, isolated VirtualBox testing. Observed behavior is not evidence of malicious intent.

## Objective

Detect the creation **attempt** of a Windows scheduled task from the command-line utility `schtasks.exe /Create`. This is a practical introduction to the persistence technique [MITRE ATT&CK T1053.005 — Scheduled Task](https://attack.mitre.org/techniques/T1053/005/), not evidence of malicious activity.

The demonstration creates a harmless task named `WazuhLab005` that would run Windows Notepad on user logon. No malware or external payload is involved. The scheduled task must be deleted after testing.

## Environment and telemetry

- Windows 11 Enterprise LTSC 2024 evaluation endpoint (`Win11-SOC-LAB`)
- Wazuh Agent 4.14.10, agent ID `001`
- Sysmon 15.22 — `Microsoft-Windows-Sysmon/Operational`
- Wazuh Manager / Indexer / Dashboard 4.14.10 on Ubuntu Server
- VirtualBox Host-only network
- Data source: Sysmon Event ID `1` (Process Creation)

## Detection logic

[Final LAB-005 rule XML](../detections/LAB-005-scheduled-tasks.xml)

| Property | Value |
|---|---|
| Rule ID | `100124` |
| Severity | `8` |
| Wazuh parent rule | `61603` (Sysmon process creation) |
| Executable condition | `win.eventdata.image` ends in `schtasks.exe` |
| Argument condition | `win.eventdata.commandLine` contains standalone `/Create` |
| MITRE ATT&CK | `T1053.005` — Scheduled Task |
| Alert description | `LAB-005 - Creacion de tarea programada mediante schtasks.exe` |

This is a **command-line process detection**. Sysmon Event ID 1 does **not** by itself prove that the task was successfully registered. The separate `schtasks.exe` success message and the Task Scheduler query verified success in the test environment.

## Test procedure

### Positive: create a benign task

1. Place the XML on the Wazuh Manager at `/var/ossec/etc/rules/lab005_scheduled_tasks.xml`, then validate and restart:

   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   sudo systemctl restart wazuh-manager
   sudo systemctl is-active wazuh-manager
   ```

2. On the isolated Windows endpoint, in PowerShell ISE, create the task:

   ```powershell
   schtasks.exe /Create /TN "WazuhLab005" /TR "C:\Windows\System32\notepad.exe" /SC ONLOGON /F
   ```

3. Confirm that Windows reports successful creation, then inspect its definition:

   ```powershell
   schtasks.exe /Query /TN "WazuhLab005" /FO LIST /V
   ```

4. In the Sysmon Operational log, find the Event ID `1` with `schtasks.exe /Create` in its command line.
5. In **Wazuh Dashboard → Threat Hunting → Events**, search with a time window covering this test:

   ```text
   agent.id: "001" AND rule.id: "100124"
   ```

### Negative control: query rather than create

In Windows PowerShell ISE, the following command queried the task without creating a new one:

```powershell
schtasks.exe /Query /TN "WazuhLab005" /FO LIST
```

The test generated a separate **Sysmon Event ID 1**, including:

- `Image: C:\Windows\System32\schtasks.exe`
- `CommandLine` containing `/Query /TN WazuhLab005 /FO LIST`
- No `/Create` switch

**Actual Windows Sysmon Event ID 1 for the negative test** (process GUID and account fields omitted):

![LAB-005 Sysmon negative-control event](../evidence/LAB-005-sysmon-query-negative-sanitized.png)

A Manager query looking for the custom alert rule combined with `/query` produced no results:

```bash
sudo jq -c '
  select(
    .agent.id == "001" and
    .rule.id == "100124" and
    ((.data.win.eventdata.commandLine // "") |
      test("(?i)/query"))
  ) |
  {
    timestamp: .timestamp,
    rule_id: .rule.id,
    commandLine: .data.win.eventdata.commandLine
  }
' /var/ossec/logs/alerts/alerts.json
```

**Actual Manager query, with no matching alert:**

![LAB-005 query showing zero /Query alerts](../evidence/LAB-005-no-query-alerts.png)

**Historical interpretation (2026-12-01):** the positive test was observed in Wazuh and the initial negative `/Query` case was seen locally in Sysmon, without independent Manager-ingestion evidence at that time. A **new** `/Query` control was run and confirmed on the Manager on **2026-12-03**, as detailed below.


### Manager-confirmed negative control — 2026-12-03

On the isolated Windows endpoint, a benign `schtasks.exe /Query /FO TABLE` command was executed at approximately **10:39:31 Europe/Madrid** (09:39:31 UTC). With `logall_json` **temporarily enabled**, Wazuh Manager `/var/ossec/logs/archives/archives.json` recorded the corresponding Sysmon **Event ID 1** for agent `001`:

| Field | Verified value |
|---|---|
| Wazuh archived event time | `2026-12-03T09:39:32.608+0000` |
| Sysmon Event ID | `1` |
| Process image | `C:\Windows\System32\schtasks.exe` |
| Relevant command | `schtasks.exe /Query /FO TABLE` |
| Expected custom rule to remain absent | `100124` |

A separate search of Manager `/var/ossec/logs/alerts/alerts.json` for agent `001`, rule `100124`, and the **09:39–09:42 UTC** test interval returned **no matching entries**. This confirms Manager-side receipt of the source event without that custom alert in the checked window. The result is a scoped negative control, not a claim that the rule can never generate false positives.

The original Manager configuration was then restored with `<logall>no</logall>` and `<logall_json>no</logall_json>`. `wazuh-analysisd -t` returned exit status **0**, and after restart the `wazuh-manager` service reported `active` (2026-12-03). The selected evidence is from the live lab console; no new screenshot has been uploaded to GitHub for this check.

## Observed results

On **2026-12-01**, Wazuh displayed one matching alert:

| Field | Observation |
|---|---|
| Wazuh rule | `100124` |
| Severity | `8` |
| Agent | `Win11-SOC-LAB` |
| Process | `C:\Windows\System32\schtasks.exe` |
| Command-line switch | `/Create` |
| Test task | `WazuhLab005`, action `C:\Windows\System32\notepad.exe`, trigger `ONLOGON` |
| Parent process | `PowerShell_ISE.exe` |
| MITRE ATT&CK | `T1053.005` — Scheduled Task |
| Alert time in Wazuh Dashboard | 2026-12-01 18:16:53.321 |

## Visual evidence

**Windows creation reported success:**

![LAB-005 task creation successful](../evidence/LAB-005-task-create-success.png)

**Wazuh Threat Hunting — rule `100124` with severity `8`:**

![LAB-005 custom rule detected in Threat Hunting](../evidence/LAB-005-wazuh-threat-hunting.png)

**Wazuh Dashboard — severity and MITRE ATT&CK panel:**

![LAB-005 Threat Hunting MITRE dashboard](../evidence/LAB-005-wazuh-dashboard-mitre.png)

**Actual Sysmon process fields, with unrelated identifiers omitted:**

![LAB-005 Wazuh process evidence sanitized](../evidence/LAB-005-wazuh-sysmon-process-sanitized.png)

**Alert metadata and mapped technique:**

![LAB-005 rule and MITRE ATT&CK metadata](../evidence/LAB-005-wazuh-rule-mitre.png)

## Limitations and next steps

- The rule detects `schtasks.exe /Create`, not every way to register a scheduled task (PowerShell cmdlets, Task Scheduler UI, COM, etc.).
- It can match legitimate administrative activity. Review initiator, parent process, requested task action, target user, and organizational context.
- Because this relies on process-creation telemetry, it can detect an attempted creation even when task registration fails.
- Consider a second signal from Windows Task Scheduler Operational logs or Security event `4698` (where properly configured) to prove task registration.
- Additional switches and creation mechanisms remain untested. The `schtasks.exe /Query` negative was confirmed to reach the Manager on 2026-12-03.
- Evidence screenshots are real UI captures. Irrelevant GUID, hash, and account details have been cropped rather than fabricating a UI.

## Cleanup and evidence handling

The `/Create` command adds a persistent task. **Do not log out or restart while leaving the test task enabled.** After generating the evidence, remove it in the Windows lab:

```powershell
schtasks.exe /Delete /TN "WazuhLab005" /F
schtasks.exe /Query /TN "WazuhLab005"
```

The second command should report that the task cannot be found. **Cleanup check performed on 2026-12-01:** an administrator ran `Get-ScheduledTask -TaskName 'WazuhLab005' -ErrorAction SilentlyContinue` on the Windows lab endpoint; it returned no matching task. The test task is therefore **not present in the current Task Scheduler listing**. The exact deletion action was not recorded, so no deletion command is claimed to have been executed.
