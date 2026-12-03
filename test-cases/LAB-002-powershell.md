# LAB-002 — PowerShell EncodedCommand

| Field | Verified information |
|---|---|
| Data source | Sysmon Event ID `1` (Process Create) |
| Custom rule / level | `100121` / **7** |
| MITRE ATT&CK | [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/) |
| Validation | Positive end-to-end test **2026-11-27**; Manager-confirmed plain-PowerShell negative **2026-12-03** |

> **Scope:** Authorized, isolated VirtualBox testing. Observed behavior is not evidence of malicious intent.

## Objective

Detect when `powershell.exe` (or `pwsh.exe`) launches with the `-EncodedCommand` or `-enc` switch. This is a useful **investigation signal**, not a stand-alone indicator of malicious behavior.

## Environment and telemetry

- Wazuh 4.14.10 (Manager / Indexer / Dashboard)
- Wazuh Agent 4.14.10 on Windows 11 Enterprise LTSC 2024 Evaluation, test agent `001`
- Sysmon process creation **Event ID 1**, ingested through `Microsoft-Windows-Sysmon/Operational`
- Private VirtualBox host-only network

## Detection logic

[Rule XML](../detections/LAB-002-powershell.xml)

| Property | Value |
|---|---|
| Rule ID | `100121` |
| Level | `7` |
| Parent Wazuh rule | `61603` (Sysmon process creation) |
| Target executable | `win.eventdata.image` ending in `powershell.exe` or `pwsh.exe` |
| Command-line condition | `win.eventdata.commandLine` containing `-enc` or `-EncodedCommand` preceded/followed by whitespace |
| MITRE ATT&CK | `T1059.001` — PowerShell |
| Tactic shown in the alert | Execution |

## Test procedure

**On the Wazuh Manager**: save the rule as `/var/ossec/etc/rules/lab002_powershell.xml`, validate it, and reload the Manager only after validation:

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
```

**On the lab Windows VM**: from PowerShell, prepare and execute a harmless payload that only prints a marker. Windows PowerShell expects `-EncodedCommand` input as Base64 of UTF-16LE:

```powershell
$comando = 'Write-Output "LAB-002-Wazuh"'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($comando))
powershell.exe -NoProfile -EncodedCommand $encoded
```

Expected console output:

```text
LAB-002-Wazuh
```

**In Wazuh Dashboard → Threat Hunting → Events**: select a time range that covers the test, then search:

```text
agent.id: "001" AND rule.id: "100121"
```

## Observed results

On **2026-11-27**, the lab generated an alert with:

| Observed field | Value |
|---|---|
| Agent | `Win11-SOC-LAB` |
| Rule ID | `100121` |
| Rule level | `7` |
| Description | `LAB-002 - PowerShell ejecutado con EncodedCommand` |
| Process image | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Process parent | `powershell_ise.exe` |
| Process ID / Parent PID | `4348` / `6480` |
| Integrity level | `High` |
| Command-line indicator | `-NoProfile -EncodedCommand` followed by a Base64-encoded string |
| MITRE ATT&CK | `T1059.001` — PowerShell; tactic: Execution |
| Alert timestamp (Dashboard local time) | 2026-11-27 13:24:30.010 |

The test PowerShell session printed `LAB-002-Wazuh`. The Wazuh event included the command-line argument, source process and parent relationship. These observations confirm the telemetry-to-alert path for the test.

## Visual evidence

The following screenshots are taken from the **real lab execution and Wazuh Dashboard**, not a simulated interface. The Sysmon event image has selected values redacted (IP, hashes, logon identifiers, user and process GUIDs), while preserving the original field names, process ancestry, and `-EncodedCommand` argument.

### 1. Controlled PowerShell execution
The test command encodes a harmless `Write-Output` statement and displays `LAB-002-Wazuh`.

![LAB-002 benign EncodedCommand execution](../evidence/LAB-002-powershell-encodedcommand-console.png)

### 2. Alert in Wazuh Threat Hunting
The Windows test agent generates the alert for custom rule `100121` at level `7`.

![LAB-002 alert in Threat Hunting](../evidence/LAB-002-threat-hunting-overview.png)

### 3. Sysmon process creation details
The event shows `powershell.exe`, the `-EncodedCommand` parameter, `powershell_ise.exe` as parent process, and integrity level `High`. Fields not needed for this exercise are redacted.

![LAB-002 sanitized Sysmon process creation](../evidence/LAB-002-sysmon-event-depurado.png)

### 4. Custom rule and MITRE ATT&CK mapping
The alert identifies rule `100121`, severity `7` and technique `T1059.001` (PowerShell) under the Execution tactic.

![LAB-002 Wazuh rule and MITRE mapping](../evidence/LAB-002-wazuh-alert-details.png)

### Negative-control check — plain PowerShell (2026-12-02)

**Windows source-event verification confirmed:** On the `Win11-SOC-LAB` endpoint, a benign `powershell.exe -NoProfile -Command 'Write-Output "LAB002-NEGATIVE-20261202"'` invocation returned the marker and created a **Sysmon Event ID 1** at **2026-12-02 19:00:07 (endpoint-local time)**. The Sysmon search was scoped from the command start time and matched the marker in the event message.

**Manager-side search (2026-12-02):** Read-only query of `/var/ossec/logs/alerts/2026/Dec/ossec-alerts-02.json` for agent `Win11-SOC-LAB`, UTC **17:58:00–18:05:00**, custom rule `100121` or marker `LAB002-NEGATIVE-20261202`, returned **no matches among parseable JSON records**. A separate per-line `jq` check found **one invalid JSON line** somewhere in the daily file. The reported malformed line **244** was inspected with a read-only `awk` substring check (length **2,211 characters**): it contains **neither** `LAB002-NEGATIVE-20261202` **nor** `100121`. Its JSON syntax remains invalid and no full content was disclosed. This removes those two textual matches from that line but is **not** proof of complete ingestion or an exhaustive no-alert assertion. Additionally, `logall=no` and `logall_json=no` mean absence from `alerts.json` cannot establish receipt of the individual Sysmon event. **Status: Windows source confirmed; no matching parsed alert observed; identified malformed line contains neither test marker nor custom rule ID; Manager ingestion and the cause of the malformed JSON remain unresolved.**


### Manager-confirmed negative control — 2026-12-03

On the isolated Windows endpoint, a benign `powershell.exe -NoProfile -NonInteractive -Command "Write-Output 'LAB002-NEG-20261203'"` command was executed at approximately **10:39:31 Europe/Madrid** (09:39:31 UTC). With `logall_json` **temporarily enabled**, Wazuh Manager `/var/ossec/logs/archives/archives.json` recorded the corresponding Sysmon **Event ID 1** for agent `001`:

| Field | Verified value |
|---|---|
| Wazuh archived event time | `2026-12-03T09:39:32.594+0000` |
| Sysmon Event ID | `1` |
| Process image | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Relevant command | `powershell.exe -NoProfile -NonInteractive -Command "Write-Output 'LAB002-NEG-20261203'"` |
| Expected custom rule to remain absent | `100121` |

A separate search of Manager `/var/ossec/logs/alerts/alerts.json` for agent `001`, rule `100121`, and the **09:39–09:42 UTC** test interval returned **no matching entries**. This confirms Manager-side receipt of the source event without that custom alert in the checked window. The result is a scoped negative control, not a claim that the rule can never generate false positives.

The original Manager configuration was then restored with `<logall>no</logall>` and `<logall_json>no</logall_json>`. `wazuh-analysisd -t` returned exit status **0**, and after restart the `wazuh-manager` service reported `active` (2026-12-03). The selected evidence is from the live lab console; no new screenshot has been uploaded to GitHub for this check.

## Limitations and next steps

- **EncodedCommand is not inherently malicious**. Legitimate automation, administration, orchestration, and scripts can also use it.
- This introductory regex covers `-enc` and `-EncodedCommand` but not every PowerShell parameter abbreviation or spacing/quoting variation. It should not be treated as comprehensive detection coverage.
- Proposed improvements include pairing with unusual parent processes, execution context, signer information, specific decoded content, and temporal correlations with other alerts.
- MITRE mapping describes the observed execution technique; it does not mean the test was an attack.

## Cleanup and evidence handling

The original screenshots remain outside the repository. Public-facing evidence is cropped or redacted where appropriate, and no secret material or authentication keys are committed. This is a controlled benign test, not an actual intrusion.

The controlled test only executed a harmless output command; no persistent Windows object was created by this test.
