# LAB-001 — Sanitized event evidence

**Source:** Wazuh Dashboard event details exported as a 3-page PDF on 2026-11-27. The original export was reviewed locally and is **not committed**, because it contains lab-specific identifiers and host information.

This is a **curated transcription of relevant observed fields**, not a raw event export or a screenshot.

## Detection details

| Field | Observed value |
|---|---|
| Timestamp (Dashboard local time) | 2026-11-27 12:33:54.190 |
| Event UTC time | 2026-11-27 11:33:51.820 |
| Agent | `Win11-SOC-LAB` |
| Agent ID | `001` |
| Event channel | `Microsoft-Windows-Sysmon/Operational` |
| Sysmon Event ID | `1` — Process Create |
| Provider | `Microsoft-Windows-Sysmon` |
| Decoder | `windows_eventchannel` |
| Rule ID | `100120` |
| Rule level | `5` |
| Rule description | `LAB-001 - Ejecucion de whoami.exe detectada mediante Sysmon` |
| Fired times | `1` |
| Process | `C:\Windows\System32\whoami.exe` |
| Command line | `"C:\WINDOWS\system32\whoami.exe"` |
| Process ID | `1696` |
| Parent image | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell_ise.exe` |
| Parent process ID | `6480` |
| Integrity level | `High` |
| User | `<local-lab-user>` (redacted) |

## Process lineage

```text
powershell_ise.exe (PID 6480)
    └── whoami.exe (PID 1696)
            └── Wazuh rule 100120 (level 5)
```

## Interpretation

The detected command was intentionally executed by the lab operator. Its process ancestry and elevated integrity context were recorded by Sysmon and forwarded through the Wazuh agent. The alert validates the detection pipeline, **not an intrusion**.

A production-grade detection should not treat every `whoami.exe` execution as malicious. Future tuning could consider parent/child context, user role, execution frequency, session context, or correlation with other suspicious activity.

## Redaction decisions

The original PDF also included a private IP address, account name, process GUIDs, logon identifiers, hash values, and raw log payload. Those values have been omitted or generalized here. No passwords, keys, or sensitive configuration were copied.
