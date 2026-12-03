# LAB-003 — Registry Run and RunOnce values

| Field | Verified information |
|---|---|
| Data source | Sysmon Event ID `13` (Registry Value Set) |
| Custom rule / level | `100122` / **8** |
| MITRE ATT&CK | [T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) |
| Validation | Positive Run and RunOnce tests confirmed on **2026-12-01**; Manager-ingested unrelated-registry-path negative validated on **2026-12-03** |

> **Scope:** Authorized, isolated VirtualBox testing. Observed behavior is not evidence of malicious intent.

## Objective

Identify changes to auto-start registry values associated with **MITRE ATT&CK T1547.001 — Registry Run Keys / Startup Folder**. The controlled demonstrations point current-user Run and RunOnce values to the legitimate `notepad.exe` application. No malicious software is deployed.

## Environment and telemetry

- Windows 11 Enterprise LTSC 2024 evaluation endpoint (`Win11-SOC-LAB`)
- Wazuh Agent 4.14.10, agent ID `001`
- Sysmon 15.22, forwarding `Microsoft-Windows-Sysmon/Operational`
- Wazuh Manager / Indexer / Dashboard 4.14.10 on Ubuntu Server
- VirtualBox Host-only test network

**Telemetry prerequisites**

Sysmon **Event ID 13** (`Registry value set`) must be collected. The original installation had **no custom filtering rules installed**, so Event ID 13 was initially not observed. A test Sysmon XML configuration was applied, retaining process creation events while adding filters for the registry values under `CurrentVersion\Run\` and `CurrentVersion\RunOnce\`.

An observed test event included these fields:

| Field | Observation |
|---|---|
| Event ID | `13` |
| `win.eventdata.eventType` | `SetValue` |
| `win.eventdata.image` | `PowerShell_ISE.exe` |
| `win.eventdata.targetObject` | `HKU\\...\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WazuhLab003Regex` |
| `win.eventdata.details` | `C:\\Windows\\System32\\notepad.exe` |

The registry path was observed with repeated backslash characters in the data delivered to the Wazuh rule evaluation. The deployed regex accommodates one or more backslashes between path components.

## Detection logic

[Final LAB-003 XML](../detections/LAB-003-runkeys.xml)

| Property | Value |
|---|---|
| Custom rule ID | `100122` |
| Alert level | `8` |
| Parent rule | `92300` |
| Triggering input | Sysmon Event ID 13, matched by native parent chain |
| Additional condition | `win.eventdata.targetObject` matches `Run` or `RunOnce` value path |
| MITRE ATT&CK | `T1547.001` |
| Observed process | `PowerShell_ISE.exe` |

The rule depends on the native Wazuh `92300` persistence-registry detection and narrows its result to paths ending in an auto-start value under `Run` or `RunOnce`.

## Test procedure

### Run test

1. Install the XML as `/var/ossec/etc/rules/lab003_runkeys.xml` on Wazuh Manager.
2. Validate and restart:
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   sudo systemctl restart wazuh-manager
   sudo systemctl is-active wazuh-manager
   ```
3. In the **Windows lab VM**, run in PowerShell ISE:
   ```powershell
   $runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
   New-ItemProperty -Path $runKey -Name 'WazuhLab003Regex' -Value 'C:\Windows\System32\notepad.exe' -PropertyType String -Force
   ```
4. Search the **Wazuh Dashboard → Threat Hunting → Events** for `agent.id: "001" AND rule.id: "100122"`. Use a time window covering the actual test.
5. Check on the Manager using `jq`:
   ```bash
   sudo jq -c 'select(.agent.id=="001" and .rule.id=="100122" and ((.data.win.eventdata.targetObject // "") | contains("WazuhLab003Regex"))) | {timestamp, rule_id:.rule.id, description:.rule.description}' /var/ossec/logs/alerts/alerts.json
   ```
6. **Clean up** the test value:
   ```powershell
   Remove-ItemProperty -Path $runKey -Name 'WazuhLab003Regex'
   ```
   Do not log out/reboot with the auto-start test value still configured.

### RunOnce test

The RunOnce value did not initially exist on the lab endpoint, so the first attempted test did not generate the expected registry event. After creating the missing registry key, the same detection rule triggered for `RunOnce`:

```powershell
$runOnceKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
if (-not (Test-Path -LiteralPath $runOnceKey)) {
    New-Item -Path $runOnceKey | Out-Null
}
New-ItemProperty -Path $runOnceKey -Name 'WazuhLab003RunOnce' -Value 'C:\Windows\System32\notepad.exe' -PropertyType String -Force
Get-ItemPropertyValue -Path $runOnceKey -Name 'WazuhLab003RunOnce'
```

- **Archive:** Event ID `13` with `SetValue` and a target ending in `\CurrentVersion\RunOnce\WazuhLab003RunOnce`.
- **Alert:** `100122` with description `LAB-003 - Modificacion de clave Run/RunOnce por ...PowerShell_ISE.exe`.
- **Timestamp recorded in the alert:** `2026-12-01T13:17:59.275+00:00`.
- **Outcome:** confirmed **RunOnce** detection by the same custom rule, level `8`.

**Real terminal screenshot (cropped to avoid exposing the Windows user's SID):**

![LAB-003 RunOnce custom Wazuh alert](../evidence/LAB-003-runonce-alert-evidence.png)

**Cleanup:** remove the `WazuhLab003RunOnce` value after the test. The `RunOnce` key itself may be removed *only if it was created specifically for this test and contains no other values or subkeys*. The registry cleanup and restoration of `logall_json=no` should be verified before closing the environment.

## Observed results

On **2026-12-01**, `alerts.json` contained a **new** alert with:

- **Rule ID** `100122`, severity `8`
- **Description:** `LAB-003 - Modificacion de clave Run/RunOnce por C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\PowerShell_ISE.exe`
- **Target value name:** `WazuhLab003Regex`
- **ATT&CK technique:** `T1547.001`

This validates the **Run** test value, while a later independent **RunOnce** test confirmed that the same final rule detects a modification of `WazuhLab003RunOnce` (Sysmon ID `13`, event type `SetValue`, rule `100122`, level `8`). The screenshots and archived event confirm end-to-end detection, not malicious intent or comprehensive production coverage.

### Initial detection troubleshooting

1. **Sysmon visibility:** Initial tests did not produce Event ID 13, because registry filtering was not configured. Applying a targeted Sysmon XML filter made these events available.
2. **Data ingestion:** Temporary `<logall_json>yes</logall_json>` in Wazuh Manager exposed archived Event ID 13 records. They reached the Manager with decoder `windows_eventchannel`.
3. **Rule parent selection:** Attempts chaining to `61615`, the `sysmon_event_13` group, or the `windows_eventchannel` decoder did not produce the expected custom alert. A minimal `if_sid=92300` custom rule **did** produce alert `100122` in the same environment.
4. **Regex mismatch:** Narrowing the rule with the initial exact-separator path regex suppressed the alert. Examination of the real `targetObject` representation indicated multiple backslashes. Changing path separators to `\\+` produced a new validated `100122` alert.

These are **observations from this lab**, not proof of a Wazuh product defect. The earlier attempts, one successful native `reg.exe` rule `92302` test, and the final custom alert were used to narrow the issue.

### Negative control — unrelated registry value, 2026-12-03

**Hypothesis:** the LAB-003 custom rule `100122` should not match a Sysmon **Event ID 13** when a registry value is modified outside the specific `CurrentVersion\\Run\\...` and `CurrentVersion\\RunOnce\\...` value paths.

**Telemetry preparation:** the installed Sysmon 15.22 configuration (`C:\\Users\\usuario\\sysmon-lab004.xml`, schema 4.82) was inspected with `Sysmon.exe -c`. Its active `RegistryEvent onmatch="include"` filters only covered Run and RunOnce. The original XML's hash was checked and it was **not modified**. A separate `sysmon-lab003-negative.xml` was generated by adding `<TargetObject condition="contains">\\Software\\WazuhLab003Negative\\</TargetObject>` while preserving the original process, network and registry filters. Sysmon reported `Configuration file validated` and `Configuration updated`, and the active configuration query confirmed the extra filter. Thus the negative case did **not** rely on a dropped Sysmon event.

**Controlled change:** on the Windows lab endpoint, a temporary key `HKCU:\\Software\\WazuhLab003Negative` and string value `LAB003-NEG-20261203 = Prueba negativa Wazuh LAB-003` were created via PowerShell. The Windows console showed the expected value at approximately **11:02:21 (Europe/Madrid)**.

**Manager reception:** Wazuh Manager was temporarily configured with `logall_json=yes` to capture complete received events. `/var/ossec/logs/archives/archives.json` contained this matching record (Windows SID and complete path intentionally omitted):

```json
{
  "timestamp": "2026-12-03T10:02:19.725+0000",
  "eventID": "13",
  "eventType": "SetValue",
  "image_basename": "PowerShell_ISE.exe",
  "registry_path_suffix": "Software\\WazuhLab003Negative\\LAB003-NEG-20261203",
  "details": "Prueba negativa Wazuh LAB-003"
}
```

**Custom-alert check:** a query of `/var/ossec/logs/alerts/alerts.json` for agent `001`, rule `100122`, `2026-12-03T10:02` through `10:06 UTC`, and `targetObject` containing `wazuhlab003negative` returned **no results**. A broader `100122`-only search **did** find one separate event at **10:04:47.162 UTC**, targeting `...\\CurrentVersion\\Run\\MicrosoftEdgeAutoLaunch_...`. It is an expected match **on a different registry path**, not an alert caused by the negative test. This distinction is essential: a broad search for the rule cannot distinguish the test event from unrelated genuine Run modifications.

**Cleanup confirmed:** `Remove-ItemProperty` deleted the test value; `Remove-Item` deleted its temporary key and `Test-Path` returned **`False`**. The original `sysmon-lab004.xml` was reapplied. A read-only Sysmon configuration check confirmed the original file path, original SHA-256 hash and only the original Run/RunOnce registry filters; the extra negative-test filter was absent. The Manager's `ossec.conf` backup was restored, with `logall=no` and `logall_json=no`, `wazuh-analysisd -t` returned **exit status 0**, and `wazuh-manager` was **active** after restart. The unused temporary XML may still exist on the Windows filesystem; it is no longer the active configuration.

**Scope:** this confirms one Manager-ingested negative control for the specified non-Run/RunOnce path, rather than exhaustive testing of all possible registry paths or production false-positive scenarios. The new validation is documented from actual terminal outputs; **no screenshot of this new test has yet been committed**.

## Visual evidence

### Wazuh Dashboard — Threat Hunting (diagnostic validation)

These are **authentic screenshots from Wazuh Dashboard**, captured during the first successful **minimal diagnostic rule** test using `<if_sid>92300</if_sid>`. At that time, the rule description read `LAB-003 - Prueba de deteccion de persistencia en Run Keys`. They confirm that custom rule `100122` was displayed in the web interface at **level 8**, with mapping to **MITRE ATT&CK T1547.001**. They **do not** depict the later tuned-regex or RunOnce validation; those are documented separately with Manager evidence.

**Custom rule 100122 visible in Threat Hunting:**

![LAB-003 diagnostic custom rule alert in Wazuh Threat Hunting](../evidence/LAB-003-wazuh-threat-hunting-diagnostic.png)

**Alert details and ATT&CK mapping:**

![LAB-003 diagnostic Wazuh alert details and MITRE ATT&CK](../evidence/LAB-003-wazuh-alert-mitre-diagnostic.png)

### Final rule and Manager validation

**Final custom XML rule** (real editor screenshot):

![LAB-003 XML rule after tuning](../evidence/LAB-003-rule-validated.png)

**Wazuh Manager `alerts.json`** (cropped terminal screenshot showing matched custom rule; host-specific details outside the relevant output are not published):

![LAB-003 validated alert in the Manager](../evidence/LAB-003-rule-alert-output-sanitized.png)

## Limitations and next steps

- Both **Run** and **RunOnce** modifications are verified end to end; a **2026-12-03 unrelated-path negative with confirmed Manager ingestion** is also complete. Additional non-Run paths, path representations and legitimate administration scenarios remain outside this test's scope.
- Registry auto-start entries are used legitimately by software. Production detections need tuning for signed software, trusted applications, user context, prevalence, and accompanying suspicious behavior.
- **Archiving state checked (2026-12-01):** `sudo grep -nE '<logall>|<logall_json>' /var/ossec/etc/ossec.conf` returned `<logall>no</logall>` and `<logall_json>no</logall_json>` (lines 11–12). No change is necessary for these settings. The check confirms configured values, not an independently observed service restart at the time of this check.
- **Run/RunOnce cleanup check (2026-12-01):** a follow-up `HKCU` PowerShell query using `(Get-Item -LiteralPath $key).GetValueNames()` reported `SIN VALORES DE LABORATORIO` for `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run` when filtering `WazuhLab003*`, and `CLAVE NO EXISTENTE` for `...\RunOnce`. This confirms **no remaining matching values in the queried account's HKCU**; it does not prove the registry keys/values were deleted by a specific command or audit other user profiles.
- Avoid committing raw archived event JSON with lab-specific SIDs, usernames, process GUIDs, IP addresses, or passwords.

## Cleanup and evidence handling

The Run test procedure includes removal of `WazuhLab003Regex`, and the RunOnce test documents cleanup requirements. **Verified 2026-12-01:** enumeration of matching values found no `WazuhLab003*` entries under the queried account's `HKCU` Run path; the RunOnce key was absent. **Verified 2026-12-03:** the separate negative-test `HKCU:\Software\WazuhLab003Negative` key was deleted (`Test-Path=False`), original Sysmon XML filters and hash restored, and Manager configuration returned to `logall=no`, `logall_json=no` with ruleset test exit 0 and service active. This check does not claim every Windows profile was audited.
