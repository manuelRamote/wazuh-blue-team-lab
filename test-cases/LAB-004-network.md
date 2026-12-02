# LAB-004 — PowerShell network connection

| Field | Verified information |
|---|---|
| Data source | Sysmon Event ID `3` (Network Connection) |
| Custom rule / level | `100123` / **6** |
| MITRE ATT&CK | Not assigned; lab HTTPS connection alone is not malicious |
| Validation | Positive test confirmed on **2026-12-01** with original rule; **2026-12-02** basename matching was tightened and checked synthetically, with live revalidation pending. `curl.exe` Manager ingestion remains unverified |

> **Scope:** Authorized, isolated VirtualBox testing. Observed behavior is not evidence of malicious intent.

## Objective

Use **Sysmon Event ID 3 (Network connection)** to identify processes initiating network connections, then alert only on PowerShell-family executables connecting over **TCP to `192.168.56.10:443`**, an intentionally limited endpoint in the isolated lab.

**Important:** The observed traffic is authorized, benign test traffic to a Wazuh Dashboard. It does **not** indicate a compromise or an inherently suspicious destination. The exercise demonstrates process-aware network filtering.

## Environment and telemetry

- Windows 11 Enterprise LTSC 2024 evaluation (`Win11-SOC-LAB`)
- Wazuh Agent 4.14.10; agent ID `001`
- Sysmon 15.22 — `Microsoft-Windows-Sysmon/Operational`
- Ubuntu Server Wazuh Manager / Indexer / Dashboard 4.14.10
- VirtualBox Host-only network (`192.168.56.102` → `192.168.56.10`)

### Sysmon collection configuration

Sysmon Event ID 3 was initially disabled. We updated its XML configuration, while retaining the existing process-creation and Run/RunOnce registry filters:

```xml
<Sysmon schemaversion="4.82">
  <HashAlgorithms>sha256</HashAlgorithms>
  <EventFiltering>
    <ProcessCreate onmatch="exclude" />
    <RegistryEvent onmatch="include">
      <TargetObject condition="contains">\CurrentVersion\Run\</TargetObject>
      <TargetObject condition="contains">\CurrentVersion\RunOnce\</TargetObject>
    </RegistryEvent>
    <NetworkConnect onmatch="include">
      <DestinationIp condition="is">192.168.56.10</DestinationIp>
    </NetworkConnect>
  </EventFiltering>
</Sysmon>
```

The Windows administrator applied the configuration with `C:\Windows\Sysmon.exe -c <config.xml>`, then confirmed **Network connection: enabled**.

This Sysmon filter records **any matching process** that connects to the lab server. The Wazuh rule below applies a narrower process condition.

## Detection logic

[LAB-004 rule XML](../detections/LAB-004-network.xml)

| Property | Value |
|---|---|
| Rule ID | `100123` |
| Level | `6` |
| Parent rule | `61605` (Sysmon Event ID 3) |
| Process filter | Full executable basename after a Windows path separator: `powershell.exe`, `powershell_ise.exe`, or `pwsh.exe` |
| Network protocol | TCP |
| Destination | `192.168.56.10` |
| Destination port | `443` |
| Description | `LAB-004 - Conexion HTTPS iniciada por PowerShell hacia servidor del laboratorio` |

**Static hardening (2026-12-02):** The process-image regex now requires a Windows path separator immediately before the executable basename. The previous suffix-only regex could also match a different executable such as `C:\\Temp\\notpowershell.exe`. A synthetic negative fixture has been added for that name. **The revised XML has not yet been revalidated on the running Wazuh Manager**; the real positive alert documented below was generated before this improvement.

No MITRE ATT&CK technique is assigned: a simple HTTPS connection by PowerShell, without further context, does not justify a specific malicious-technique classification.

## Test procedure

### Positive: PowerShell connection

1. Install the XML as `/var/ossec/etc/rules/lab004_network.xml` on Ubuntu Server.
2. Validate and restart the Manager:
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   sudo systemctl restart wazuh-manager
   sudo systemctl is-active wazuh-manager
   ```
3. In **PowerShell ISE** on the Windows lab endpoint, run:
   ```powershell
   Test-NetConnection -ComputerName 192.168.56.10 -Port 443
   ```
4. Check for `TcpTestSucceeded: True`, a Sysmon **Event ID 3**, and search Wazuh Dashboard → **Threat Hunting → Events**:
   ```text
   agent.id: "001" AND rule.id: "100123"
   ```

### Negative control: curl.exe

The same destination was accessed with `curl.exe`, which is **not** in the PowerShell process allowlist for this rule:

```powershell
curl.exe --noproxy "*" --silent --show-error --head --insecure https://192.168.56.10/
```

The server responded **HTTP 302 Found**, showing that the HTTPS service responded. A subsequent test was performed to obtain a Sysmon Event ID 3 record.

The Windows **Sysmon Event ID 3** showed:

- `Image` ending in `C:\Windows\System32\curl.exe`
- `Protocol: tcp`
- `DestinationIp: 192.168.56.10`
- `DestinationPort: 443`
- `Initiated: true`

**Actual Windows Sysmon event (local username and process GUID redacted):**

![LAB-004 curl.exe Sysmon network event](../evidence/LAB-004-sysmon-curl-negative-sanitized.png)

A Manager query for rule `100123` with `image` ending in `curl.exe` returned **no results**:

```bash
sudo jq -c '
  select(
    .agent.id == "001" and
    .rule.id == "100123" and
    ((.data.win.eventdata.image // "") |
      ascii_downcase | endswith("curl.exe"))
  ) |
  {
    timestamp: .timestamp,
    rule_id: .rule.id,
    image: .data.win.eventdata.image
  }
' /var/ossec/logs/alerts/alerts.json
```

**Actual query output (zero matching alerts):**

![LAB-004 query showing no curl.exe matches for rule 100123](../evidence/LAB-004-no-curl-alerts.png)

**Interpretation:** The positive case alerted and the negative case did not. This is consistent with the intended process filter. For stronger coverage evidence, also verify that the *curl* Event ID 3 reached the Wazuh Manager (for example with temporarily enabled event archiving or another sanctioned telemetry search). An empty alert query alone is not proof of Manager ingestion.

## Observed results

**Observed positive event:**

| Field | Observation |
|---|---|
| Wazuh rule | `100123` |
| Alert level | `6` |
| Windows agent | `Win11-SOC-LAB` |
| Sysmon Event | `3` |
| Executable | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell_ise.exe` |
| Source IP | `192.168.56.102` |
| Destination IP | `192.168.56.10` |
| Destination port | `443` |
| Source port | `49712` |
| Protocol | `tcp` |
| Initiated | `true` |
| Wazuh alert time (Dashboard) | 2026-12-01 17:53:57.887 |

The `curl.exe` negative-control evidence and its ingestion limitations are recorded in the test procedure above. The additional spoofed-executable negative test is a **Python synthetic field-contract test only**, not a Windows/Wazuh end-to-end negative.

## Visual evidence

**Real Wazuh Dashboard — custom alert in Threat Hunting:**

![LAB-004 positive alert shown in Wazuh Threat Hunting](../evidence/LAB-004-wazuh-threat-hunting.png)

**Wazuh alert rule information:**

![LAB-004 rule 100123 severity 6 details](../evidence/LAB-004-wazuh-rule-details.png)

**Wazuh Event ID 3 fields (identifiers redacted):**

![LAB-004 Wazuh network event with process and TCP destination](../evidence/LAB-004-wazuh-network-event-sanitized.png)

## Limitations and next steps

- Only **one authorized destination** was tested; this is a learning rule, not a general PowerShell C2 detector.
- Network connections to other hosts are not collected by this Sysmon configuration. Absence of an alert does not mean a process had no network activity.
- A TCP connection to port 443 does **not** prove HTTPS was successfully negotiated or that data was exfiltrated.
- A benign PowerShell operation can be flagged; investigate process ancestry, command line, destination reputation, user context, prevalence, and accompanying actions before escalating.
- **After the 2026-12-02 executable-name filter adjustment, redeploy and revalidate the updated rule on the isolated Wazuh lab** (positive `powershell_ise.exe`/`pwsh.exe` plus negative name-prefix case) before claiming this exact revision passed end to end.
- Possible future work: observe alternate endpoints, test negative conditions (wrong port/IP), verify Manager-side ingestion for curl, and extend investigation with PowerShell process-creation telemetry.
- Screenshots are from actual Windows and Wazuh lab sessions; local username/process GUID values were redacted rather than recreating the interface.

## Cleanup and evidence handling

The connection test accessed the existing authorized Wazuh Dashboard on a private Host-only network and did not add persistent user accounts or scheduled tasks. Sysmon network-connection filtering was adjusted for this lab; review or restore that filter before reusing the VM for a different exercise. Screenshots omit local identifiers as described above.
