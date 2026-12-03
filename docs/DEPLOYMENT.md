# Reproducing the Wazuh Blue Team Lab (M04)

**Audience:** SOC analysts and detection engineers rebuilding the **LAB-001–006** telemetry and rule pipeline in an **authorized, isolated virtual environment**.

> **Status:** Reference configuration and deployment procedure, assembled from the observed lab setup and official documentation. The configurations have not yet been independently deployed from scratch on a second set of VMs. The original, working lab should not be reinstalled merely to follow this guide.

## 1. Architecture and tested versions

The original lab ran these components:

| Layer | Lab implementation | Observed version / note |
|---|---|---|
| Hypervisor | Oracle VirtualBox, two VMs, Host-only network | Windows and Ubuntu communicate over private IP space |
| Endpoint | Windows 11 Enterprise LTSC 2024 Evaluation, `Win11-SOC-LAB` | Example lab address `192.168.56.102` |
| Telemetry | Microsoft Sysinternals Sysmon | **15.22**; Operational channel |
| Agent | Wazuh Windows agent | **4.14.10**, agent `001` |
| Server | Ubuntu `SOC-Wazuh-Server` | Wazuh Manager **4.14.10** |
| Storage/UI | Wazuh Indexer + Dashboard | **4.14.10** |
| Alert forwarder | Filebeat | **7.10.2** |
| Lab manager IP | Server-side Host-only interface | `192.168.56.10` in the observed LAB-004 tests |

**Version caveat:** the Wazuh website's **current 4.14-series installer** may install a later 4.14.x maintenance release. The tested results in this repository were obtained with **4.14.10**. Reproducing those exact package versions may require retrieving the matching packages instead of accepting the latest 4.14.x. Never silently claim a later version was tested; check parent rule IDs and event fields after any version change.

### Traffic and components

| Flow | Port | Purpose |
|---|---|---|
| Windows Wazuh agent → Manager | **TCP 1514** | Wazuh agent event communication |
| Windows Wazuh agent → enrollment service | **TCP 1515** (default) | Enrollment, if enabled |
| Analyst browser → Wazuh Dashboard | **TCP 443** in this lab | HTTPS dashboard access |
| Filebeat → Wazuh Indexer | **TCP 9200** in a typical local deployment | Indexer HTTPS connection; often local to the Ubuntu VM |

Restrict access to the private Host-only network. Do not expose indexer credentials, the Wazuh API, or the enrollment service to untrusted networks. NAT, if required for package downloads/updates, is optional and separate from the traffic path being demonstrated.

## 2. File map

| Repository file | Where it is used | Notes |
|---|---|---|
| [`config/sysmon-minimal.xml`](../config/sysmon-minimal.xml) | **Windows** Sysmon configuration | Example designed to generate IDs **1, 3, 13** needed by LAB-001–005 |
| [`config/wazuh-agent-eventchannels.example.xml`](../config/wazuh-agent-eventchannels.example.xml) | **Windows** Wazuh Agent `ossec.conf` | **Example only**: merge the `<localfile>` blocks; never replace the whole installed config |
| [`detections/LAB-001-whoami.xml`](../detections/LAB-001-whoami.xml) | **Ubuntu** Wazuh custom rules | Rule **100120**, Sysmon 1 |
| [`detections/LAB-002-powershell.xml`](../detections/LAB-002-powershell.xml) | **Ubuntu** Wazuh custom rules | Rule **100121**, Sysmon 1 |
| [`detections/LAB-003-runkeys.xml`](../detections/LAB-003-runkeys.xml) | **Ubuntu** Wazuh custom rules | Rule **100122**, Sysmon 13 |
| [`detections/LAB-004-network.xml`](../detections/LAB-004-network.xml) | **Ubuntu** Wazuh custom rules | Rule **100123**, Sysmon 3 |
| [`detections/LAB-005-scheduled-tasks.xml`](../detections/LAB-005-scheduled-tasks.xml) | **Ubuntu** Wazuh custom rules | Rule **100124**, Sysmon 1 |
| [`detections/LAB-006-failed-logon-correlation.xml`](../detections/LAB-006-failed-logon-correlation.xml) | **Ubuntu** Wazuh custom rules | Rule **100150**, Windows Security 4625 via native rule 60122 |

Rule files are **standalone Wazuh `<group>` blocks** for the Manager; they are not Sysmon rules. Rules may be installed under separate filenames in `/var/ossec/etc/rules/`. On the original lab, some definitions were placed in `local_rules.xml` instead. **Install each rule ID exactly once**: do not copy it a second time if it already exists in `local_rules.xml` or another custom rules file.

## 3. Fresh Ubuntu server and Wazuh installation

**Only for a new VM. Never run the Wazuh installation assistant against the already operational `SOC-Wazuh-Server`.**

1. Prepare an Ubuntu Server VM compatible with the Wazuh installation guide. Assign an address reachable over VirtualBox Host-only networking; in the original lab the Manager-side address was `192.168.56.10`.
2. Consult Wazuh's [official all-in-one Quickstart](https://documentation.wazuh.com/current/quickstart.html). It covers Manager, Indexer, Dashboard and Filebeat, including their TLS certificates and initial credentials. Follow the installer compatible with the **version you explicitly choose**, rather than assuming it will install the historical 4.14.10 build.
3. Save setup passwords and certificates **outside this repository** and outside any screenshot intended for publication. The installation assistant generates credential material; do not commit it.
4. After the installation, check from the Ubuntu console:

   ~~~bash
   sudo systemctl is-active wazuh-indexer wazuh-manager filebeat wazuh-dashboard
   sudo /var/ossec/bin/wazuh-analysisd -t
   sudo filebeat test output
   ~~~

   Expected: all four services report `active`, the analysis configuration test succeeds, and Filebeat authenticates and reaches the indexer. A `401 Unauthorized` means Filebeat still needs valid indexer credentials; it is **not** a passing test.

5. Access the Dashboard on the lab's HTTPS endpoint, typically `https://<WAZUH_MANAGER_IP>/`. The real lab used **TCP 443**. Certificates must be configured and trusted appropriately; do not embed passwords in README or images.

## 4. Fresh Windows endpoint, Sysmon and agent

**Run these tasks as a Windows administrator on a disposable test VM.** A Sysmon installation and Wazuh Agent enrollment modify Windows services and persist across reboots.

### 4.1 Install or configure Sysmon

1. Download Sysmon from the official [Microsoft Sysinternals page](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon). The original VM used **Sysmon 15.22**; confirm the executable and schema supported on the version being installed.
2. Place [`sysmon-minimal.xml`](../config/sysmon-minimal.xml) on the **Windows VM**, for example as `C:\Lab\sysmon-minimal.xml`.
3. If Sysmon is **not installed**, install it using the actual executable name (for example `Sysmon64.exe`):

   ~~~powershell
   .\Sysmon64.exe -accepteula -i C:\Lab\sysmon-minimal.xml
   ~~~

   If Sysmon is **already installed**, do **not** install it again. Back up or export the existing Sysmon configuration first, then apply this reference file only after review:

   ~~~powershell
   .\Sysmon64.exe -c C:\Lab\sysmon-minimal.xml
   ~~~

   The executable on the original VM may be named `Sysmon.exe` rather than `Sysmon64.exe`. Use the one that actually exists. To inspect supported options or the current schema, use its help and `-s` options.

4. Verify the Sysmon channel and a harmless process creation event:

   ~~~powershell
   Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational'
   whoami.exe
   Get-WinEvent -FilterHashtable @{
       LogName   = 'Microsoft-Windows-Sysmon/Operational'
       Id        = 1
       StartTime = (Get-Date).AddMinutes(-10)
   } -MaxEvents 5 | Select-Object TimeCreated, Id, ProviderName
   ~~~

**Read-only verification against the working VM (2026-12-02):** `Get-CimInstance Win32_Service` confirmed `Name=Sysmon`, `State=Running`, and `PathName=C:\WINDOWS\Sysmon.exe`. A subsequent `& 'C:\WINDOWS\Sysmon.exe' -c` (with **no XML filename**) displayed the active filters: **schema 4.82**, **SHA256 hashing**, **ProcessCreate `onmatch=exclude`**, **NetworkConnect `onmatch=include` with DestinationIp `192.168.56.10`**, and **RegistryEvent `onmatch=include` with `TargetObject contains` conditions for `\CurrentVersion\Run\` and `\CurrentVersion\RunOnce\`**. The active configuration's source file was named `sysmon-lab004.xml` in the user's Windows profile. These settings correspond to the reference `sysmon-minimal.xml`; they are not proof that the files are byte-identical. Passing a filename to `-c` **would modify** Sysmon; no changes were made during this verification.

**Collection tradeoffs:** `<ProcessCreate onmatch="exclude" />` collects **all process creation events** in this small lab and can be noisy. Registry collection is restricted to Run/RunOnce value paths; NetworkConnect collection is restricted to the lab server IP. Modify the destination to match your own network. Other registry/network activity is **not** covered by this example. This is intentionally **not a production Sysmon profile**.

### 4.2 Enroll and configure the Wazuh Windows agent

1. Use the official [Windows agent installation and enrollment guide](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html). On a new VM, point the agent at the Manager Host-only address and use a descriptive agent name (the observed lab name was `Win11-SOC-LAB`). The **original** agent was **4.14.10**, ID `001`; a fresh install will receive its own ID.
2. As administrator, open the agent file (normally `C:\Program Files (x86)\ossec-agent\ossec.conf`) and **back it up** before changes:

   ~~~powershell
   $agentConf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
   Copy-Item -LiteralPath $agentConf -Destination "$agentConf.bak" -Force
   notepad.exe $agentConf
   ~~~

3. **Merge**, rather than replace, the [Windows event-channel example](../config/wazuh-agent-eventchannels.example.xml) inside the existing `<ossec_config>` element:

   - `<location>Microsoft-Windows-Sysmon/Operational</location>` + `<log_format>eventchannel</log_format>` collects Sysmon telemetry used by **LAB-001–005**.
   - `<location>Security</location>` + `<log_format>eventchannel</log_format>` collects Windows Security events used by **LAB-006**.
   - The reference example now preserves the **exclusion-style Security event query observed in the original lab** (IDs 5145, 5156, 5447, 4656, 4658, 4663, 4660, 4670, 4690, 4703, 4907, 5152 and 5157). It **does not exclude Event ID 4625**. This filter is lab-specific: review it before applying it to any other endpoint, and preserve your deployment's existing Security collection requirements. An alternative `Event/System[EventID=4625]` would collect **only 4625** and is **not the original lab's actual configuration**.
   - **Preserve** the agent's `<client>` server/enrollment configuration and every unrelated `<localfile>` block. The example is not a valid replacement for a complete deployed `ossec.conf`.

4. Restart and check the service:

   ~~~powershell
   Restart-Service WazuhSvc
   Get-Service WazuhSvc
   Test-NetConnection -ComputerName 192.168.56.10 -Port 1514
   ~~~

5. In Wazuh Dashboard → **Agents**, confirm that the endpoint is enrolled and shown as **active**. A Windows Security 4625 event also requires the Windows audit policy to record failed logons; confirm that audit setting before running LAB-006.

**Read-only comparison against the working endpoint (2026-12-02):** `Get-Service WazuhSvc` returned `Running`. `Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational'` reported `IsEnabled=True` with **4,908** retained records. A PowerShell search of the installed agent's `ossec.conf` found the Sysmon channel location at line **31** and the `Security` channel location at line **36**. A subsequent **read-only XML parse** showed that **both** `Microsoft-Windows-Sysmon/Operational` and `Security` have `<log_format>eventchannel</log_format>`. Sysmon had no extra query. The Security channel had a **negative-selection query** filtering out 13 Event IDs (listed in the reference example), but did **not** filter out `4625`. The effective Sysmon filter was checked separately using `Sysmon.exe -c` and matched the reference filter conditions. Together with the original detection results, this verifies the main installed telemetry and detection path; it does **not** establish that the sample configs were redeployed verbatim or that a fresh deployment was rebuilt.

## 5. Install the six Wazuh detection rules (fresh Manager only)

**On the existing lab, these rules are already installed. Do not reinstall them merely to verify this guide.**

1. Clone the **public** repository on an authorized workstation, then transfer its `detections/` directory onto the **new** Ubuntu server. For example, on a machine with Git installed:

   ~~~bash
   git clone https://github.com/manuelRamote/wazuh-blue-team-lab.git
   ~~~

   Alternatively, download the six XML files directly from GitHub. Public read access does not require a GitHub access token. Do not copy credential material into this repository.
2. Check whether any target ID already exists. The following scan is **read-only**:

   ~~~bash
   sudo find /var/ossec/etc/rules/ -maxdepth 1 -type f -name '*.xml' \
  -exec grep -nHE 'id="(100120|100121|100122|100123|100124|100150)"' {} +
   ~~~

   On a clean Manager there should be **no existing copies** of the six custom IDs. If any ID is present, compare definitions and retain **one** copy instead of installing duplicates.

   **Why only `*.xml` files?** A broad recursive `grep -R` also matches backup files such as `local_rules.xml.bak`, which can falsely look like a second active definition. The 2026-12-02 working-lab scan found `100120` once in `local_rules.xml` and once in `local_rules.xml.bak`. The `.bak` file is a retained backup; check actual `<ruleset>` includes/directories if your Wazuh configuration uses unusual filename patterns or explicit rule includes.

3. When the rule IDs are absent, copy the standalone XML files from your **transferred local repository** (`/path/to/wazuh-blue-team-lab` is a placeholder; replace it with the actual directory) to the rules directory:

   ~~~bash
   cd /path/to/wazuh-blue-team-lab
   for f in detections/LAB-*.xml; do
     sudo install -m 0644 "$f" /var/ossec/etc/rules/"$(basename "$f")"
   done
   ~~~

   This command is appropriate **only for a fresh Manager with no conflicting rule definitions**. The rule XML files already contain their `<group>` wrappers. Do not paste a full group inside a second `<group>`.

4. Validate syntax **before** restarting:

   ~~~bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   echo "Exit status: $?"
   ~~~

   **Expected exit status: `0`**. A message beginning `INFO` about the rule-tree memory threshold is not, on its own, a configuration error. On the existing lab (2026-12-02), the test returned to the shell with only this informational message. A later repeat explicitly captured **exit code 0**; the Manager configuration was checked again after the 2026-12-03 negative tests. Fix any configuration error before proceeding. After a successful test:

   ~~~bash
   sudo systemctl restart wazuh-manager
   sudo systemctl is-active wazuh-manager
   sudo find /var/ossec/etc/rules/ -maxdepth 1 -type f -name '*.xml' \
  -exec grep -nHE 'id="(100120|100121|100122|100123|100124|100150)"' {} +
   ~~~

5. The native parent rule chain is version-dependent; the following values were validated in the **4.14.10** lab:

   | Custom rule | Parent / correlation input | Input event |
   |---|---|---|
   | `100120` | `61603` | Sysmon 1 / `whoami.exe` |
   | `100121` | `61603` | Sysmon 1 / PowerShell `-EncodedCommand` |
   | `100122` | `92300` | Sysmon 13 / Run or RunOnce value |
   | `100123` | `61605` | Sysmon 3 / PowerShell TCP to lab HTTPS |
   | `100124` | `61603` | Sysmon 1 / `schtasks.exe /Create` |
   | `100150` | `60122` via `if_matched_sid` | Windows Security 4625; count 5 / 60 seconds / username |

**Read-only check on the running Manager (2026-12-02):** `100120` and `100150` were located in `local_rules.xml`; `100121`, `100122`, `100123` and `100124` were located in their individual custom XML files. A broad scan also encountered the `100120` definition in the retained `.bak` backup, which should not be counted as a second live XML definition. A repeat of `sudo /var/ossec/bin/wazuh-analysisd -t` on **2026-12-02 at 17:16:11** printed only the informational message about the rule-tree memory threshold; the immediately following `echo "Exit status: $?"` returned **`Exit status: 0`**. This confirms successful ruleset configuration validation on the existing Manager. The historical LAB-001–006 positive results independently support that the working Manager processed these rules, but do not validate a fresh installation from this guide.

A passing syntax check does **not** prove successful detection. Re-run the **positive tests in the individual [test cases](../test-cases/)** and check the actual alert IDs. Rules that use native parent IDs should be reviewed again if the Wazuh version changes.

## 6. End-to-end smoke tests

| Test | Windows evidence | Manager/Dashboard evidence | Cleanup / precautions |
|---|---|---|---|
| LAB-001 `whoami.exe` | Sysmon Event ID `1` | Custom `100120`, level 5 | No persistent test object |
| LAB-002 harmless `EncodedCommand` | Sysmon Event ID `1` | `100121`, level 7 | No persistent test object |
| LAB-003 Run and RunOnce values | Sysmon Event ID `13` | `100122`, level 8 | **Remove** created registry values; verify Run/RunOnce |
| LAB-004 `Test-NetConnection` to server port 443 | Sysmon Event ID `3` | `100123`, level 6 | Network filter is persistent; verify destination is authorized |
| LAB-005 `schtasks /Create` | Sysmon Event ID `1` | `100124`, level 8 | **Remove** temporary `WazuhLab005` task |
| LAB-006 invalid passwords against test account | Security Event ID `4625` | `60122` (base) and `100150` (5 / 60 s) | Check lockout threshold first; **disable** temporary accounts afterwards |

Example Manager-side alert inspection (on a system where the rule has already triggered):

~~~bash
sudo jq -c '
  select((.rule.id | tostring) == "100120")
  | {timestamp, rule: .rule.id, agent: .agent.name}
' /var/ossec/logs/alerts/alerts.json | tail -n 5
~~~

For historical daily files, use `/var/ossec/logs/alerts/YYYY/Mon/ossec-alerts-DD.json` if they exist; if rotated/compressed, adapt to the actual filename. The exact negative/positive evidence and safety instructions are in each individual test-case report.

**Negative-control validation update (2026-12-03):** the primary negative tests for LAB-001 (`hostname.exe`), LAB-002 (plain PowerShell), LAB-003 (registry value outside `Run`/`RunOnce`), LAB-004 (`notpowershell.exe`) and LAB-005 (`schtasks /Query`) were **received and recorded in Wazuh Manager `archives.json`**, and no corresponding test-associated custom alert was observed in the scoped searches of `alerts.json`. For LAB-003 an unrelated Microsoft Edge auto-launch update **did** trigger rule `100122` for a genuine `Run`-path value; the negative was filtered by its unique test target. LAB-006 additionally has three observed negative correlation scenarios. **The separate, older LAB-004 `curl.exe` negative was observed locally but its particular Manager receipt was not independently verified.** See the detailed case reports for times, constraints and cleanup. This does not claim exhaustive negative coverage.

## 7. Safety, rollback and disclosure

- **Backup before changing** Sysmon, Windows agent `ossec.conf`, or existing Wazuh rule files. Avoid reinstalling working services.
- Test only on **authorized, disposable VMs**. Windows event auditing and process logging can increase resource usage. Do not copy this high-volume process collection filter into a production workstation.
- Do not commit the real Windows agent `ossec.conf`, `client.keys`, raw `alerts.json`, certificates, indexer credentials, passwords, actual infrastructure inventories, or VM disks. The documented `192.168.56.x` host-only addresses are intentionally **lab examples** and should not be reused as public infrastructure targets.
- LAB-003 changes Run/RunOnce **persistence** locations. LAB-005 creates a **scheduled task**. LAB-006 creates temporary accounts and generates failed logons subject to Windows lockout policy. Complete the documented cleanup for each.
- On the tested lab, the Manager's `<logall>no</logall>` and `<logall_json>no</logall_json>` were **restored and verified on 2026-12-03** after the final negative-control session: `wazuh-analysisd -t` exited 0 and the restarted Manager was `active`. Do not enable all-event archiving on a shared system merely to reproduce screenshots.
- Restore the previous Sysmon/agent configs from your own backups if changing VM use case; verify service status and event flow after rollback.
- This guide provides **reference deployment steps**, not evidence that a clean-room recreation was performed. Rebuild validation remains a useful follow-up before calling the procedure fully turnkey.

## Official technical references

- [Wazuh all-in-one Quickstart](https://documentation.wazuh.com/current/quickstart.html)
- [Wazuh Windows agent installation](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html)
- [Wazuh Windows event-channel collection](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html)
- [Wazuh custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)
- [Wazuh analysisd ruleset configuration validation](https://documentation.wazuh.com/current/user-manual/reference/daemons/wazuh-analysisd.html)
- [Microsoft Sysmon download and installation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft Sysmon configuration schema and filters](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-configuration-files)
