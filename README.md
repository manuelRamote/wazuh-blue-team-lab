# Wazuh Blue Team Lab

**SOC analysis · Blue Team · Detection engineering**

[![Static rule contracts and repository checks](https://github.com/manuelRamote/wazuh-blue-team-lab/actions/workflows/validate-detections.yml/badge.svg)](https://github.com/manuelRamote/wazuh-blue-team-lab/actions/workflows/validate-detections.yml) · [MIT License](LICENSE)

*CI checks XML metadata, synthetic rule examples and repository consistency; it does not replay Windows telemetry through the Wazuh engine.*

A practical, evidence-based lab built on **Wazuh 4.14.10**, **Windows 11**, and **Sysmon**. I create controlled endpoint activity, trace its telemetry through the detection pipeline, develop custom Wazuh rules, and verify what does **and does not** trigger an alert.

> **Validation snapshot — 3 December 2026:** **6 custom detection scenarios** passed positive end-to-end tests. **LAB-004** additionally passed a **live retest of its updated executable-name regex**, including a Manager-ingested negative `notpowershell.exe` event; **LAB-001, LAB-002, LAB-003, and LAB-005** passed Manager-ingested negative controls on 3 December; **LAB-006** passed **3 negative controls** (threshold, time window, and cross-user grouping). These are **lab-validated detections**, not production-ready signatures.

**Explore:** [Detection matrix](#detection-coverage) · [Architecture](#architecture) · [Deployment guide](docs/DEPLOYMENT.md) · [Automated rule tests](tests/README.md) · [Technical quality review](docs/QUALITY_ASSURANCE.md) · [Evidence highlights](#evidence-highlights) · [Improvement roadmap](ROADMAP.md)

## Detection coverage

| Lab | Detection and source | Custom rule / level | MITRE ATT&CK | Verified outcome | Technical details |
|---|---|---|---|---|---|
| **LAB-001** | `whoami.exe` execution · Sysmon **1** | [`100120`](detections/LAB-001-whoami.xml) / **5** | — | Positive alert; `hostname.exe` negative ingested in Manager (2026-12-03) | [Case + evidence](test-cases/LAB-001-whoami.md) |
| **LAB-002** | PowerShell `-EncodedCommand` · Sysmon **1** | [`100121`](detections/LAB-002-powershell.xml) / **7** | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Positive alert; plain PowerShell negative ingested (2026-12-03) | [Case + evidence](test-cases/LAB-002-powershell.md) |
| **LAB-003** | Run / RunOnce registry values · Sysmon **13** | [`100122`](detections/LAB-003-runkeys.xml) / **8** | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Run / RunOnce positives and unrelated-registry-path negative ingested in Manager (2026-12-03) | [Case + evidence](test-cases/LAB-003-runkeys.md) |
| **LAB-004** | PowerShell TCP connection to lab HTTPS service · Sysmon **3** | [`100123`](detections/LAB-004-network.xml) / **6** | — | Revised rule live-positive + Manager-ingested `notpowershell.exe` negative (2026-12-03)* | [Case + evidence](test-cases/LAB-004-network.md) |
| **LAB-005** | `schtasks.exe /Create` · Sysmon **1** | [`100124`](detections/LAB-005-scheduled-tasks.xml) / **8** | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Positive alert; `/Query` negative ingested in Manager (2026-12-03) | [Case + evidence](test-cases/LAB-005-scheduled-tasks.md) |
| **LAB-006** | Failed Windows logons · Security **4625** | [`100150`](detections/LAB-006-failed-logon-correlation.xml) / **10** | [T1110](https://attack.mitre.org/techniques/T1110/) | 5 failures / 60 s correlated by target username; **3 negative controls** passed | [Full report + screenshots](test-cases/LAB-006-failed-logons.md) |

*The negative events for LAB-001 (`hostname.exe`), LAB-002 (plain PowerShell), LAB-003 (registry value outside `Run`/`RunOnce`), LAB-004 (`notpowershell.exe`) and LAB-005 (`schtasks.exe /Query`) were confirmed in Manager `archives.json` after temporary JSON archiving, with no **test-associated** custom alert in the scoped windows. For LAB-003, an unrelated legitimate-looking `Run`-path modification **did** trigger rule `100122` during the same period; filtering by the test registry path avoided conflating these events. **The separate LAB-004 `curl.exe` control was observed locally, but its own Manager-side ingestion remains unverified.**

**LAB-004 rule revision (2–3 December 2026):** The process-image regex was tightened to match the executable basename and avoid matches such as `notpowershell.exe`. A synthetic regression and a **live positive plus Manager-confirmed negative control** now validate this revision on the isolated Wazuh lab. Other executable variants and destinations were not exhaustively tested.

A dash (—) means no ATT&CK technique was deliberately assigned. In particular, a benign `whoami.exe` execution or HTTPS connection is not, by itself, malicious activity.

## Architecture

[![Wazuh Blue Team Lab — Sysmon and Windows Security telemetry architecture](architecture/wazuh-blue-team-architecture.svg)](architecture/wazuh-blue-team-architecture.svg)

[Open the architecture as SVG](architecture/wazuh-blue-team-architecture.svg)

**Two distinct Windows telemetry sources:**

- **`Microsoft-Windows-Sysmon/Operational`** — Event IDs **1** (process creation), **3** (network connection), and **13** (registry value set), used by LAB-001–005.
- **`Security`** — Windows Event ID **4625** (failed logon), used by LAB-006. Wazuh base rule `60122` supplies the source alerts for custom correlation rule `100150`.

Both event channels are collected by the **Wazuh Agent**, sent over the isolated **VirtualBox Host-only network** to the **Wazuh Manager** (agent communications on **TCP 1514**), and evaluated against built-in and custom rules. **Filebeat** forwards alerts to the **Wazuh Indexer**; the **Dashboard** exposes indexed detections to the analyst via HTTPS (**TCP 443**).

### Lab environment

| Component | Configuration used |
|---|---|
| Hypervisor / network | Oracle VirtualBox · two VMs · private Host-only network |
| Monitored endpoint | Windows 11 Enterprise LTSC 2024 Evaluation · `Win11-SOC-LAB` |
| Endpoint telemetry | Sysmon **15.22** · Windows Security Event Log |
| Windows collector | Wazuh Agent **4.14.10** · agent ID `001` |
| SOC server | Ubuntu Server · `SOC-Wazuh-Server` |
| Detection and UI | Wazuh Manager, Indexer, Dashboard **4.14.10** |
| Alert shipping | Filebeat **7.10.2** |

The Wazuh services run together on the Ubuntu VM in an **all-in-one lab deployment**. NAT may be enabled temporarily for updates; the documented detection scenarios use the Host-only network. The LAB-004 destination is a **lab-specific address**, not a universal indicator of compromise.

## Evidence highlights

The repository includes screenshots of the **original telemetry, detections, and negative controls**, linked from each case report. A few useful entry points:

| Investigation | What the evidence demonstrates |
|---|---|
| [LAB-002 — PowerShell alert](evidence/LAB-002-threat-hunting-overview.png) | EncodedCommand activity visible in Wazuh Threat Hunting |
| [LAB-003 — Run-key detection](evidence/LAB-003-rule-alert-output-sanitized.png) | Custom registry-persistence rule matched in Manager output |
| [LAB-006 — Positive correlation](evidence/LAB-006-wazuh-100150.png) | Custom level-10 alert `100150` after repeated failed logons |
| [LAB-006 — Threshold negative](evidence/LAB-006-negative-4-attempts-no-100150.png) | Four failures did not produce rule `100150` |
| [LAB-006 — Time-window negative](evidence/LAB-006-time-window-60122-5-events.png) · [No correlation](evidence/LAB-006-time-window-100150-zero-hits.png) | Five individual failures spaced over 60 s apart; no `100150` |
| [LAB-006 — Cross-user negative](evidence/LAB-006-cross-user-60122-5-events.png) · [No correlation](evidence/LAB-006-cross-user-100150-zero-hits.png) | Five failures split 2+3 across two users; no cross-user alert |

**LAB-006 correlation:** `frequency="5"` + `timeframe="60"` + `same_field=win.eventdata.targetUserName`. The positive result and the three distinct negative scenarios were checked in Windows, Wazuh Manager and/or Dashboard. The two temporary Windows test accounts were subsequently **disabled and verified**.

## Detection engineering workflow

1. **Design a hypothesis** — specify data source, event, matching conditions and expected false positives.
2. **Generate controlled activity** — use benign commands and test accounts only inside the isolated lab.
3. **Verify source telemetry** — inspect the Windows Security or Sysmon event before relying on an alert.
4. **Validate in Wazuh** — check the rule ID, severity, context, MITRE mapping where appropriate, and actual detection.
5. **Run negative controls** — test counts, timeframes, identity boundaries or alternative commands without assuming an empty alert search proves successful ingestion.
6. **Document and clean up** — keep sanitized evidence, note coverage limits, and remove or disable temporary artifacts.

## Repository layout

~~~text
wazuh-blue-team-lab/
├── README.md
├── ROADMAP.md
├── LICENSE
├── .gitignore
├── architecture/
│   └── wazuh-blue-team-architecture.svg
├── config/
│   ├── sysmon-minimal.xml
│   └── wazuh-agent-eventchannels.example.xml
├── docs/
│   ├── DEPLOYMENT.md
│   ├── PUBLICATION_CHECKLIST.md
│   └── QUALITY_ASSURANCE.md
├── tests/
│   ├── README.md
│   ├── fixtures/synthetic_cases.json
│   ├── test_repository_integrity.py
│   └── test_rules.py
├── .github/workflows/
│   └── validate-detections.yml
├── detections/
│   └── LAB-001–006 custom Wazuh rules (.xml)
├── test-cases/
│   └── LAB-001–006 technical reports (.md)
└── evidence/
    └── curated screenshots and selected event findings
~~~

All six case reports use a consistent, English-first structure: **Objective → Environment and telemetry → Detection logic → Test procedure → Observed results → Visual evidence → Limitations and next steps → Cleanup and evidence handling**. Original rule descriptions and console outputs are preserved where needed for accurate traceability.

Each case report links its rule, steps, observed behavior, screenshots and caveats. A [reproduction guide](docs/DEPLOYMENT.md) and **example** [Sysmon](config/sysmon-minimal.xml) / [Windows Wazuh Agent](config/wazuh-agent-eventchannels.example.xml) configurations explain how to rebuild the telemetry path and load the six rules. They are **reference examples, not an export of the running configuration**, and a clean-room deployment has not yet been independently verified. A [Python standard-library test suite](tests/README.md) checks rule XML, unique rule IDs, **25 static field cases plus six simplified correlation scenarios**, and reference configuration integrity, ATT&CK metadata, repository links and referenced evidence. The [GitHub Actions workflow](.github/workflows/validate-detections.yml) runs these checks on relevant rule, documentation, configuration and evidence changes. These are **static and synthetic checks, not Wazuh engine-level replay**. The [GitHub Actions run on 2026-12-02](https://github.com/manuelRamote/wazuh-blue-team-lab/actions/runs/46932963517) completed successfully; native `wazuh-logtest` integration remains a separate validation task.

## Scope and next improvements

**Completed:** six positive scenarios; Manager-confirmed negative controls for LAB-001–005 (including LAB-004 revised-regex retest); LAB-006 positive and three negative correlation tests; restoration of temporary Sysmon / Manager settings and Windows test-artifact cleanup; and the core evidence set.

**Still open:** independent Manager receipt of the *separate* LAB-004/`curl.exe` control; additional edge-case testing; clean-room verification of the deployment examples; native `wazuh-logtest` regression cases; and further production-oriented tuning. The temporary `notpowershell.exe` test artifact was removed from Windows and `Test-Path` returned `False` on 2026-12-03.

These rules demonstrate **controlled detection-engineering exercises**. They are **not production-hardened**, and benign activity can match several of them. MITRE ATT&CK references describe the relevant behavior, **not proof of attacker intent**.

## Security and disclosure

This **public** repository documents defensive exercises performed in an authorized test environment. Do **not** commit credentials, private keys, `client.keys`, raw unredacted logs, certificates, authentication tokens or VM images. The screenshots display lab-specific hostnames and private network addresses.

**License:** [MIT](LICENSE), copyright © 2026 manuelRamote. The rules, examples and documentation are provided for authorized defensive research and education. Third-party products and trademarks referenced in screenshots remain the property of their respective owners.

**Quality review:** the [rule-by-rule technical assessment](docs/QUALITY_ASSURANCE.md) describes changes, regression checks and outstanding lab-only validations.

**Publication review:** the [security and history checklist](docs/PUBLICATION_CHECKLIST.md) documents the review performed before this repository became public on **2026-12-02**. Current source files and screenshots were checked, historical filename/diff pattern checks were completed, and the limitations of checking the oldest LAB-001 image blobs are disclosed. The checklist is a record of due diligence, **not a certification that every historical object is secret-free**.

**[Track remaining work in ROADMAP.md](ROADMAP.md)**.
