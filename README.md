# Wazuh Blue Team Lab

A hands-on SOC and detection engineering lab built with **Wazuh, Windows 11, and Sysmon**. The goal is to investigate endpoint telemetry, validate security detections, and document reproducible defensive use cases.

> **Project status:** Infrastructure deployed, Windows agent enrolled, and Sysmon telemetry flowing. Custom detections and investigation reports are in progress.

## Lab architecture

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontSize": "23px", "fontFamily": "Arial, sans-serif", "lineColor": "#64748b"}, "flowchart": {"nodeSpacing": 60, "rankSpacing": 65, "htmlLabels": true}}}%%
flowchart TB
    subgraph LAB["Oracle VirtualBox · Blue Team Lab"]
        direction TB

        subgraph WIN["Windows 11 Enterprise LTSC 2024"]
            direction LR
            S["Sysmon<br/>Event ID 1 / 13"]
            A["Wazuh Agent<br/>4.14.10"]
            S -->|"Windows Event Channel"| A
        end

        subgraph SERVER["Ubuntu Server · Wazuh 4.14.10"]
            direction TB
            M["Wazuh Manager<br/>Detect & correlate"]
            F["Filebeat 7.10.2<br/>Forward alerts"]
            I[("Wazuh Indexer<br/>Store & search")]
            D["Wazuh Dashboard<br/>Threat Hunting"]
            M --> F --> I --> D
        end

        A -->|"Host-only · TCP 1514"| M
    end

    H["Analyst<br/>Web browser"] -.->|"HTTPS · TCP 443"| D

    classDef endpoint fill:#eff6ff,stroke:#2563eb,color:#1e3a8a,stroke-width:2px,font-size:23px;
    classDef processing fill:#ecfdf5,stroke:#059669,color:#065f46,stroke-width:2px,font-size:23px;
    classDef storage fill:#fef3c7,stroke:#d97706,color:#78350f,stroke-width:2px,font-size:23px;
    classDef interface fill:#f5f3ff,stroke:#7c3aed,color:#4c1d95,stroke-width:2px,font-size:23px;

    class S,A endpoint;
    class M,F processing;
    class I storage;
    class D,H interface;

    style WIN fill:#f8fbff,stroke:#93c5fd,stroke-width:2px
    style SERVER fill:#f7fef9,stroke:#86efac,stroke-width:2px
    style LAB fill:#ffffff,stroke:#94a3b8,stroke-width:2px
```

**Telemetry path:** Sysmon → Wazuh Agent → Wazuh Manager → Filebeat → Indexer → Dashboard.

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
- [ ] Additional process and persistence detection use cases.
- [x] Investigation write-ups and screenshot evidence for LAB-001 and LAB-002.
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
├── detections/      # XML detection rules (LAB-001 and LAB-002)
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

**Next milestone:** LAB-003 — detect changes to Windows Run/RunOnce autostart registry values using Sysmon Event ID 13 and MITRE ATT&CK T1547.001. Validate telemetry before marking the rule as complete.

---
*Work in progress — portfolio project focused on SOC analysis, threat hunting, and detection engineering.*
