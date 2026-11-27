# Wazuh Blue Team Lab

A hands-on SOC and detection engineering lab built with **Wazuh, Windows 11, and Sysmon**. The goal is to investigate endpoint telemetry, validate security detections, and document reproducible defensive use cases.

> **Project status:** Infrastructure deployed, Windows agent enrolled, and Sysmon telemetry flowing. Custom detections and investigation reports are in progress.

## Lab architecture

```mermaid
flowchart TD
    A["Windows 11 Enterprise LTSC 2024<br/>Wazuh Agent 4.14.10 + Sysmon"]
    B["Ubuntu Server / Wazuh Manager 4.14.10"]
    C["Filebeat 7.10.2"]
    D["Wazuh Indexer 4.14.10"]
    E["Wazuh Dashboard 4.14.10"]
    A -->|"Private host-only network"| B
    B --> C --> D --> E
```

The lab runs on **Oracle VirtualBox**, with the Windows endpoint and Ubuntu server communicating over a private host-only network. Internet connectivity may be enabled temporarily for setup and updates; it will be disabled for isolated testing.

## Implemented and verified

- [x] Wazuh Manager, Indexer, Filebeat, and Dashboard installed and operational.
- [x] HTTPS access to Wazuh Dashboard.
- [x] Windows 11 Enterprise LTSC evaluation VM deployed.
- [x] Windows Wazuh Agent enrolled and visible as **active** (agent ID `001`).
- [x] Sysmon installed and collecting Windows process creation events (Event ID `1`).
- [x] Sysmon Operational channel configured in the Wazuh Agent.
- [x] Wazuh Threat Hunting displays alerts from the Windows agent and the Sysmon channel.
- [x] Local `whoami.exe` process creation confirmed in Sysmon.
- [ ] Custom `whoami.exe` detection tested end-to-end.
- [ ] Additional process, PowerShell, and persistence detection use cases.
- [ ] Investigation write-ups, screenshots, and detection tuning.

## Initial telemetry validation

**Source:** `Microsoft-Windows-Sysmon/Operational`

**Agent:** `Win11-SOC-LAB`

**Event:** Sysmon Event ID `1` (process creation). Running `whoami.exe` produces a local process creation record with executable path, command line, and user context.

Wazuh also shows alerts originating from the Windows agent and Sysmon channel. **A local Sysmon event does not automatically imply a Wazuh alert:** a matching detection rule and the alerting threshold are required.

## Planned repository structure

```text
wazuh-blue-team-lab/
├── README.md
├── architecture/    # Lab network and data-flow diagrams
├── docs/            # Deployment notes and configuration
├── detections/      # Custom rules and validation notes
├── test-cases/      # Reproducible defensive test procedures
└── evidence/        # Sanitized screenshots and event samples
```

Folders will be added as their first reviewed artifacts become available.

## Detection engineering workflow

1. **Generate** a controlled event on the isolated endpoint.
2. **Validate** the original Windows / Sysmon event.
3. **Ingest** the event through Wazuh Agent and Manager.
4. **Detect** it with a documented, testable Wazuh rule.
5. **Investigate** the alert, recording process lineage, command line, and context.
6. **Tune** for false positives and publish sanitized evidence.

## Security notes

This is a **defensive, isolated lab**. Do not commit credentials, private keys, `client.keys`, raw configuration archives, authentication tokens, or unredacted infrastructure details. All test activity should remain within authorized lab systems.

## Next milestone

Build and validate the first custom Wazuh rule for `whoami.exe` process creation, including:
- Rule XML and matching conditions
- Test execution and event details
- Wazuh alert evidence
- False-positive considerations

---
*Work in progress — portfolio project focused on SOC analysis, threat hunting, and detection engineering.*
