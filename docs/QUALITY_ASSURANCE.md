# Technical quality review — Wazuh Blue Team Lab

**Review date:** 2026-12-02  
**Scope:** Public GitHub repository `manuelRamote/wazuh-blue-team-lab`, its six detection XML files, Sysmon/Wazuh Agent reference configuration, synthetic tests, CI workflow, case reports, architecture, screenshots and documentation.

This review distinguishes **historical end-to-end detections observed on the Wazuh lab** from **static and synthetic checks on the GitHub version of the code**. It is not a production security certification.

## Detection-by-detection assessment

| Lab | What the committed rule checks | Validated evidence | Remaining technical limits |
|---|---|---|---|
| LAB-001 | Sysmon 1 process image ending in `\\whoami.exe` | Historical Wazuh rule `100120` positive alert | Common administrative tool; noisy without context or a real negative-control pipeline |
| LAB-002 | Sysmon 1 PowerShell image plus `-enc` or `-EncodedCommand` argument | Historical rule `100121` positive alert | Other PowerShell parameter abbreviations are out of scope; negative source event seen locally but Manager receipt unverified |
| LAB-003 | Sysmon 13 Run / RunOnce registry-value path, chained to `92300` | Separate Run and RunOnce positives | Depends on the version-specific Wazuh parent rule; unrelated-path negative test remains open |
| LAB-004 | Sysmon 3, PowerShell executable basename, TCP, lab IP and port 443 | Original version's positive Wazuh alert; synthetic checks for the updated regex | **Filename-boundary hardening was committed on 2026-12-02; the revised XML still needs a new live positive and negative test**; Manager receipt of `curl.exe` negative is unverified |
| LAB-005 | Sysmon 1 `schtasks.exe /Create` invocation | Historical Wazuh rule `100124` positive alert and separate task-creation confirmation | Process event indicates an attempt, not necessarily a registered task; `/Query` negative event's Manager ingestion unverified |
| LAB-006 | Security 4625 via `60122`; five failed logons in 60 s grouped by target username | Live positive plus three documented negative scenarios with Manager/Dashboard evidence | No cross-domain or cross-host exhaustiveness; account/host/source-IP normalization and production tuning are outside scope |

## Repository checks added or strengthened

1. **Detection precision:** LAB-004 now requires a Windows path separator before the PowerShell executable basename, eliminating a false match on examples such as `C:\Temp\notpowershell.exe`. One regression fixture was added. **This is synthetic confidence only until rerun against the Manager.**
2. **XML consistency:** `tests/test_repository_integrity.py` parses the Sysmon, Windows agent and architecture XML; checks relevant event-channel collection and essential reference filters.
3. **Rule/report integrity:** new checks verify that each case report links its matching rule and that the declared MITRE technique metadata remains consistent with the six XML definitions.
4. **Documentation/evidence integrity:** relative Markdown links and referenced evidence PNGs are checked automatically. Legitimate links to directories are accepted. PNG files are required to live under `evidence/`; two byte-identical LAB-006 screenshot copies were removed from the repository root, leaving their linked versions intact.
5. **Artifact guardrail:** obvious raw captures, credential/key filenames and VM disk extensions are rejected by filename. This is **not** a byte-level or historical secret scanner.
6. **Continuous integration:** the Python standard-library tests run with read-only GitHub token permissions and a job timeout, on edits to code, configuration, architecture, documentation and evidence—not only XML rules.
7. **Public repository clarity:** the README and deployment guide reflect the public MIT-licensed repository; formatting, repository layout and CI scope have been corrected.

Run all automated checks:

~~~bash
python -m unittest discover -s tests -v
~~~

The synthetic fixtures currently cover **25 field-condition examples** for LAB-001–005 and **six simplified correlation sequences** for LAB-006. Passing tests does **not** execute Wazuh decoders, built-in parent rules, native PCRE2 or the real correlation engine.

The workflow and latest run results are available under [GitHub Actions](../.github/workflows/validate-detections.yml) and the [Actions execution history](https://github.com/manuelRamote/wazuh-blue-team-lab/actions/workflows/validate-detections.yml).

**Verified manual CI run (2026-12-02):** [workflow run 46946295513](https://github.com/manuelRamote/wazuh-blue-team-lab/actions/runs/46946295513) finished with **success** on branch `main`, commit `b4e29647ae7b285de7cd3f1662dd3a293c65bf68`. At verification time this was the repository's current `main` commit. It confirms the Python tests passed for that snapshot, not a native Wazuh engine replay.

## Outstanding validations, in priority order

1. **Live-revalidate the tightened LAB-004 XML** after updating the isolated Manager: `wazuh-analysisd -t`, benign PowerShell TCP connection, custom rule `100123`, and a negative executable-name boundary test. Until then, the original successful alert is historical evidence for the earlier rule version.
2. **Complete controlled negative tests for LAB-001–005**, confirming Manager receipt of their source events rather than inferring delivery from an empty custom-alert search.
3. **Rebuild the deployment examples on clean VMs** to independently validate the end-to-end installation guide (M04).
4. **Add a native engine regression test** for Windows EventChannel events. The historical `wazuh-logtest` attempt decoded input as generic `json`; therefore exact native replay remains unverified.
5. **Tune for production only after additional testing**: legitimate PowerShell/admin workflows, user and host normalization, alternative task-creation methods, and Windows audit/collection noise.

## Security and release posture

The pre-publication review checked the then-current source files and 32 screenshots, searched historical filenames and selected secret patterns, and reviewed known historic LAB-001 image versions. Two earliest image blobs could not be visually attested to; no claim of an exhaustive history audit is made. See [publication security review](PUBLICATION_CHECKLIST.md).

The repository uses a private VirtualBox Host-only test network and deliberately contains lab hostnames and `192.168.56.x` examples. The public README clearly labels the work as **authorized defensive exercises rather than production-ready detection content**. Keep the actual Wazuh server, credentials, Windows user secrets and unredacted logs outside GitHub.

**Disposition:** the repository is suitable to present as an **educational SOC / detection-engineering portfolio with transparent validation limits**. The revision-specific LAB-004 retest and remaining M03/M04 tasks should stay open rather than being represented as finished.
