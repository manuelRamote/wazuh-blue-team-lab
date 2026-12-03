# Technical quality review — Wazuh Blue Team Lab

**Review date:** 2026-12-02; live validation follow-up: **2026-12-03**  
**Scope:** Public GitHub repository `manuelRamote/wazuh-blue-team-lab`, its six detection XML files, Sysmon/Wazuh Agent reference configuration, synthetic tests, CI workflow, case reports, architecture, screenshots and documentation.

This review distinguishes **historical end-to-end detections observed on the Wazuh lab** from **static and synthetic checks on the GitHub version of the code**. It is not a production security certification.

## Detection-by-detection assessment

| Lab | What the committed rule checks | Validated evidence | Remaining technical limits |
|---|---|---|---|
| LAB-001 | Sysmon 1 process image ending in `\\whoami.exe` | Positive Wazuh alert; **2026-12-03** Manager-ingested negative `hostname.exe` without rule `100120` | Common administrative tool; noisy without additional context and alternative benign cases |
| LAB-002 | Sysmon 1 PowerShell image plus `-enc` or `-EncodedCommand` argument | Positive alert; **2026-12-03** Manager-ingested non-encoded PowerShell negative without rule `100121` | Other PowerShell parameter abbreviations and quoted/abbreviated variants are out of scope |
| LAB-003 | Sysmon 13 Run / RunOnce registry-value path, chained to `92300` | Run and RunOnce positives; **2026-12-03** Manager-ingested unrelated-registry negative with no test-associated `100122` | Depends on Wazuh parent `92300`; production filtering and alternative registry paths remain untested |
| LAB-004 | Sysmon 3, PowerShell executable basename, TCP, lab IP and port 443 | **2026-12-03:** revised rule live-positive (`powershell_ise.exe`) and Manager-ingested negative (`notpowershell.exe`), without custom alert | Separate `curl.exe` negative event reached Sysmon but its Manager-side ingestion remains unverified; additional variants and destinations not tested |
| LAB-005 | Sysmon 1 `schtasks.exe /Create` invocation | Positive alert plus task-creation confirmation; **2026-12-03** Manager-ingested `/Query` negative without rule `100124` | Process event indicates an attempt, not necessarily a registered task; alternative task mechanisms not covered |
| LAB-006 | Security 4625 via `60122`; five failed logons in 60 s grouped by target username | Live positive plus three documented negative scenarios with Manager/Dashboard evidence | No cross-domain or cross-host exhaustiveness; account/host/source-IP normalization and production tuning are outside scope |

## Repository checks added or strengthened

1. **Detection precision:** LAB-004 now requires a Windows path separator before the PowerShell executable basename, eliminating a false match on examples such as `C:\Temp\notpowershell.exe`. One regression fixture was added. **The corrected rule was live-validated on the Manager on 2026-12-03**, with a fresh positive and an independently ingested negative event. The GitHub CI fixture remains a separate static/synthetic check.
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

## 2026-12-03 LAB-004 regression outcome

**Revised-rule retest passed on the isolated Wazuh Manager.** The XML update was written at **09:03:20 UTC** and the Manager restarted at **09:05:15 UTC**; `wazuh-analysisd -t` returned exit status `0`. The Wazuh Dashboard showed a fresh **rule `100123`, level 6**, at **09:05:55 UTC** for Sysmon Event ID 3 from `powershell_ise.exe` to `192.168.56.10:443/TCP`.

The negative test launched a controlled `notpowershell.exe` copy of `curl.exe`. The first quick connection had `Image=<unknown process>`, which did **not** test the basename boundary. A longer transfer yielded a local Sysmon Event ID 3 with the correct image. After temporarily enabling `logall_json`, **Manager `archives.json` recorded the negative Event ID 3 at `2026-12-03T09:29:10.342+0000`** with image ending in `notpowershell.exe`, destination `192.168.56.10:443`. A focused search of `alerts.json` for agent `001`, rule `100123` and the **09:29 UTC minute** returned **no results**.

**Cleanup and limits:** The original `<logall>no</logall>` and `<logall_json>no</logall_json>` settings were restored and Manager was restarted successfully (`active`). The temporary Windows executable was removed; Windows `Test-Path` returned **False** on 2026-12-03. The separate `curl.exe` negative was observed locally but its ingestion was not independently verified. These results were supplied from the user's live commands and Dashboard inspection; the updated screenshots are **not yet uploaded** to the public repository. Historical archive data may still exist on the server.

## 2026-12-03 LAB-003 unrelated-path negative validation

A temporary Sysmon `RegistryEvent` include condition for `\\Software\\WazuhLab003Negative\\` was added to a **separate** test XML; the original active `Run`/`RunOnce`, process-creation and network filters were preserved. Sysmon 15.22 confirmed that the temporary XML had been validated and applied. On Windows, an isolated `HKCU:\\Software\\WazuhLab003Negative` registry value `LAB003-NEG-20261203` was created with benign string data.

Wazuh Manager's `archives.json` recorded agent `001`, **Sysmon Event ID 13**, `eventType=SetValue`, timestamp **`2026-12-03T10:02:19.725+0000`**, target suffix `Software\\WazuhLab003Negative\\LAB003-NEG-20261203`. The user-visible Windows console reported successful execution at about 11:02:21 Europe/Madrid. The search in Manager `alerts.json` for rule `100122`, agent `001`, **10:02–10:06 UTC** and target containing `wazuhlab003negative` returned **no results**.

A broader search for rule `100122` in the same interval **did** find an unrelated `CurrentVersion\\Run\\MicrosoftEdgeAutoLaunch_...` modification at **10:04:47.162 UTC**. The rule fired for that separate Run target. Therefore the negative result must be scoped **to the test target**, not claimed as an interval containing zero rule-100122 alerts.

**Restoration verified:** the disposable test registry key was deleted (`Test-Path=False`); Sysmon's original `sysmon-lab004.xml` was reapplied and read-back showed the original configuration path and hash plus only Run/RunOnce registry filters; Manager `logall=no`, `logall_json=no`, analysisd exit status **0**, and `wazuh-manager` **active** after restart. The unused temporary XML may still exist locally, but it is no longer applied. New terminal outputs were reviewed; screenshots of this specific test are **not yet committed**.

## Final portfolio-readiness audit — 2026-12-03

- **Current structure:** public `main` branch, six committed XML rules, six case reports, a documented architecture, configuration examples, MIT license, GitHub Actions CI and 32 linked PNG evidence files. Link and XML-integrity checks are automated; they do not prove external links or a fresh Wazuh installation.
- **Visual examination:** reviewed all **32 current PNG evidence files**. They depict genuine-looking Wazuh Dashboard and Windows/Linux lab output; no obvious plaintext credentials or production identifiers were visible. Some terminal crops are narrow and the recent LAB-001–005 negative-control results have no newly committed screenshots. This is a presentation gap, **not evidence that the underlying terminal checks were absent**. The two earliest historical LAB-001 image versions remain unverified.
- **Documentation consistency:** the deployment guide, static-test README and publication checklist have been updated to distinguish the completed **2026-12-03 scoped negative validations** from the still-open clean-room deployment and native engine-replay tasks.
- **CI limitation:** a passing GitHub Actions run certifies only the repository's scripted XML, contract, link and consistency tests. It does **not** retest Sysmon or Wazuh execution; live outcomes are documented separately in the case reports.

## Outstanding validations, in priority order

1. **Explore optional additional controls:** Manager-ingestion confirmation for the separate LAB-004 `curl.exe` test and other boundary/edge-case scenarios. **All six primary lab scenarios now have scoped negative controls**, including the three LAB-006 correlation negatives. LAB-001–005 negatives have independent Manager-ingestion evidence.
2. **Rebuild the deployment examples on clean VMs** to independently validate the end-to-end installation guide (M04).
3. **Add a native engine regression test** for Windows EventChannel events. The historical `wazuh-logtest` attempt decoded input as generic `json`; therefore exact native replay remains unverified.
4. **Tune for production only after additional testing**: legitimate PowerShell/admin workflows, user and host normalization, alternative task-creation methods, and Windows audit/collection noise.

## Security and release posture

The pre-publication review checked the then-current source files and 32 screenshots, searched historical filenames and selected secret patterns, and reviewed known historic LAB-001 image versions. Two earliest image blobs could not be visually attested to; no claim of an exhaustive history audit is made. See [publication security review](PUBLICATION_CHECKLIST.md).

The repository uses a private VirtualBox Host-only test network and deliberately contains lab hostnames and `192.168.56.x` examples. The public README clearly labels the work as **authorized defensive exercises rather than production-ready detection content**. Keep the actual Wazuh server, credentials, Windows user secrets and unredacted logs outside GitHub.

**Disposition:** the repository is suitable to present as an **educational SOC / detection-engineering portfolio with transparent validation limits**. The revision-specific LAB-004 retest and LAB-003 unrelated-path negative test are complete; **M04 clean-room rebuild** and optional broader coverage remain open rather than being represented as finished.
