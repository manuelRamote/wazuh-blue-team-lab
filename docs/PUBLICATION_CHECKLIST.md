# Publication security review — Wazuh Blue Team Lab

This repository is a **defensive, authorized training lab**, not a production deployment. Its owner changed visibility to **public on 2026-12-02**. This document records the checks performed, the remaining audit limitations and follow-up safeguards.

## Current review — 2026-12-02

- [x] Reviewed **23 current text/source files** (Markdown, Python, XML, JSON and YAML) for obvious credential patterns, access keys, private keys, common authentication tokens and email addresses. No clear credential exposure found. The PowerShell `$password = Read-Host ... -AsSecureString` example is interactive, not a stored password.
- [x] Reviewed **32 currently committed PNGs** in `evidence/` visually. They show lab-host identifiers, Wazuh metadata and private `192.168.56.x` addressing; no obvious plaintext credentials or personal identifiers were observed. Cropping/blurred areas on screenshots do not prove that the *original image version* was never committed earlier.
- [x] Added repository [`.gitignore`](../.gitignore) for private keys, real `ossec.conf`, `client.keys`, raw logs, captures, VM images, backup files, local secrets and scratch material.
- [x] Kept source config examples clearly labeled as examples, with no real enrollment keys or server passwords.
- [x] **Historical filename check (2026-12-02):** from the GitHub Desktop local clone, Git for Windows **2.56.1** was found and `git rev-list --objects --all | Select-String` yielded **no matches** for the selected sensitive filename patterns (`client.keys`, `.env`, `password`, `secret`, `token`, `.pfx`, `.p12`, `.vdi`, `.zip`). This is **filename-only**, not a content audit.
- [x] **Historical diff signature check (2026-12-02):** local Git for Windows `git log --all --format='COMMIT %h' --name-only -G $patron -- .` returned `SIN COINCIDENCIAS DE SECRETOS EN EL HISTORIAL` for the supplied patterns (private-key PEM header, common GitHub token prefixes, AWS `AKIA` access keys). This scans **Git textual diffs** for those expressions, not all possible credentials, binary objects or deleted image contents.
- [x] **Historical image file identification (2026-12-02):** the local `git log --all -M --diff-filter=DMR --name-only --format= -- evidence/` scan found four names representing **two LAB-001 screenshots** (Sysmon event details and Wazuh rule alert). GitHub history shows each image was initially committed, then replaced, then renamed. The **replaced/final PNG versions** have been viewed and show only lab telemetry. The two **earliest versions** did not render successfully in the review, so their contents cannot be fully attested to; one initial PNG also appears structurally damaged. Do not equate this with a completed binary history audit.
- [x] **Commit author email review:** all 139 commits visible through GitHub API use the `users.noreply.github.com` author email domain, with one author identity.
- [x] **Historical image provenance clarified by the owner (2026-12-02):** the two LAB-001 screenshots were supplied as prepared evidence and then renamed by the owner; they are not newly discovered third-party or unrelated files. The initial committed versions did not render during review (one appears damaged), so those particular binary versions cannot be visually certified. **A fresh repository is not required solely because those images were renamed.** The owner may publish this existing repository after reviewing the remaining visibility considerations; no guarantee of a complete historical secret audit is implied.
- [x] Added and independently verified a descriptive **About** summary and eight topics (`blue-team`, `cybersecurity-lab`, `detection-engineering`, `mitre-attack`, `soc`, `sysmon`, `wazuh`, `windows-security`) through the GitHub repository metadata API on 2026-12-02.
- [x] [MIT license](../LICENSE) added 2026-12-02 with copyright `2026 manuelRamote`, using the public GitHub handle instead of publishing an additional full name.
- [x] The owner **chose to make the repository public after the disclosure review**. Current screenshots contain lab-specific hostnames and private `192.168.56.x` addresses; no production/public network addresses or plaintext credentials were identified in the checked material. This is not a guarantee of absolute absence.
- [x] **Public visibility independently confirmed through GitHub metadata:** `visibility=public`, `private=false` on 2026-12-02. **An anonymous-browser check is not separately recorded**, though GitHub reports the repository as public.

## Fast local history inspection (GitHub Desktop)

On the local clone in GitHub Desktop, use **Repository → Open in Command Prompt / Terminal**. In the clone root, run:

~~~powershell
git status --short

# List suspicious filenames across ALL reachable history,
# not just the current checkout (review any result before publishing).
git rev-list --objects --all |
  Select-String -Pattern '(?i)(client\.keys|\.env|ossec\.conf$|private|secret|password|token|key\.pem|\.pfx|\.p12|\.kdbx|\.evtx|\.pcap|\.vdi|\.vmdk|\.ova|\.zip|\.pdf)'
~~~

**Interpretation:** empty output for the suspicious-file name check is encouraging but does **not** prove secret-free commit history. It searches names only, not bytes or Git diffs. Review earlier versions of screenshots and configuration files, especially if unsanitized sources were ever committed. If an automated local secret scanner such as Gitleaks is available, run its **full Git-history scan with redacted output** as an additional independent check. **Do not paste any detected secrets into tickets, chat or commits.**

If a credential was ever committed, **rotate/revoke it before publication**, and follow [GitHub's sensitive-data removal guidance](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository). A new `.gitignore` or deletion in the latest commit **does not remove old history**.

## Suggested repository metadata

**Description:** `Hands-on Wazuh Blue Team and Detection Engineering lab: six Sysmon/Windows Security detections, MITRE ATT&CK mapping, evidence, and automated rule checks.`

**Topics:** `wazuh`, `blue-team`, `soc`, `detection-engineering`, `sysmon`, `windows-security`, `mitre-attack`, `cybersecurity-lab`.

**License chosen:** [MIT License](../LICENSE). The license grants broad reuse rights to the code and accompanying documentation with the required attribution and disclaimer; third-party product branding and assets remain subject to their own rights.

## Public release completed

The owner changed repository visibility to **Public** on 2026-12-02. The connected GitHub API subsequently confirmed the public visibility, the MIT license and all eight About topics. The validation workflow remains present; GitHub Actions has recorded successful runs.

Changing visibility exposes repository content **and Git history**. Public readability does not grant access to the actual Wazuh server, which must stay on private networks. Continue to review any new screenshots, commits and artifacts before pushing them to this public repository.

## Post-publication validation and evidence audit — 2026-12-03

The repository was initially made public on **2026-12-02**, while additional M03 controls were still pending. On **2026-12-03**, the owner completed Manager-ingested negative controls for **LAB-001–005**, including a live revalidation of the corrected LAB-004 executable-name regex and a reversible LAB-003 Sysmon registry-filter test. The three LAB-006 correlation negatives remain validated. **M03 is now complete for the six specified lab scenarios**, not for exhaustive security coverage. The separate historical LAB-004 `curl.exe` ingestion, native Wazuh logtest replay and **M04 clean-VM rebuild** remain explicitly outside the completed scope.

**Current image review:** all **32 current PNGs** under `evidence/` were visually inspected again on 2026-12-03. They depict lab terminal output and Wazuh Dashboard evidence; no obvious plaintext passwords, API keys or production identities were observed. Cropped test identifiers, private `192.168.56.x` lab IPs and the test hostnames are present. This is a visual review of **current** assets, not an exhaustive pixel/metadata forensics audit or a proof of secret-free historical binaries. The two earliest LAB-001 image versions remain an explicitly disclosed historical limitation.

**Visual coverage limitation:** the published screenshots largely document the original positive tests and the LAB-006 correlation controls. The fresh 2026-12-03 negative tests are documented using user-supplied terminal fields and bounded searches, but their new screenshots **have not been committed**. They are useful optional additions for presentation, not a basis for inventing proof or mislabeling earlier screenshots. The Python CI validates XML/contracts and relative asset links, **not visual authenticity, secrets, or native Wazuh runtime behavior**.
