# Pre-publication review — Wazuh Blue Team Lab

This repository is a **defensive, authorized training lab**, not a production deployment. This checklist must be completed **before changing repository visibility from private to public**.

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
- [ ] Choose whether to add a code **license**. Publishing as public does *not* automatically grant a license to reuse code; a license is optional.
- [ ] Confirm the repository owner is comfortable disclosing lab-specific hostnames and private `192.168.56.x` addresses.
- [ ] Change visibility to **public** in GitHub settings, then confirm the repository can be viewed while signed out.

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

**License:** decide intentionally. For a code reuse-friendly educational repo, MIT is a common option. If the goal is solely to showcase work and not grant rights to reuse, leaving it unlicensed is possible; GitHub can still display it publicly. This is the author's decision.

## Publish from GitHub

After the history review: repository **Settings → General → Danger Zone → Change repository visibility → Public**, following GitHub's confirmation prompts. [GitHub visibility documentation](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility).

Changing visibility exposes repository contents **and their Git history**. Do not equate public readability with permission to access the live Wazuh server; keep the manager behind private networking.

## M03 can remain open at publication

The lab's six **positive** detections are documented and LAB-006 has three verified negative controls. The remaining M03 negative controls for LAB-001 through LAB-005 are **quality enhancements** and must be accurately labeled **pending** until source telemetry and alert results have been checked. Do not claim production-ready detection coverage.
