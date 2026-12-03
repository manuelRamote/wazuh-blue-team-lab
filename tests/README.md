# M05 — Automated detection rule checks

These tests make the six Wazuh rule files **reviewable and regression-testable without a running SIEM**. A separate repository-integrity suite checks reference configuration XML, documented ATT&CK mapping, local Markdown links and evidence references. All checks use the Python standard library.

> **Important:** The Python suite checks rule metadata, duplicate IDs and a limited subset of the declared PCRE2 expressions using Python's standard-library regex engine. The LAB-006 correlation tests use an **illustrative sliding-window model**, not the Wazuh correlation engine. **Passing tests does NOT prove that a Windows event is decoded, routed to the correct parent rule, or detected by Wazuh.**

## Run locally (Python 3.11+, standard library only)

From the repository root:

~~~bash
python -m unittest discover -s tests -v
~~~

No Wazuh installation, credentials, Windows machine or pip packages are needed.

The same command is configured in [.github/workflows/validate-detections.yml](../.github/workflows/validate-detections.yml), triggered for changes to rules, tests, configuration, architecture, documentation and evidence, and available through **Actions → Validate Wazuh lab rule contracts → Run workflow**.

**Latest manually verified CI snapshot (2026-12-02):** [GitHub Actions run 46946295513](https://github.com/manuelRamote/wazuh-blue-team-lab/actions/runs/46946295513), triggered via `workflow_dispatch`, finished with **`success`** on `main` at commit `b4e29647ae7b285de7cd3f1662dd3a293c65bf68`, which was current HEAD at verification. Earlier [run 46932963517](https://github.com/manuelRamote/wazuh-blue-team-lab/actions/runs/46932963517) also succeeded before the QA expansion. These results validate Python automated checks; they do **not** confirm Wazuh native rule-engine replay.

## What is covered

| Category | Automated assertion |
|---|---|
| XML integrity | Each detection file parses as XML and declares one `<rule>` inside a `<group>` |
| Identity | Six expected custom rule IDs (`100120`–`100124`, `100150`) are unique |
| Severity / chaining | Rule levels and `if_sid` or `if_matched_sid` match the committed specifications |
| Field contracts | Every `<field type="pcre2">` condition is evaluated against synthetic event values |
| Positive/negative examples | Synthetic matching and non-matching conditions for LAB-001–005 |
| Correlation shape | LAB-006 `frequency=5`, `timeframe=60`, grouping by `win.eventdata.targetUserName` |
| Correlation model | Positive five events, negative four events, separated events, mixed usernames, mixed agents and incorrect parent SID |
| Reference configuration | Sysmon and agent XML parse successfully; required event channels and basic filters exist |
| ATT&CK metadata | The six committed rules preserve their declared technique IDs or deliberately omit them |
| Repository integrity | Local Markdown links resolve; each case report links its detection XML; PNG evidence is referenced and must be stored under `evidence/` |
| Artifact guardrail | Obvious raw log, key, credential-container, packet-capture and VM disk filenames are rejected (not a full secret scan) |

**Current fixture set:** 25 synthetic field-condition cases for LAB-001–005 plus six simplified LAB-006 sequence scenarios, stored in [fixtures/synthetic_cases.json](fixtures/synthetic_cases.json).

The additional LAB-004 negative fixture models `C:\\Temp\\notpowershell.exe` targeting the same lab IP and port. It guards against accidental regex matching of executable-name suffixes and is **not** evidence of a Windows/Wazuh end-to-end test.

All fixture names and host/user strings are **invented demonstration data** or deliberately generic lab identifiers. They are **not exports of raw Security/Sysmon logs**. There are no passwords, security IDs, API tokens, client keys or real user identifiers in the fixtures.

### Important limitations

- Python `re` is **not PCRE2**. The expressions used by these five current rules are within the subset that Python can evaluate, but future PCRE2 features may require a dedicated PCRE2 runner. Do not extend these tests blindly.
- `parent_sid` in fixtures is **assumed**. The suite does not emulate Wazuh decoders, built-in parent rules, agent configuration, pre-decoding, or rule precedence.
- LAB-006's temporal tests run on **fabricated numeric timestamps**. Wazuh's session state, clock behavior, log collection delay, base-alert history and alert precedence are **not** emulated.
- The standalone JSON fixtures are **not directly compatible** with Wazuh `eventchannel` raw-log input. Do not pipe them to `wazuh-logtest` and claim a real alert.
- Only committed `detections/*.xml` is scanned. A real Manager may also have rules in `local_rules.xml`; the original lab checked them separately with `wazuh-analysisd -t`.

## LAB-005 historical replay candidate (2026-12-02)

A read-only `jq` query of `/var/ossec/logs/alerts/2026/Dec/ossec-alerts-01.json` found **two rule `100124` alert records** (2026-12-01 at `17:16:53.321+0000` and `17:22:28.377+0000`) with `full_log` present and length **2,722 characters** each; their decoder is `windows_eventchannel`.

**JSON format check completed (2026-12-02):** both `full_log` fields parsed successfully as objects with `win.system.providerName = Microsoft-Windows-Sysmon`, `win.system.eventID = 1`, and a present `win.eventdata.commandLine`. This does **not** prove that the CLI logtest will use the production-only `windows_eventchannel` decoder: it may decode this string as generic JSON. A native replay has **not** yet been executed. Do not copy the full event to GitHub or chat; it can contain Windows usernames, SIDs, hashes, host identifiers and other sensitive values. A corresponding negative case can be generated with deliberately changed command-line fields, clearly labeled as synthetic, after a real positive engine match is established.

### Safe first replay attempt (no log disclosure)

On the original Ubuntu lab Manager, the following sends **one** `full_log` directly to the interactive logtest engine, suppresses the event text, and checks its **exact** rule/level/decoder triple using the official `-U` option:

~~~bash
sudo jq -r '
  first(select((.rule.id | tostring) == "100124" and .full_log != null) | .full_log)
' /var/ossec/logs/alerts/2026/Dec/ossec-alerts-01.json |
  sudo /var/ossec/bin/wazuh-logtest -q -U '100124:8:windows_eventchannel' >/dev/null
echo "logtest match exit status: $?"
~~~

Exit status `0` means the input matched all three conditions. **A nonzero code here is not evidence that the actual LAB-005 production rule failed**: Windows EventChannel `full_log` replay can be decoded as `json` instead of `windows_eventchannel` in the CLI testing path, which alters parent rule matching. Do **not** modify Wazuh's built-in base rule `60000` or restart the working Manager merely to force a match. Keep the actual output/result documented and interpret it in the light of that limitation. More details in [Wazuh issue #36291](https://github.com/wazuh/wazuh/issues/36291).

### First native attempt — exact match did not reproduce (2026-12-02)

On the working Wazuh Manager, the first historical LAB-005 `full_log` was piped directly (without printing its content) to:

~~~bash
sudo /var/ossec/bin/wazuh-logtest -q -U '100124:8:windows_eventchannel'
~~~

The shell reported **exit status `1`**. This means the requested exact rule/level/decoder triple was **not confirmed** by that test; it **does not** invalidate the previously observed, real LAB-005 alert in Wazuh Manager/Dashboard. The decoding path is not yet diagnosed. Wazuh maintainers explain that raw Windows EventChannel JSON can be decoded as generic `json` by `wazuh-logtest` rather than the native eventchannel decoder ([Wazuh issue #25510](https://github.com/wazuh/wazuh/issues/25510)). **Do not edit Wazuh's built-in rules or restart the production/lab Manager just to force this replay.**

**Follow-up diagnostic verified (2026-12-02):** a quiet, filtered `wazuh-logtest -v` invocation of the same original `full_log` displayed:

~~~text
**Phase 2: Completed decoding.
    name: 'json'
~~~

The supplied output showed this Phase 2 decoder twice and **no Phase 3 rule ID or level**. This confirms that the interactive replay chose the generic `json` decoder rather than the original `windows_eventchannel` decoder. It explains the failed exact-match expectation, **not** a failure of LAB-005 during normal agent ingestion. An engine-level positive/negative replay of the actual Windows EventChannel rule remains **unverified**.

Wazuh staff describe this CLI limitation in [wazuh/wazuh#25510](https://github.com/wazuh/wazuh/issues/25510) and recommend a temporary change to built-in Windows base rule 60000 for debugging. **That workaround was not performed**: editing Wazuh-managed built-in rules on the operational lab introduces unnecessary risk and potential configuration drift. If a native regression test becomes necessary, run it later on an isolated, disposable Wazuh Manager instance with the rule change clearly scoped, reverted, and followed by a fresh validation. **Do not mark this test as passed.**

## Wazuh-native regression testing: still unverified

The lab has true positive alerts for LAB-001–006, Manager-ingested negative controls for LAB-001–005 (verified on 2026-12-03), and three negative correlation controls for LAB-006. These are **live-event validation results**, distinct from **native `wazuh-logtest` engine replay**. **The synthetic fixtures have not been independently replayed and validated against the Wazuh engine**. One read-only historical EventChannel replay was attempted and **failed the exact-match check** because it decoded as generic `json`, as recorded above.

To add a real engine-level regression check later, work **on the existing Ubuntu Wazuh Manager** without editing rules or restarting services:

1. Verify ruleset health: `sudo /var/ossec/bin/wazuh-analysisd -t` and confirm exit status `0`.
2. Run `sudo /var/ossec/bin/wazuh-logtest -v`. This opens an interactive **sandbox** for rule testing; it is not the same as sending traffic from a Windows endpoint.
3. Obtain a suitable **raw source log line in the exact format received by Wazuh** from a previously approved local lab test. Check whether a raw event is available; **an `alerts.json` alert document is not automatically equivalent to the original input**. Do not enable all-event archiving on a shared system merely to make test samples.
4. Paste the raw event into the interactive tool. Inspect **Phase 2** for the decoded fields and **Phase 3** for the resulting rule ID and level. For one simple case, start with LAB-001 positive `100120`; then a benign unrelated executable from the same raw format as a negative control.
5. For correlation rules, keep the same `wazuh-logtest` session while feeding the sequence; starting a new session resets history. Record matched rule IDs, decoder and evidence in a sanitized report.
6. If the raw Windows event is not available in a form accepted by logtest, document the blocker rather than fabricating a replay result.

Official references: [Wazuh testing decoders and rules](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html), [wazuh-logtest CLI](https://documentation.wazuh.com/current/user-manual/reference/tools/wazuh-logtest.html), [ruleset XML syntax and same_field](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html).

## Validation checklist before claiming M05 complete

- [x] Static XML/metadata and synthetic test suite committed.
- [x] Positive and negative fixtures written for multiple custom rules.
- [x] CI workflow configured for code changes.
- [x] **Confirm actual Python suite execution:** GitHub Actions [workflow runs](https://github.com/manuelRamote/wazuh-blue-team-lab/actions/workflows/validate-detections.yml) include successful runs on 2026-12-03; check the current branch run for the latest commit.
- [ ] **Confirm at least one Wazuh-native positive + negative logtest case** using a suitable raw log line, or explicitly retain this as a separate future integration test if accepting M05 as a static-test milestone.

For the rule-by-rule review and current integration gaps, see the [technical quality report](../docs/QUALITY_ASSURANCE.md).

The additional checks live in [test_repository_integrity.py](test_repository_integrity.py). They validate repository consistency only: passing XML syntax or link checks **does not** prove the Sysmon/Wazuh configuration will work after a fresh deployment.

Real investigation outcomes remain in the six [case reports](../test-cases/). This test harness adds a **fast, honest quality gate** rather than replacing them.
