#!/usr/bin/env python3
"""Static, dependency-free contract tests for the six LAB-001..006 Wazuh rules.

These tests do NOT run wazuh-analysisd, wazuh-logtest, Wazuh decoders, or PCRE2.
They inspect committed XML and evaluate only the current PCRE2-compatible
expression subset using Python's re module. LAB-006 uses a simplified
event-counting model, not Wazuh's real correlation state machine.

Run: python -m unittest discover -s tests -v
"""

import json
import re
import unittest
import xml.etree.ElementTree as ET
from collections import defaultdict, deque
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DETECTIONS = ROOT / "detections"
FIXTURES = ROOT / "tests" / "fixtures" / "synthetic_cases.json"


def load_suite():
    with FIXTURES.open(encoding="utf-8") as handle:
        return json.load(handle)


def parse_rule(filename):
    tree = ET.parse(DETECTIONS / filename)
    group = tree.getroot()
    if group.tag != "group":
        raise AssertionError(f"{filename}: expected <group> as XML root")
    rules = group.findall("rule")
    if len(rules) != 1:
        raise AssertionError(f"{filename}: expected exactly one <rule>")
    return rules[0]


def match_static_fields(rule, sample):
    """Match the declared parent SID and all <field> conditions.

    Python re is sufficient for the subset of PCRE2 syntax currently used
    in these five rules. This does not execute Wazuh parent decoder logic.
    """
    if rule.findtext("if_sid") != sample["parent_sid"]:
        return False

    conditions = rule.findall("field")
    if not conditions:
        raise AssertionError("Static rule without <field> conditions")

    for condition in conditions:
        if condition.get("type") != "pcre2":
            raise AssertionError("This harness only supports type=pcre2")
        name = condition.get("name")
        pattern = condition.text
        actual = sample["fields"].get(name, "")
        if not name or not pattern or re.search(pattern, actual) is None:
            return False
    return True


def model_correlation(rule, events):
    """Illustrative per-agent, per-target-user sliding-window model.

    This exercises the rule *configuration contract* only. The real engine
    may differ in details (state, event counting, alert precedence, timing).
    """
    source_id = rule.findtext("if_matched_sid")
    target_field = rule.findtext("same_field")
    threshold = int(rule.get("frequency"))
    window = int(rule.get("timeframe"))
    histories = defaultdict(deque)

    for event in sorted(events, key=lambda item: item["time"]):
        if event["parent_sid"] != source_id:
            continue
        if not event.get("agent") or not event.get(target_field):
            continue
        key = (event["agent"], event[target_field])
        now = event["time"]
        history = histories[key]
        while history and now - history[0] > window:
            history.popleft()
        history.append(now)
        if len(history) >= threshold:
            return True

    return False


class WazuhRuleContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.suite = load_suite()
        cls.rules = {
            filename: parse_rule(filename)
            for filename in [r["file"] for r in cls.suite["rules"]]
            + [cls.suite["correlation"]["file"]]
        }

    def test_six_expected_rules_and_unique_ids(self):
        actual_files = {p.name for p in DETECTIONS.glob("*.xml")}
        expected_files = set(self.rules)
        self.assertEqual(actual_files, expected_files)

        ids = []
        for filename, rule in self.rules.items():
            with self.subTest(file=filename):
                self.assertTrue(rule.get("id", "").isdigit())
                self.assertTrue(1 <= int(rule.get("level", "0")) <= 16)
                self.assertTrue((rule.findtext("description") or "").strip())
                ids.append(rule.get("id"))
        self.assertEqual(len(ids), len(set(ids)), "Duplicate custom rule IDs")
        self.assertEqual(
            set(ids), {"100120", "100121", "100122", "100123", "100124", "100150"}
        )

    def test_static_rule_metadata(self):
        for spec in self.suite["rules"]:
            with self.subTest(rule=spec["id"]):
                rule = self.rules[spec["file"]]
                self.assertEqual(rule.get("id"), spec["id"])
                self.assertEqual(int(rule.get("level")), spec["level"])
                self.assertEqual(rule.findtext("if_sid"), spec["parent_sid"])
                self.assertGreater(len(rule.findall("field")), 0)

    def test_static_positive_and_negative_samples(self):
        positives = negatives = 0
        for spec in self.suite["rules"]:
            rule = self.rules[spec["file"]]
            for sample in spec["samples"]:
                with self.subTest(rule=spec["id"], case=sample["name"]):
                    actual = match_static_fields(rule, sample)
                    self.assertIs(
                        actual,
                        sample["expected"],
                        f"Unexpected field contract for {spec['id']}: {sample['name']}",
                    )
                    if sample["expected"]:
                        positives += 1
                    else:
                        negatives += 1
        self.assertGreater(positives, 0)
        self.assertGreater(negatives, 0)

    def test_correlation_rule_metadata(self):
        spec = self.suite["correlation"]
        rule = self.rules[spec["file"]]
        self.assertEqual(rule.get("id"), spec["id"])
        self.assertEqual(int(rule.get("level")), spec["level"])
        self.assertEqual(rule.findtext("if_matched_sid"), spec["parent_sid"])
        self.assertEqual(int(rule.get("frequency")), spec["frequency"])
        self.assertEqual(int(rule.get("timeframe")), spec["timeframe"])
        self.assertEqual(rule.findtext("same_field"), spec["same_field"])

    def test_synthetic_correlation_scenarios(self):
        spec = self.suite["correlation"]
        rule = self.rules[spec["file"]]
        positives = negatives = 0
        for scenario in spec["scenarios"]:
            with self.subTest(case=scenario["name"]):
                actual = model_correlation(rule, scenario["events"])
                self.assertIs(actual, scenario["expected"])
                if scenario["expected"]:
                    positives += 1
                else:
                    negatives += 1
        self.assertGreaterEqual(positives, 1)
        self.assertGreaterEqual(negatives, 3)


if __name__ == "__main__":
    unittest.main()
