#!/usr/bin/env python3
"""Repository consistency checks; these do not execute the Wazuh rule engine.

Run alongside test_rules.py with:
    python -m unittest discover -s tests -v
"""

import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
LAB_IDS = ("001", "002", "003", "004", "005", "006")


class RepositoryIntegrityTests(unittest.TestCase):
    def test_reference_xml_and_architecture_parse(self):
        for relative_path in (
            "config/sysmon-minimal.xml",
            "config/wazuh-agent-eventchannels.example.xml",
            "architecture/wazuh-blue-team-architecture.svg",
        ):
            with self.subTest(path=relative_path):
                ET.parse(ROOT / relative_path)

    def test_sysmon_reference_collects_expected_event_types(self):
        root = ET.parse(ROOT / "config/sysmon-minimal.xml").getroot()
        self.assertEqual(root.tag, "Sysmon")
        filters = root.find("EventFiltering")
        self.assertIsNotNone(filters)
        process = filters.find("ProcessCreate")
        registry = filters.find("RegistryEvent")
        network = filters.find("NetworkConnect")
        self.assertIsNotNone(process)
        self.assertIsNotNone(registry)
        self.assertIsNotNone(network)
        self.assertEqual(process.get("onmatch"), "exclude")
        self.assertEqual(registry.get("onmatch"), "include")
        self.assertEqual(network.get("onmatch"), "include")
        registry_patterns = [
            (field.text or "") for field in registry.findall("TargetObject")
        ]
        self.assertTrue(any("CurrentVersion" in item and "Run" in item for item in registry_patterns))
        self.assertTrue(any("RunOnce" in item for item in registry_patterns))
        destinations = network.findall("DestinationIp")
        self.assertTrue(any((item.text or "").strip() for item in destinations))

    def test_windows_agent_collects_sysmon_and_security(self):
        root = ET.parse(
            ROOT / "config/wazuh-agent-eventchannels.example.xml"
        ).getroot()
        self.assertEqual(root.tag, "ossec_config")
        channels = {}
        for localfile in root.findall("localfile"):
            name = localfile.findtext("location")
            self.assertNotIn(name, channels, "Duplicate channel collection block")
            channels[name] = localfile
        for name in ("Microsoft-Windows-Sysmon/Operational", "Security"):
            self.assertIn(name, channels)
            self.assertEqual(channels[name].findtext("log_format"), "eventchannel")
        security_query = channels["Security"].findtext("query") or ""
        self.assertNotRegex(security_query, r"EventID\s*!=\s*4625")
        if security_query:
            self.assertIn("Event/System", security_query)

    def test_case_reports_link_to_their_rules(self):
        for number in LAB_IDS:
            with self.subTest(lab=number):
                reports = sorted((ROOT / "test-cases").glob(f"LAB-{number}-*.md"))
                rules = sorted((ROOT / "detections").glob(f"LAB-{number}-*.xml"))
                self.assertEqual(len(reports), 1)
                self.assertEqual(len(rules), 1)
                self.assertIn(
                    f"../detections/{rules[0].name}",
                    reports[0].read_text(encoding="utf-8"),
                )

    def test_rule_mitre_mapping_is_consistent(self):
        expected = {
            "001": None,
            "002": "T1059.001",
            "003": "T1547.001",
            "004": None,
            "005": "T1053.005",
            "006": "T1110",
        }
        for number, technique in expected.items():
            rule_file = next((ROOT / "detections").glob(f"LAB-{number}-*.xml"))
            rule = ET.parse(rule_file).getroot().find("rule")
            self.assertIsNotNone(rule)
            self.assertEqual(rule.findtext("mitre/id"), technique)

    def test_local_markdown_links_resolve(self):
        """Check relative paths; external destinations and URL anchors are out of scope."""
        link_pattern = re.compile(r"!?(?:\[[^\]\n]*\])\(([^)\n]+)\)")
        for document in sorted(ROOT.rglob("*.md")):
            text = document.read_text(encoding="utf-8")
            for match in link_pattern.finditer(text):
                raw = match.group(1).strip().split(" ", 1)[0].strip("<>")
                parsed = urlsplit(raw)
                if parsed.scheme or parsed.netloc or not parsed.path:
                    continue
                target = (document.parent / unquote(parsed.path)).resolve()
                with self.subTest(file=document.relative_to(ROOT).as_posix(), link=raw):
                    self.assertTrue(target.is_relative_to(ROOT), "Link exits repository")
                    self.assertTrue(target.exists(), f"Missing relative link target: {raw}")
                    if raw.endswith("/"):
                        self.assertTrue(target.is_dir(), f"Expected directory: {raw}")
                    else:
                        self.assertTrue(target.is_file(), f"Expected file: {raw}")

    def test_no_obvious_raw_secret_or_vm_artifacts(self):
        """Filename guardrail only; not a secret scanner or history audit."""
        forbidden_names = {"client.keys", "ossec.conf", "authd.pass", "alerts.json",
                           "archives.json"}
        forbidden_extensions = {".evtx", ".pcap", ".pcapng", ".pfx", ".p12",
                                ".vdi", ".vmdk", ".vhd", ".vhdx", ".ova"}
        for path in ROOT.rglob("*"):
            if not path.is_file() or any(
                part in {".git", "__pycache__", ".venv"} for part in path.parts
            ):
                continue
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                self.assertNotIn(path.name.lower(), forbidden_names)
                self.assertNotIn(path.suffix.lower(), forbidden_extensions)

    def test_evidence_pngs_stay_in_evidence_directory(self):
        for image in ROOT.rglob("*.png"):
            if ".git" in image.parts:
                continue
            with self.subTest(path=image.relative_to(ROOT).as_posix()):
                self.assertEqual(
                    image.parent, ROOT / "evidence",
                    "Place reviewed evidence images under evidence/, not the repository root",
                )

    def test_every_png_is_referenced(self):
        report_text = "\n".join(
            path.read_text(encoding="utf-8")
            for folder in ("test-cases", "evidence")
            for path in (ROOT / folder).glob("*.md")
        )
        for image in sorted((ROOT / "evidence").glob("*.png")):
            with self.subTest(image=image.name):
                self.assertIn(image.name, report_text, "Unreferenced evidence screenshot")


if __name__ == "__main__":
    unittest.main()
