#!/usr/bin/env python3
"""Exercise the examples through the CLI without tokens or network requests."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
# A complete multiset by severity prevents an unrelated HIGH from hiding a
# missing one. Repeated IDs represent distinct jobs, subjects or locations.
EXPECTED = {
    # exit, HIGH, MEDIUM, LOW, INFO
    "pinned": (0, "", "", "", ""),
    "hosted": (0, "", "", "", "HCP-001 HCP-001 HCP-001 HCP-001"),
    "harbor": (
        1, "PROV-001 PROV-002 PROV-003 PROV-006 PROV-007 CORE-003",
        "CORE-007 MOD-002", "IMG-003 FETCH-003", "PROV-010",
    ),
    "terraform": (1, "CORE-004 PROV-001 PROV-005 PROV-007", "CORE-007", "", ""),
    "terragrunt": (1, "PROV-004 PROV-005", "", "", "PROV-010"),
    "containers": (
        1, "CORE-008 IMG-001", "IMG-004 IMG-004",
        "IMG-002 IMG-003 IMG-003 IMG-003", "",
    ),
    "github": (1, "IMG-004 PROV-008", "BOT-001 CORE-006", "PROV-010", ""),
    "azure": (
        1, "CORE-001 CORE-002 PROV-001 PROV-002 PROV-007 PROV-007",
        "CORE-009 FETCH-002 IMG-001", "CORE-001", "META-003",
    ),
    "toolchain": (
        1, "CORE-003 CORE-003 CORE-003",
        "BOT-001 CORE-005 FETCH-001 PROV-006 PROV-006", "FETCH-003", "",
    ),
    "external": (
        4, "TMPL-004 MOD-001", "TMPL-001 TMPL-003 TMPL-005 TMPL-007 MOD-002",
        "TMPL-001", "HCP-001",
    ),
    "incomplete": (4, "CORE-004 PROV-006", "META-001", "", "META-002 META-003"),
}
GAPS = {
    "external": ["reference"] * 6,
    "incomplete": ["directory", "lineage", "excluded", "parse"],
}
NEEDS_EXTERNAL_DATA = {
    "LJ-PROV-009", "LJ-TMPL-002", "LJ-TMPL-006",
    "LJ-WIN-001", "LJ-WIN-002", "LJ-WIN-003",
}


class ExampleTest(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def call(self, status, *args):
        process = subprocess.run(
            [binary, *args], cwd=self.home, env={"HOME": str(self.home), "NO_COLOR": "1"},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
        )
        self.assertEqual(process.returncode, status, (args, process.stderr))
        self.assertEqual(process.stderr, b"")
        return json.loads(process.stdout)

    def scan(self, path, status):
        report = self.call(status, "scan", path, "--no-cache", "-f", "json")
        self.assertEqual(report["summary"]["exit_code"], status)
        self.assertEqual(report["stats"]["calls"], 0)
        self.assertEqual(report["summary"]["coverage_complete"], status != 4)
        self.assertEqual(len(report["coverage"]), 1)
        self.assertEqual(report["coverage"][0]["read"], "complete")
        return report

    def test_catalog_and_examples(self):
        self.assertEqual({p.name for p in EXAMPLES.iterdir() if p.is_dir()}, set(EXPECTED))
        seen = set()
        index = (EXAMPLES / "README.md").read_text()
        for name, (status, *groups) in EXPECTED.items():
            with self.subTest(name=name):
                report = self.scan(EXAMPLES / name, status)
                findings = report["findings"]
                for severity, rules in zip(("HIGH", "MEDIUM", "LOW", "INFO"), groups, strict=True):
                    self.assertCountEqual(
                        [row["rule"] for row in findings if row["severity"] == severity],
                        ["LJ-" + rule for rule in rules.split()],
                    )
                seen.update(row["rule"] for row in findings)
                gaps = report["coverage"][0]["gaps"]
                self.assertCountEqual([gap["kind"] for gap in gaps], GAPS.get(name, []))
                self.assertEqual(len({row["fingerprint"] for row in findings}), len(findings))
                self.assertEqual(report["summary"]["gating"], len(groups[0].split()))
                self.assertIn(f"| [{name}]({name}/) | {status} | {len(findings)} |", index)
        catalog = {row["id"] for row in self.call(0, "rules", "--format", "json")}
        self.assertEqual(catalog - seen, NEEDS_EXTERNAL_DATA)
        self.assertFalse(seen - catalog)

    def test_attribution(self):
        def rows(name, rule):
            report = self.scan(EXAMPLES / name, EXPECTED[name][0])
            return [r for r in report["findings"] if r["rule"] == "LJ-" + rule]

        self.assertEqual(rows("terragrunt", "PROV-004")[0]["subject"], "live/dev")
        self.assertEqual(rows("terraform", "PROV-007")[0]["exposure"]["readonly"], "true")
        self.assertEqual(rows("terraform", "PROV-005")[0]["path"], "modules/receipt/main.tf")
        self.assertEqual(rows("azure", "IMG-001")[0]["subject"], "registry.example.org/platform/runner")
        self.assertEqual(rows("azure", "CORE-009")[0]["subject"], "validate/.")
        self.assertCountEqual([r["subject"] for r in rows("azure", "PROV-007")],
                              ["preview/infra", "validate/infra"])
        self.assertEqual(rows("github", "BOT-001")[0]["subject"], "Dependabot")
        self.assertEqual(rows("toolchain", "BOT-001")[0]["subject"], "Renovate")
        self.assertEqual(rows("toolchain", "CORE-005")[0]["exposure"]["verification"],
                         "same-channel only")
        self.assertCountEqual([r["path"] for r in rows("toolchain", "PROV-006")],
                              ["Justfile", "Makefile"])
        self.assertCountEqual([r["subject"] for r in rows("containers", "IMG-003")],
                              ["redis", "nginx", "busybox"])
        self.assertCountEqual([r["subject"] for r in rows("containers", "IMG-004")],
                              ["hashicorp/packer", "hashicorp/consul"])
        hosted = rows("hosted", "HCP-001")
        self.assertEqual(Counter(r["exposure"]["certainty"] for r in hosted),
                         {"explicit": 3, "possible": 1})
        self.assertFalse(any(r["path"].startswith("enterprise/") for r in hosted))
        self.assertNotIn("example-team", json.dumps(hosted))

    def test_pins_change_the_result(self):
        # Change only disposable copies. Check that the quiet paths really
        # depend on the lock, digest and release age in the example.
        tree = shutil.copytree(EXAMPLES / "pinned", self.home / "pinned")
        (tree / ".terraform.lock.hcl").unlink()
        docker = tree / "Dockerfile"
        docker.write_text(docker.read_text().split("@sha256:")[0] + "\n")
        config = tree / "renovate.json"
        data = json.loads(config.read_text())
        del data["packageRules"][0]["minimumReleaseAge"]
        config.write_text(json.dumps(data))
        findings = self.scan(tree, 0)["findings"]
        self.assertCountEqual([r["rule"] for r in findings],
                              ["LJ-PROV-002", "LJ-IMG-001", "LJ-BOT-001"])
        (tree / ".terraform-version").write_text("latest\n")
        self.assertEqual(self.scan(tree, 1)["summary"]["gating"], 1)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: tests/examples.py PATH_TO_LOCKJAW")
    binary = Path(sys.argv.pop()).resolve(strict=True)
    unittest.main()
