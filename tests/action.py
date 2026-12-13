"""Run the composite action's Bash steps offline after go mod download."""

import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Execute the actual Bash blocks. The runner resolves expressions and setup-go in CI.
BUILD, SCAN = (
    textwrap.dedent(block.split("\n    - ", 1)[0])
    for block in (ROOT / "action.yml").read_text().split("      run: |\n")[1:]
)


class ScanAction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.runner = Path(temp.name)
        cls.checkout = cls.runner / "caller"
        cls.checkout.mkdir()
        (cls.checkout / "go.work").write_text("invalid caller workspace\n")
        (cls.checkout / ".terraform-version").write_text("latest\n")
        cls.env = {
            "PATH": os.environ["PATH"], "HOME": str(cls.runner),
            "GITHUB_ACTION_PATH": str(ROOT), "RUNNER_TEMP": str(cls.runner),
            "GOTOOLCHAIN": "local", "GOWORK": "off", "GOPROXY": "off",
            "GOENV": "off", "CGO_ENABLED": "0",
        }
        # Use the caller's downloaded modules without passing credentials to the scan.
        cache_env = {**cls.env, "HOME": str(Path.home())}
        for key in ("GOMODCACHE", "GOCACHE", "GOPATH"):
            if key in os.environ:
                cache_env[key] = os.environ[key]
        paths = subprocess.check_output(
            ["go", "env", "GOMODCACHE", "GOCACHE"], cwd=ROOT, text=True, env=cache_env,
        )
        cls.env["GOMODCACHE"], cls.env["GOCACHE"] = paths.splitlines()
        result, outputs = cls.step(BUILD)
        if result.returncode:
            raise RuntimeError(result.stderr)
        cls.binary = Path(outputs["work"]) / "lockjaw"

    @classmethod
    def step(cls, script, **inputs):
        with tempfile.NamedTemporaryFile(dir=cls.runner) as output:
            result = subprocess.run(
                ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
                env={**cls.env, **inputs, "GITHUB_OUTPUT": output.name},
                cwd=cls.checkout, timeout=180, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            )
            return result, dict(line.split("=", 1) for line in output.read().decode().splitlines())

    def scan(self, code, *, targets=".", gate="high", scope="all", output="", fmt="sarif", require="true"):
        with tempfile.TemporaryDirectory(dir=self.runner) as work:
            (Path(work) / "lockjaw").symlink_to(self.binary)
            result, outputs = self.step(
                SCAN, WORK=work, TARGETS=targets, FAIL_ON=gate, GATE_SCOPE=scope,
                FORMAT=fmt, REQUIRE_INPUTS=require, BASELINE="", OUTPUT=str(output),
            )
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertEqual(outputs["exit-code"], str(code))
            if code in (2, 5):
                self.assertEqual(outputs["published"], "false")
                self.assertNotIn("path", outputs)
                return
            self.assertEqual(outputs["published"], "true")
            path = Path(outputs["path"])
            if output:
                self.assertEqual(path, output)
            else:
                self.assertEqual(path.parent, Path(work))
            self.assertEqual(path.stat().st_mode & 0o077, 0)
            return json.loads(path.read_text())

    def test_guide_workflow_in_caller_checkout(self):
        guide = (ROOT / "docs/guides/github-action.md").read_text()
        workflow = guide.split("```yaml\n", 1)[1].split("```", 1)[0]
        with tempfile.TemporaryDirectory(dir=self.checkout) as source:
            file = Path(source) / ".github/workflows/lockjaw.yml"
            file.parent.mkdir(parents=True)
            file.write_text(workflow)
            report = self.scan(0, targets=source, fmt="json")
            self.assertTrue(report["summary"]["coverage_complete"])
            self.assertFalse(report["findings"])
            sarif = self.scan(0, targets=source)
            self.assertEqual(sarif["properties"]["lockjaw"]["pinOnly"], 2)
            rows = report["dependencies"]
            self.assertCountEqual([row["source"] for row in rows], ["actions/checkout", "Excoriate/lockjaw"])
            for row in rows:
                self.assertEqual(row["status"], "pin-only")
                self.assertEqual(row["kind"], "action")
                self.assertRegex(row["ref"], r"^[0-9a-f]{40}$")
                self.assertNotIn("commit", row)

            (Path(source) / ".terraform-version").write_text("latest\n")
            gated = self.scan(1, targets=source, fmt="json")
            self.assertEqual([f["rule"] for f in gated["findings"]], ["LJ-CORE-003"])
            for ref in ("main", "v4", "abcde12", "${{ inputs.ref }}"):
                with self.subTest(ref=ref):
                    file.write_text(workflow.replace(rows[0]["ref"], ref))
                    partial = self.scan(4, targets=source, fmt="json")
                    self.assertFalse(partial["summary"]["coverage_complete"])
                    self.assertIn("reference", {gap["kind"] for gap in partial["coverage"][0]["gaps"]})

    def test_gate_scope_preserves_all_rows(self):
        with tempfile.TemporaryDirectory(dir=self.checkout) as source:
            (Path(source) / "pipeline.yml").write_text("steps: []\ncontainer: acme/web:latest\n")
            full = self.scan(1, targets=source, fmt="json")
            limited = self.scan(0, targets=source, scope="terraform", fmt="json")
            self.assertEqual(full["findings"][0]["scope"], "hygiene")
            self.assertEqual(limited["findings"][0]["disposition"], "reported")
            self.assertEqual(limited["summary"]["gating"], 0)
            hygiene = self.scan(1, targets=source, scope="hygiene", fmt="json")
            self.assertEqual(hygiene["summary"]["gate_scope"], "hygiene")
            self.scan(2, targets=source, scope="unknown")

    def test_missing_checkout_cannot_pass_by_default(self):
        with tempfile.TemporaryDirectory(dir=self.checkout) as source:
            report = self.scan(4, targets=source, fmt="json", gate="none")
            self.assertTrue(report["coverage"][0]["no_inputs"])
            self.assertEqual(report["coverage"][0]["gaps"][0]["kind"], "no-inputs")
            self.assertFalse(report["summary"]["coverage_complete"])
            self.scan(2, targets=source, require="sometimes")
            self.scan(0, targets=source, require="false", fmt="json")

    def test_scans_caller_and_writes_sarif(self):
        report = self.scan(0, gate="none")
        self.assertEqual(report["version"], "2.1.0")
        self.assertIn("LJ-CORE-003", {r["ruleId"] for r in report["runs"][0]["results"]})

    def test_failed_gate_keeps_report_and_rejects_reuse(self):
        path = self.runner / "review.json"
        report = self.scan(1, fmt="json", output=path)
        self.assertEqual(report["summary"]["exit_code"], 1)
        original = path.read_bytes()
        self.scan(5, gate="none", output=path)
        self.assertEqual(path.read_bytes(), original)

    def test_rejects_invalid_targets_and_checkout_output(self):
        self.scan(2, targets="gh:")
        self.scan(2, targets=".\n--fail-on=none")
        self.scan(2, output=self.checkout / "report.sarif")
        link = self.runner / "broken-link"
        link.symlink_to(self.checkout / "absent")
        self.scan(5, output=link)
        self.assertTrue(link.is_symlink())


if __name__ == "__main__":
    unittest.main()
