"""Offline process tests. Run python3 tests/acceptance.py bin/lockjaw on Unix."""

import csv
import json
import os
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from pathlib import Path


HARBOR = Path("examples/harbor").resolve(strict=True)
TIMEOUT = 10


def read_until(fd, *markers):
    data = bytearray()
    deadline = time.monotonic() + TIMEOUT
    while not any(marker in data for marker in markers):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise AssertionError(f"timed out waiting for {markers!r}, saw {data[-500:]!r}")
        chunk = os.read(fd, 65536)
        if not chunk:
            raise AssertionError(f"EOF before {markers!r}, saw {data[-500:]!r}")
        data.extend(chunk)
    return bytes(data)


class Lockjaw(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.work = self.home / "work"
        self.work.mkdir()
        # Never pass the caller's tokens, CLI settings or caches to the binary.
        self.env = {"HOME": str(self.home), "TERM": "xterm-256color", "NO_COLOR": "1"}

    def call(self, code, *args, stdout=subprocess.PIPE):
        result = subprocess.run(
            [binary, *args], cwd=self.home, env=self.env, timeout=TIMEOUT,
            stdin=subprocess.DEVNULL, stdout=stdout, stderr=subprocess.PIPE,
        )
        self.assertEqual(result.returncode, code, (args, result.stderr))
        self.assertNotIn(b"\x1b", (result.stdout or b"") + result.stderr)
        if code in (2, 3, 5):
            self.assertTrue(result.stderr)
            self.assertFalse(result.stdout)
        return result

    def scan(self, code, *args):
        p = self.call(code, "scan", *args, "-f", "json")
        self.assertEqual(p.stderr, b"")
        report = json.loads(p.stdout)
        self.assertEqual(report["schema"], "lockjaw/report/v1")
        self.assertEqual(report["summary"]["exit_code"], code)
        self.assertEqual(report["stats"]["calls"], 0)
        return report

    def save_harbor(self):
        path = self.home / "scan.json"
        p = self.call(1, "scan", HARBOR, "-f", "json", "-o", path)
        self.assertEqual((p.stdout, p.stderr), (b"", b""))
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        return path

    def test_diff_policy_and_report_preservation(self):
        (self.work / ".terraform-version").write_text("latest")
        before, after = self.home / "before.json", self.home / "after.json"
        self.call(1, "scan", self.work, "-o", before)
        original = before.read_bytes()
        for flags, result in ((["--fail-on", "none"], 0), (["--gate-scope", "hygiene"], 0),
                              (["--allow-partial"], 1), (["--preview"], 1),
                              (["--trust-repo-suppressions"], 1)):
            self.call(result, "scan", self.work, *flags, "-o", after, "--force")
            for fmt in ("text", "json"):
                self.assertIn(b"matching gates", self.call(2, "diff", before, after, "-f", fmt).stderr)
        for args in (["scan", self.work], ["view", after], ["diff", after, after],
                     ["tickets", after], ["fix", after, "--dry-run"]):
            self.assertIn(b"--force", self.call(5, *args, "-o", before).stderr)
            self.assertEqual(original, before.read_bytes())
        self.call(2, "view", before, "-o", before, "--force")
        self.call(2, "view", before, "--force")
        self.call(2, "tickets", before, "--owner", "")
        self.call(2, "consumers", before, "--of", "team/shared ")
        summary = self.home / "readme.md"
        self.call(1, "view", before, "-o", summary)
        self.assertEqual(summary.read_bytes(), self.call(1, "view", before, "-f", "md").stdout)
        error = self.call(5, "view", before, "-o", self.home / "missing/out.json").stderr
        self.assertNotIn(b".lockjaw-", error)
        self.assertIn(b"folder", error)
        tampered = json.loads(original)
        tampered["findings"] = []
        after.write_text(json.dumps(tampered))
        self.call(2, "view", after, "--brief")
        (self.work / ".terraform-version").unlink()
        self.call(0, "scan", self.work, "-o", after, "--force")
        self.assertIn(b"0 fixed", self.call(4, "diff", before, after).stdout)

    def test_inferred_root_and_missing_init_directory(self):
        file = self.work / "main.tf"
        body = 'terraform {\n required_providers {\n  azurerm = { source = "hashicorp/azurerm", version = ">= 3.0" }\n }\n}\n'
        file.write_text(body)
        self.assertEqual(self.scan(0, self.work)["findings"][0]["rule"], "LJ-PROV-010")
        (self.work / "envs/prod").mkdir(parents=True)
        (self.work / "config/envs/prod").mkdir(parents=True)
        for name in ("terraform.tfvars", "dev.auto.tfvars.json", "terraform.tfstate",
                     "terraform.tfstate.backup", "envs/prod.tfvars", "envs/prod/prod.tfvars",
                     "config/envs/prod/prod.tfvars"):
            sibling = self.work / name
            sibling.write_bytes(b"never-read-this-value\x00\xff")
            result = self.scan(1, self.work)
            self.assertTrue(result["summary"]["coverage_complete"])
            self.assertNotIn("never-read-this-value", json.dumps(result))
            row = next(f for f in result["findings"] if f["rule"] == "LJ-PROV-001")
            self.assertEqual(row["severity"], "HIGH")
            self.assertIn("filename", row["exposure"]["root_basis"])
            first = result["coverage"][0]["commit"]
            sibling.write_bytes(b"entirely different")
            self.assertEqual(self.scan(1, self.work)["coverage"][0]["commit"], first)
            sibling.unlink()
        file.write_text(body + 'provider "azurerm" {}\nresource "azurerm_resource_group" "rg" {}\n')
        rows = {f["rule"]: f for f in self.scan(1, self.work)["findings"]}
        for rule in ("LJ-PROV-001", "LJ-PROV-002"):
            self.assertEqual(rows[rule]["severity"], "HIGH")
            self.assertIn("inferred", rows[rule]["exposure"]["root_basis"])
        baseline = self.home / "baseline.json"
        self.call(0, "baseline", "create", baseline, self.work)
        entry = json.loads(self.call(0, "baseline", "show", baseline).stdout)["entries"][0]
        self.assertTrue(self.work.samefile(entry["repository"]))
        self.assertIn(entry["rule"], rows)
        self.assertEqual(entry["path"], "main.tf")
        file.unlink()
        (self.work / "azure-pipelines.yml").write_text(
            "steps:\n- script: terraform init\n  workingDirectory: deploy/terraform\n"
            "- script: terraform apply -auto-approve\n  workingDirectory: deploy/terraform\n")
        report = self.scan(4, self.work)
        self.assertFalse(report["summary"]["coverage_complete"])
        self.assertIn("deploy/terraform", report["coverage"][0]["gaps"][0]["reason"])
        self.assertIn(b"--allow-partial", self.call(1, "scan", self.work, "--allow-partial").stdout)
        (self.work / "deploy/terraform").mkdir(parents=True)
        (self.work / "deploy/terraform/main.tf").write_text(body)
        self.assertTrue(self.scan(1, self.work)["summary"]["coverage_complete"])

    def test_diff_policy_inputs(self):
        (self.work / ".terraform-version").write_text("latest")
        before = self.home / "before.json"
        after = self.home / "after.json"
        baseline = self.home / "ceiling.json"
        config = self.home / "policy.yaml"
        config.write_text('suppressions:\n- rule: LJ-CORE-003\n  reason: allow example\n'
                          '  owner: Example\n  expires: "2099-12-31"\n')
        self.call(1, "scan", self.work, "-o", before)
        self.call(0, "baseline", "create", baseline, self.work)
        for option in ("--gating", "--brief", "--plain", "--open"):
            self.call(2, "baseline", "create", baseline, self.work, option)
        for option, name in (("--baseline", baseline), ("--config", config)):
            self.call(0, "scan", self.work, option, name, "-o", after, "--force")
            accepted = json.loads(after.read_bytes())
            self.assertRegex(accepted["options"]["acceptance_digest"], "^[a-f0-9]{64}$")
            for paths in ((before, after), (after, before)):
                self.assertIn(b"baseline", self.call(2, "diff", *paths).stderr)
            self.call(0, "diff", after, after)
        self.call(1, "scan", self.work, "--trust-repo-suppressions", "-o", before, "--force")
        (self.work / ".lockjaw.yaml").write_bytes(config.read_bytes())
        self.call(0, "scan", self.work, "--trust-repo-suppressions", "-o", after, "--force")
        self.call(2, "diff", before, after)

    def test_command_discovery(self):
        self.assertIn(b"lockjaw scan", self.call(2, "scna").stderr)
        self.assertIn(b"--format", self.call(2, "scan", "--formta", "json").stderr)
        self.call(2, "completion", "invalid")
        for shell in ("bash", "zsh", "fish", "powershell"):
            script = self.call(0, "completion", shell).stdout
            prefix = b"-l " if shell == "fish" else b"--"
            self.assertIn(prefix + b"gate-scope", script)
            self.assertIn(prefix + b"expect-repo", script)
        self.assertIn(b"assumed", self.call(2, "explain", "missing").stderr)

    def test_explicit_filters_reveal_titles_and_folded_severities(self):
        path = self.save_harbor()
        for option, value, expected in [
            ("--filter", "Upgrade during init", b"LJ-PROV-006"),
            ("--filter", "missing root lock", b"LJ-PROV-002"),
            ("--severity", "info", b"LJ-"),
            ("--rule", "LJ-IMG-003", b"LJ-IMG-003"),
        ]:
            with self.subTest(value=value):
                row = self.call(1, "view", path, option, value)
                self.assertIn(expected, row.stdout)
                self.assertIn(b"6 gating", row.stdout)
        folded = self.call(1, "view", path, "--rule", "LJ-IMG-003", "--show", "high")
        self.assertNotIn(b"LJ-IMG-003", folded.stdout)

    def test_empty_csv_selection_keeps_original_counts(self):
        for gate, status, count in [("none", 0, "0"), ("high", 1, "6")]:
            result = self.call(status, "scan", HARBOR, "--filter", "absent",
                               "--fail-on", gate, "-f", "csv")
            rows = list(csv.DictReader(result.stdout.decode().splitlines()))
            self.assertEqual([x["kind"] for x in rows], ["target", "coverage"])
            for row in rows:
                self.assertEqual(row["original_count"], "11")
                self.assertEqual(row["exported_count"], "0")
                self.assertEqual(row["gating"], count)

    def test_agent_skills_and_documented_scan(self):
        names = json.loads(self.call(0, "skills", "list", "--format", "json").stdout)
        directory = self.home / "skills"
        self.call(0, "skills", "install", directory)
        self.call(0, "skills", "install", directory)
        for name in names:
            body = self.call(0, "skills", "show", name).stdout
            self.assertEqual((directory / name / "SKILL.md").read_bytes(), body)
        self.call(2, "skills", "show", "../invalid")
        self.call(2, "skills", "install")
        self.call(5, "skills", "install", self.save_harbor())
        result = self.call(1, "scan", "--no-tui", "--no-cache", "--format", "json", "--", HARBOR)
        self.assertEqual(json.loads(result.stdout)["summary"]["gating"], 6)
        saved = self.call(1, "view", "--no-tui", "--format", "json", "--", self.home / "scan.json")
        self.assertEqual(json.loads(saved.stdout)["summary"]["gating"], 6)

    def test_partial_read_preserves_findings_and_never_replaces_baseline(self):
        clean = self.scan(0, self.work)
        self.assertTrue(clean["summary"]["coverage_complete"])
        self.assertEqual(clean["findings"], [])
        (self.work / ".terraform-version").write_text("latest\n")
        (self.work / "unread.tf").symlink_to("missing")
        for code, flags in [(4, []), (1, ["--allow-partial"])]:
            report = self.scan(code, self.work, *flags)
            self.assertFalse(report["summary"]["coverage_complete"])
            self.assertEqual(report["coverage"][0]["read"], "partial")
            (finding,) = report["findings"]
            self.assertEqual(finding["rule"], "LJ-CORE-003")
            self.assertTrue(finding["partial"])
            self.assertEqual(finding["disposition"], "gating")
        previous = self.home / "baseline.json"
        previous.write_bytes(b"previous")
        p = self.call(4, "baseline", "create", previous, self.work, "--allow-partial")
        self.assertEqual(p.stdout, b"")
        self.assertIn(b"baseline unchanged", p.stderr)
        self.assertEqual(previous.read_bytes(), b"previous")

    def test_allow_partial_does_not_hide_unparsed_paths(self):
        name = "bad\x1b[31m-name.tf"
        (self.work / name).write_text("terraform {\n")
        plain = self.call(4, "scan", self.work)
        self.assertIn(b"bad", plain.stdout)
        self.assertIn(b"LJ-META-001", plain.stdout)
        # A terminal must never see the embedded escape. JSON retains the path.
        report = self.scan(0, self.work, "--allow-partial")
        self.assertFalse(report["summary"]["coverage_complete"])
        self.assertEqual(report["coverage"][0]["analysis"], "incomplete")
        self.assertEqual(report["findings"][0]["path"], name)

    def test_missing_tokens_report_both_platforms(self):
        p = self.call(3, "scan", "gh:example", "ado:example", "-f", "json")
        for name in (b"GH_TOKEN", b"GITHUB_TOKEN", b"AZURE_DEVOPS_EXT_PAT", b"ADO_TOKEN",
                     b"SYSTEM_ACCESSTOKEN", b"AZDO_PERSONAL_ACCESS_TOKEN", b"AZURE_DEVOPS_TOKEN"):
            self.assertIn(name, p.stderr)

    def test_invalid_export_does_not_switch_accounts(self):
        for target, name, alternate in [("gh:example", "GH_TOKEN", "GITHUB_TOKEN"),
                                        ("ado:example", "AZURE_DEVOPS_EXT_PAT", "ADO_TOKEN")]:
            self.env[name] = " invalid-identity"
            self.env[alternate] = " alternate-identity"
            p = self.call(3, "scan", target, "-f", "json")
            self.assertIn(name.encode(), p.stderr)
            self.assertNotIn(alternate.encode(), p.stderr)
            self.assertNotIn(b"-identity", p.stderr + p.stdout)

    def test_first_screen_fits_a_small_terminal(self):
        help_text = self.call(0).stdout
        for word in (b"ado:org/My Project", b"gh:owner/repo --open", b"--html", b"--plain", b"resize"):
            self.assertIn(word, help_text)
        lines = help_text.decode().splitlines()
        self.assertLessEqual(len(lines), 22)  # Leave room for the command and prompt.
        for line in lines:
            self.assertLess(len(line), 80, line)

    def test_discovery_and_empty_inputs(self):
        for command, flag in [(["auth", "check"], "--timeout"), (["consumers"], "--expect-repo"),
                              (["tickets"], "--owner-for"), (["fix"], "--platform"), (["diff"], "--format")]:
            screen = self.call(0, *command, "--help").stdout
            self.assertIn(b"Options", screen)
            self.assertIn(flag.encode(), screen)
            self.assertEqual(self.call(0, "help", *command).stdout, screen)
        self.assertIn(b"130 interrupted", self.call(0).stdout)
        r = self.scan(0, self.work, "--fail-on", "HIGH")
        self.assertEqual(r["summary"]["gate"], "high")
        self.assertTrue(r["coverage"][0]["no_inputs"])
        conflict = self.call(2, "scan", self.work, "--require-inputs", "--allow-partial")
        for flag in (b"--allow-partial", b"--require-inputs"):
            self.assertIn(flag, conflict.stderr)
        policy = self.home / "policy.yaml"
        policy.write_text("# no settings yet\n")
        self.assertIn(b"empty policy", self.call(2, "scan", self.work, "--config", policy).stderr)
        strict = self.scan(4, self.work, "--require-inputs", "--allow-partial=false")
        self.assertEqual(strict["coverage"][0]["gaps"][0]["kind"], "no-inputs")
        self.assertFalse(strict["summary"]["coverage_complete"])
        (self.work / "readme.txt").write_text("only prose")
        self.scan(4, self.work, "--require-inputs", "--fail-on", "none")
        for fmt in ("table", "html", "compact"):
            self.assertIn(b"No supported files", self.call(0, "scan", self.work, "-f", fmt).stdout)
        for flag in ("--include", "--exclude"):
            self.assertIn(b"remote listings", self.call(2, "scan", self.work, flag, "*").stderr)
        (self.work / ".terraform-version").write_text("latest")
        self.assertNotIn("no_inputs", self.scan(1, self.work, "--fail-on", "HIGH")["coverage"][0])

    def test_plain_html_and_spreadsheet_routes(self):
        before = self.save_harbor()
        short = self.call(1, "view", before, "--plain", "--gating").stdout
        self.assertIn(b"Showing 6 of 11 findings.", short)
        self.assertEqual(short.count(b"LJ-"), 6)
        self.assertIn(b".github/workflows/plan.yml:12", short)
        self.assertNotIn(b"Evidence", short)
        self.assertEqual(short, self.call(1, "scan", HARBOR, "-f", "compact", "--gating").stdout)
        tsv = self.call(1, "view", before, "-f", "tsv", "--gating").stdout.decode()
        rows = list(csv.DictReader(tsv.splitlines(), delimiter="\t"))
        self.assertEqual(len([r for r in rows if r["kind"] == "finding"]), 6)
        self.assertTrue(all(r["gating"] == "6" and r["original_count"] == "11" for r in rows))
        dest = self.home / "Team #1.html"
        self.call(1, "view", before, "--html", dest)
        self.assertEqual(dest.read_bytes(), self.call(1, "view", before, "-f", "html").stdout)
        self.assertEqual(dest.stat().st_mode & 0o077, 0)
        original = dest.read_bytes()
        denied = self.call(5, "scan", HARBOR.parent / "incomplete", "--html", dest)
        self.assertIn(b"--force", denied.stderr)
        self.assertEqual(original, dest.read_bytes())
        self.call(4, "scan", HARBOR.parent / "incomplete", "--html", dest, "--force")
        self.assertIn(b"unfinished.tf", dest.read_bytes())
        for conflict in (["--plain", "--open"], ["--plain", "-f", "json"],
                         ["--open", "-o", "unsafe.command"], ["--html", "bad.txt"],
                         ["--html", "test.html", "-o", "other"]):
            self.call(2, "scan", HARBOR, *conflict)

    def test_local_target_validation_precedes_partial_and_remote_access(self):
        for root in [self.work / "absent", self.work / "absent" / ".."]:
            for args in [[], ["--allow-partial"]]:
                result = self.call(2, "scan", "gh:example", root, *args, "-f", "json")
                self.assertIn(b"local target", result.stderr)
                self.assertNotIn(b"authentication", result.stderr)
        self.assertEqual(self.scan(0, self.work, "--allow-partial")["findings"], [])

    def test_scope_and_gate_are_independent(self):
        pipeline = self.work / "azure-pipelines.yml"
        pipeline.write_text("container: mcr.microsoft.com/powershell:latest\nsteps: []\n")
        full = self.scan(1, self.work)
        self.assertEqual(full["findings"][0]["title"], "Floating pipeline image")
        self.assertEqual(full["findings"][0]["scope"], "hygiene")
        self.assertNotIn("tf-image", full["findings"][0]["name"])
        filtered = self.scan(1, self.work, "--scope", "terraform")
        self.assertEqual(filtered["summary"], full["summary"])
        self.assertEqual(filtered["findings"], [])
        self.assertIn(b"1 gating", self.call(1, "scan", self.work, "--scope", "terraform", "--plain").stdout)
        scoped = self.scan(0, self.work, "--gate-scope", "terraform")
        self.assertEqual(scoped["findings"][0]["disposition"], "reported")
        self.assertEqual(scoped["summary"]["gate_scope"], "terraform")
        self.assertEqual(self.scan(1, self.work, "--gate-scope", "hygiene")["summary"]["gating"], 1)
        saved = self.home / "scoped.json"
        saved.write_text(json.dumps(scoped))
        self.assertIn(b"Terraform only", self.call(0, "view", saved, "--plain").stdout)
        self.call(2, "view", saved, "--gate-scope", "all")
        self.call(2, "scan", self.work, "--gate-scope", "typo")
        pipeline.write_text("container: hashicorp/terraform:1.10.3\nsteps:\n- script: terraform version\n- script: terraform plan\n")
        actual = self.scan(1, self.work, "--gate-scope", "terraform")
        observed = {f["rule"]: f for f in actual["findings"]}
        self.assertEqual(observed["LJ-CORE-004"]["severity"], "HIGH")
        self.assertEqual(observed["LJ-IMG-001"]["severity"], "MEDIUM")
        self.assertIn(b"Same fix", self.call(1, "scan", self.work, "--no-tui").stdout)
        (self.work / "unparsed.tf").write_text("unfinished {")
        self.scan(4, self.work, "--gate-scope", "terraform")

    def test_offline_review_commands(self):
        path = self.save_harbor()
        for cmd in ("rules", "version"):
            self.assertEqual(self.call(0, cmd, "-f", "json").stdout, self.call(0, cmd, "--format", "json").stdout)
        for cmd in ("consumers", "diff", "tickets", "fix", "scan"):
            screen = self.call(0, cmd, "--help").stdout
            self.assertTrue(screen.startswith(f"lockjaw {cmd} ".encode()), cmd)
        for word in ("assumed", "contingent", "judged", "credential-visible", "partial", "discovery"):
            self.assertGreater(len(self.call(0, "explain", word).stdout), 40)
        doc = self.call(1, "tickets", path, "--gating", "--owner", "Platform").stdout
        self.assertIn(b"Platform", doc)
        self.assertIn(b"### Verify", doc)
        steps = self.call(1, "fix", path, "--dry-run", "--platform", "linux_amd64").stdout
        self.assertIn(b"providers lock -platform=linux_amd64", steps)
        self.assertIn(b"!.terraform.lock.hcl", steps)
        self.assertNotIn(b"darwin_arm64", steps)
        self.assertIn(b"--dry-run is required", self.call(2, "fix", path).stderr)
        self.call(2, "fix", path, "--dry-run", "--platform", "linux_x;bad")
        self.call(2, "diff", path, path, "-o", path)
        self.assertIn(b"unchanged", self.call(1, "diff", path, path).stdout.lower())
        diff = json.loads(self.call(1, "diff", path, path, "-f", "json").stdout)
        self.assertEqual(diff["counts"]["unchanged"], len(json.loads(path.read_bytes())["findings"]))
        legacy = json.loads(path.read_bytes())
        del legacy["dependencies"]
        path.write_text(json.dumps(legacy))
        self.call(2, "consumers", path, "--of", "team/shared")
        self.call(1, "view", path, "--plain")
        self.call(2, "consumers", path, "--of", "team/shared", "--limit", "0")

    def test_remediation_selection_and_owners(self):
        path = self.save_harbor()
        args = ["tickets", path, "--scope", "terraform", "--repo", HARBOR, "--owner", "General",
                "--owner-for", f"{HARBOR}=Network", "--gating", "--filter", "network"]
        page = self.call(1, *args, "--limit", "1").stdout
        self.assertIn(b"**Owner** `Network`", page)
        self.assertNotIn(b"General", page)
        self.assertEqual(page.count(b"\n## "), 1)
        self.assertIn(b"LJ-PROV-001 + LJ-PROV-002", page)
        self.assertEqual(self.call(1, *args, "--group-by", "repo").stdout.count(b"\n## "), 1)
        self.assertIn(b"offset 0", page)
        empty = self.call(1, *args, "--offset", "999").stdout
        self.assertIn(b"Showing 0 of", empty)
        self.assertIn(b"offset 999", empty)
        for flag, value in [("--limit", "0"), ("--offset", "-1"), ("--scope", "bad"),
                            ("--owner-for", "nope"), ("--owner-for", "acme/repo=Ops"),
                            ("--owner-for", f"{HARBOR}=Team"), ("--rule", "fake")]:
            self.call(2, *args, flag, value)
        plan = self.call(1, "fix", path, "--dry-run", "--scope", "terraform", "--rule", "LJ-PROV-002",
                         "--platform", "linux_arm64", "--limit", "1").stdout
        self.assertEqual(plan.count(b"-platform="), 1)
        self.assertIn(b"-platform=linux_arm64", plan)

    def test_consumer_assertion_uses_every_row(self):
        (self.work / "azure-pipelines.yml").write_text(
            "resources:\n  repositories:\n  - repository: shared\n    name: Tools/Build\n"
            "steps:\n- template: init.yml@shared\n")
        path = self.home / "caller.json"
        self.call(4, "scan", self.work, "-f", "json", "-o", path)
        args = ["consumers", path, "--of", "tools/build", "-f", "json"]
        self.call(2, *args, "--expect-repo", "not-a-label")
        for bad in ("main ", "refs/tags/", "refs/heads/", "heads/main", "tags/v1",
                    "refs/heads/.hidden", "refs/heads/-main", "nested/.hidden", "a.lock",
                    "refs/tags/v.lock/tag", "-main"):
            self.call(2, *args, "--expect-ref", bad)
        self.assertIn(b"name after", self.call(2, *args, "--expect-ref", "refs/heads/").stderr)
        self.assertIn(b"two consecutive dots", self.call(2, *args, "--expect-ref", "refs/heads/ma..in").stderr)
        query = ["consumers", path, "--of", "Unknown/Source", "--color", "never"]
        self.assertIn(b"No direct reference observed", self.call(4, *query).stdout)
        self.assertEqual(json.loads(self.call(4, *query, "-f", "json").stdout)["verdict"], "not_observed")
        for ref, exit_code, count in (("main", 4, 0), ("refs/heads/main", 4, 0), ("refs/tags/main", 1, 1)):
            data = json.loads(self.call(exit_code, *args, "--expect-ref", ref, "--expect-repo", self.work).stdout)
            self.assertEqual(data["summary"]["exit_code"], 4)
            self.assertEqual(data["ref_mismatches"], count)
            self.assertEqual(data["rows"][0]["ref"], "")
            self.assertEqual(data["rows"][0]["effective_ref"], "refs/heads/main")

    def test_rows_scope_and_help(self):
        path = self.save_harbor()
        rows = self.call(1, "view", path, "--plain", "--gating", "--rows-only").stdout
        self.assertEqual(len(rows.splitlines()), 6)
        for fmt, delim in (("csv", ","), ("tsv", "\t")):
            out = self.call(1, "view", path, "--rows-only", "--gating", "-f", fmt).stdout
            self.assertEqual(len(out.splitlines()), 6)
            full = self.call(1, "view", path, "--gating", "-f", fmt).stdout
            header = full.decode().splitlines()[0].split(delim)
            data = list(csv.DictReader(out.decode().splitlines(), fieldnames=header, delimiter=delim))
            self.assertEqual([r["kind"] for r in data], ["finding"] * 6)
        seen = []
        for scope in ("terraform", "hygiene"):
            report = self.scan(1, HARBOR, "--scope", scope)
            self.assertTrue(report["findings"])
            seen.extend(f["fingerprint"] for f in report["findings"])
        self.assertCountEqual(seen, [f["fingerprint"] for f in json.loads(path.read_bytes())["findings"]])
        for cmd in ["baseline", "cache", "version", "rules", "explain"]:
            self.assertIn("lockjaw " + cmd, self.call(0, cmd, "--help").stdout.decode())
        for flags in (["--scope", "wrong"], ["--rows-only", "-f", "json"], ["--consumer-of", ""]):
            self.call(2, "view", path, *flags)
        self.assertIn(b"Without expectations", self.call(0, "consumers", "--help").stdout)
        self.assertIn(b"pin-only", self.call(0, "explain", "--help").stdout)
        self.assertIn(b"not fetched", self.call(0, "explain", "pin-only").stdout)
        catalog = json.loads(self.call(0, "rules", "--format", "json").stdout)
        grades = {entry["id"]: entry["severity"] for entry in catalog}
        for f in json.loads(path.read_bytes())["findings"]:
            self.assertIn(f["severity"], grades[f["rule"]])

    def test_brief_paging_filters_and_projections(self):
        path = self.save_harbor()
        full = json.loads(path.read_bytes())
        brief = self.home / "brief.json"
        self.call(1, "view", path, "--gating", "--group-by", "rule", "--limit", "2",
                  "-f", "json", "-o", brief)
        doc = json.loads(brief.read_bytes())
        self.assertEqual(doc["schema"], "lockjaw/brief/v1")
        self.assertNotIn("findings", doc)
        self.assertEqual(doc["summary"], full["summary"])
        self.assertEqual(doc["selection"]["gating"], 6)
        self.assertEqual(len(doc["groups"]), 2)
        self.assertGreater(doc["group_count"], 2)
        self.assertEqual(doc["next_offset"], 2)
        self.call(2, "view", brief)
        rest = self.call(1, "view", path, "--gating", "--group-by", "rule",
                         "--offset", "2", "-f", "json")
        groups = doc["groups"] + json.loads(rest.stdout)["groups"]
        self.assertEqual(sum(g["count"] for g in groups), 6)
        self.assertEqual(len(set(g["key"] for g in groups)), doc["group_count"])
        sample = groups[0]["sample"]
        self.assertIn(sample["fingerprint"], {f["fingerprint"] for f in full["findings"]})
        self.assertNotIn("evidence", sample)
        picked = self.call(1, "view", path, "--plain", "--filter", sample["fingerprint"])
        self.assertIn(b"Showing 1 of 11", picked.stdout)
        self.assertEqual(self.call(1, "scan", HARBOR, "--brief").stdout,
                         self.call(1, "view", path, "-f", "brief").stdout)
        part = self.home / "subset.json"
        self.call(1, "view", path, "--gating", "-f", "json", "-o", part)
        result = self.call(1, "view", part, "--filter", "no-such-row", "-f", "json")
        empty = json.loads(result.stdout)
        self.assertEqual(empty["findings"], [])
        self.assertEqual(empty["summary"], full["summary"])
        self.assertEqual(empty["coverage"], full["coverage"])
        sel = empty["selection"]
        self.assertEqual(sel["original_count"], 11)
        self.assertEqual(sel["selected_count"], 0)
        self.assertEqual(sel["gating"], 0)
        self.assertEqual(sel["filters"], [{"gating_only": True}, {"filter": "no-such-row"}])
        empty["selection"]["gating"] = 1
        part.write_text(json.dumps(empty))
        self.call(2, "view", part, "--brief")
        for flags in (["--limit", "0"], ["--limit", "101"], ["--offset", "-1"],
                      ["--brief", "--plain"], ["--brief", "--open"], ["--group-by", "bogus"],
                      ["--brief", "-f", "sarif"], ["--brief", "--show", "high"]):
            self.call(2, "scan", HARBOR, *flags)
        self.call(2, "baseline", "create", part, HARBOR, "--brief")
        self.assertIn(b"view REPORT.json", self.call(0, "view", "--help").stdout)
        self.assertIn(b"unknown rule", self.call(2, "explain", "BAD").stderr)

    def test_saved_repo_and_policy_cannot_disagree(self):
        path = self.save_harbor()
        data = path.read_bytes()
        for change in ("name", "url", "gate", "disposition", "hidden", "suppressed", "counts"):
            r = json.loads(data)
            if change == "gate":
                r["options"]["fail_on"] = r["summary"]["gate"] = "none"
            elif change == "hidden":
                r["findings"] = []
                r["summary"]["by_severity"].update(HIGH=0, MEDIUM=0, LOW=0, INFO=11)
            elif change == "suppressed":
                r["findings"][0]["disposition"] = "suppressed"
                r["summary"]["gating"] -= 1
            elif change == "counts":
                r["targets"][0]["repos"].update(judged=0, skipped=1)
            elif change == "disposition":
                for row in r["findings"]:
                    row["disposition"] = "reported"
                r["summary"].update(exit_code=0, gating=0)
            else:
                r["findings"][0]["repo"][change] = "changed"
            path.write_text(json.dumps(r))
            self.call(2, "view", path, "--plain")

    def test_view_preserves_gate_and_rejects_false_success(self):
        path = self.save_harbor()
        full = json.loads(path.read_bytes())
        self.assertGreater(full["summary"]["gating"], 0)
        self.assertIn("gating", {row["disposition"] for row in full["findings"]})
        filtered = self.home / "filtered.json"
        self.call(1, "view", path, "--filter", "no-match", "-f", "json", "-o", filtered)
        reopened = json.loads(self.call(1, "view", filtered, "-f", "json").stdout)
        self.assertEqual(reopened, {**full, "findings": [], "selection": {
            "original_count": len(full["findings"]), "selected_count": 0, "gating": 0,
            "by_severity": dict.fromkeys(full["summary"]["by_severity"], 0),
            "filters": [{"filter": "no-match"}],
        }})
        full["summary"].update(gating=0, exit_code=0)
        path.write_text(json.dumps(full))
        self.call(2, "view", path, "-f", "json")

    def test_output_errors_leave_inputs_intact(self):
        source = self.save_harbor()
        before = source.read_bytes()
        alias = self.home / "alias"
        alias.hardlink_to(source)
        for dest in (source, alias):
            self.call(2, "view", source, "-f", "html", "-o", dest)
            self.assertEqual(dest.read_bytes(), before)
        self.call(2, "scan", HARBOR, "-f", "invalid", "-o", source)
        link = self.home / "link"
        link.symlink_to(source)
        self.call(5, "scan", HARBOR, "-f", "json", "-o", link)
        self.assertTrue(link.is_symlink())
        self.assertEqual(source.read_bytes(), before)

    def test_closed_stdout_overrides_gate(self):
        reader, writer = os.pipe()
        os.close(reader)
        self.addCleanup(os.close, writer)
        self.call(5, "scan", HARBOR, "-f", "json", stdout=writer)
        self.call(5, "scan", self.work, "--brief", stdout=writer)

    def start(
        self, *args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ):
        p = subprocess.Popen(
            [binary, *args], cwd=self.home, env=self.env,
            stdin=stdin, stdout=stdout, stderr=stderr,
        )
        self.enterContext(p)
        self.addCleanup(p.kill)  # Reap a hung child even if a terminal assertion fails.
        return p

    def test_interrupt_during_read(self):
        # Keep the read busy without copying megabytes into the fixture.
        base = self.work / "base.tf"
        base.write_text("#" + "x" * 32768)
        for i in range(600):
            (self.work / f"{i}.tf").hardlink_to(base)
        master, slave = self.terminal()
        p = self.start("scan", self.work, "-f", "json", stderr=slave)
        read_until(master, b"Discovering")
        time.sleep(0.003)  # Let the first files be read.
        p.send_signal(signal.SIGINT)
        out, err = p.communicate(timeout=TIMEOUT)
        self.assertEqual(p.returncode, 130, err)
        report = json.loads(out)
        self.assertEqual(report["schema"], "lockjaw/report/v1")
        self.assertEqual(report["summary"]["exit_code"], 130)
        self.assertFalse(report["summary"]["coverage_complete"])
        (row,) = report["coverage"]
        self.assertEqual(
            (row["read"], row["reason"], row["analysis"]),
            ("failed", "cancelled", "not-applicable"),
        )

    def test_interrupt_after_publication_starts(self):
        path = self.save_harbor()
        report = json.loads(path.read_bytes())
        # A report larger than the pipe buffer keeps the writer at the cutoff.
        report["findings"][0]["evidence"] = "x" * 2_000_000
        path.write_text(json.dumps(report))
        p = self.start("view", path, "-f", "json")
        first = read_until(p.stdout.fileno(), b"{")
        p.send_signal(signal.SIGINT)
        rest, err = p.communicate(timeout=TIMEOUT)
        self.assertEqual(p.returncode, 1, err)
        self.assertEqual(json.loads(first + rest), report)

    def terminal(self, width=118):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        termios.tcsetwinsize(slave, (32, width))
        return master, slave

    def test_small_terminal_and_ci_use_plain_output(self):
        path = self.save_harbor()
        for width, ci in [(79, False), (118, True)]:
            with self.subTest(width=width, ci=ci):
                if ci:
                    self.env["CI"] = "true"
                master, slave = self.terminal(width)
                output, stdout = self.terminal(width)
                p = self.start("view", path, stdin=slave, stdout=stdout, stderr=slave)
                plain = read_until(output, b"exit 1")
                self.assertEqual(p.wait(timeout=TIMEOUT), 1)
                self.assertIn(b"LJ-PROV-006", plain)
                self.assertNotIn(b"\x1b", plain)
                if ci:
                    self.assertFalse(select.select([master], [], [], 0)[0])
                else:
                    read_until(master, b"minimum 80")
                    self.assertIn(b"Preview", plain)
                    self.assertIn(b"--open", plain)
                    for line in plain.decode().splitlines():
                        self.assertLessEqual(len(line), width)

    def test_simultaneous_exports_have_one_winner(self):
        # Submit the same fresh name from two active export prompts.
        report = json.loads(self.save_harbor().read_bytes())
        viewers = []
        for label in ("a", "b"):
            path = self.home / f"{label}.json"
            report["findings"][-1]["evidence"] = label * 1_000_000
            path.write_text(json.dumps(report))
            master, slave = self.terminal()
            _, stdout = self.terminal()
            p = self.start("view", path, stdin=slave, stdout=stdout, stderr=slave)
            read_until(master, b"LJ-PROV-006")
            os.write(master, b"e")
            read_until(master, b"ctrl+u")
            viewers.append((master, p, path))
        for master, _, _ in viewers:
            os.write(master, b"same.json\r")
        winners = []
        for master, _, path in viewers:
            outcome = read_until(master, b"Saved", b"Export failed")
            if b"Saved" in outcome:
                winners.append(path)
            os.write(master, b"\x03")  # Ctrl+C also exits an open prompt.
        for _, p, _ in viewers:
            self.assertEqual(p.wait(timeout=TIMEOUT), 1)
        self.assertEqual(len(winners), 1)
        saved = json.loads((self.home / "same.json").read_bytes())
        self.assertEqual(saved, json.loads(winners[0].read_bytes()))
        self.assertFalse(list(self.home.glob(".lockjaw-*")))

    def test_terminal_filter_export_and_restore(self):
        path = self.save_harbor()
        existing = self.home / "existing.json"
        existing.write_bytes(b"keep")
        master, slave = self.terminal()
        output, stdout = self.terminal()
        before = termios.tcgetattr(slave)
        p = self.start("view", path, stdin=slave, stdout=stdout, stderr=slave)
        screen = read_until(master, b"LJ-PROV-006")
        self.assertIn(b"\x1b[?1049h", screen)
        self.assertIn(b"EXIT 1", screen)
        os.write(master, b"c")
        read_until(master, b"INVENTORY")
        os.write(master, b"c")
        read_until(master, b"LJ-PROV-006")
        os.write(master, b"/LJ-PROV-006\reexisting.json\r")
        read_until(master, b"Export failed")
        self.assertEqual(existing.read_bytes(), b"keep")
        os.write(master, b"\x15new.json\r")  # Ctrl+U clears the export prompt.
        read_until(master, b"Saved")
        os.write(master, b"q")
        read_until(master, b"\x1b[?1049l")
        self.assertEqual(p.wait(timeout=TIMEOUT), 1)
        after = termios.tcgetattr(slave)
        for state in (before, after):
            state[3] &= ~getattr(termios, "PENDIN", 0)  # Kernel input bookkeeping.
        self.assertEqual(after, before)
        summary = read_until(output, b"exit 1")
        self.assertEqual(summary.count(b"Coverage complete"), 1)
        self.assertNotIn(b"\x1b", summary)
        self.assertNotIn(b"LJ-PROV", summary)
        exported = (self.home / "new.json").read_bytes()
        expected = self.call(1, "view", path, "-f", "json", "--filter", "LJ-PROV-006")
        self.assertEqual(exported, expected.stdout)
        self.assertEqual([f["rule"] for f in json.loads(exported)["findings"]], ["LJ-PROV-006"])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 tests/acceptance.py path/to/lockjaw")
    binary = Path(sys.argv[1]).resolve(strict=True)
    unittest.main(argv=[sys.argv[0]], verbosity=2)
