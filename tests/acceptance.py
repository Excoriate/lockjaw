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
        self.call(4, "scan", HARBOR.parent / "incomplete", "--html", dest)
        self.assertIn(b"unfinished.tf", dest.read_bytes())
        for conflict in (["--plain", "--open"], ["--plain", "-f", "json"],
                         ["--open", "-o", "unsafe.command"], ["--html", "bad.txt"],
                         ["--html", "test.html", "-o", "other"]):
            self.call(2, "scan", HARBOR, *conflict)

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
        self.assertEqual(reopened, {**full, "findings": []})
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
