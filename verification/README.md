# Verify scan outcomes

Run the checks from the repository root with Python 3.11 or newer, Java and
the Go toolchain declared in [go.mod](../go.mod).

```sh
python3 verification/check.py
```

The first run downloads [TLC 2.19](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4)
to `$XDG_CACHE_HOME/lockjaw-verification` (default
`~/.cache/lockjaw-verification`) and verifies its SHA-256 digest. For an
offline run, populate the Go module cache first and set `TLA2TOOLS_JAR` to
the downloaded `tla2tools.jar`. The same digest check applies.

## Read the result

Look for both `scope=required-suite pass=true` and `controls pass=true`.
The command exits nonzero if either step fails.

- **Safety.** TLC explores a finite model of two repositories with two
  selected paths each. It compares each report with evidence collected
  before the report was built.
- **Witnesses.** Each `reach-*` check asks TLC to disprove an assertion
  such as “a cancelled report is impossible.” The expected counterexample
  shows one way to reach that outcome.
- **Go tests.** The runner requires a passing JSON test event for each named
  test against the actual policy package. A skipped test fails the check.
- **Controls.** The runner changes disposable copies. `KILLED` means a
  specific defect triggered the expected failure. `HELD` means a valid
  alternative still passed.

[The model and its limits](correspondence.md) explain which decisions these
checks cover. For example, a failed terminal page must keep coverage
incomplete. Whether a platform adapter detects that failure needs an
integration test.

## Review saved evidence

The [caller model and review checks](review.md) cover what remains true
when a reviewer filters results, requests one page, compares revisions or
inspects a pinned workflow offline. They run in the same gate. A positive
caller check requires evidence from the whole inventory, even on an empty
page. To inspect the exact mutation behind a failed control, look up its ID
in `controls.toml`.

## Scope selection

The model starts after the scan has selected candidates. The Go test
`TestGateScopeProduct` checks 112,640 combinations before that boundary.
`all` preserves the configured threshold. `terraform` and `hygiene` apply
the same policy to their selected findings and set the threshold to `none`
for the other class. Neither changes coverage or the scan exit priority.

The offline `consumers` assertion is separate from the scan decision. Its
counterexamples can return 1 alongside an incomplete scan with exit 4.
`TestCallerAssertionsAcrossIncompleteScans` checks that distinction and
the saved decision. The model makes no claim about ref resolution.

## Investigate a failure

Open `verification/evidence/summary.json` for the gate result and
`verification/evidence/<obligation>/latest.json` for inputs, tool versions
and the trace log path. The command prints control results separately.
For a surviving mutation, find its ID in [controls.toml](controls.toml)
and reproduce the edit in a disposable copy.

If the implementation changed, compare the policy and report types with
[the mapping](correspondence.md). Check any edits to the
[obligations](obligations.toml), models, tests and controls against the
contract. Once reviewed, run `python3 verification/fv.py lock` and inspect
the [lock file](laws.lock) changes. Rerun the full command before committing
the reviewed lock with its inputs.
