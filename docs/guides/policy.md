# Gate new findings

A gate answers whether the full scan meets your policy. A filter only changes
what a reader sees. Set `--fail-on medium` to gate HIGH and MEDIUM findings,
or `--preview` to include preview rules. Inspect the reason and remediation
with `lockjaw explain LJ-PROV-006`.

## Choose the gate

`lockjaw scan . --gate-scope terraform` keeps general hygiene in the report
and excludes it from the findings threshold. Use `--gate-scope hygiene` to gate
only the complementary set. The default is `all`. Every choice checks coverage
for the whole scan. `--scope` only changes the rows
you see. A filtered display can hide failures. Inspect the hidden count or
reopen the full report with `--gating`.

## Adopt an existing repository

Review the complete inventory first. From a trusted checkout, record the
findings you accept, then run the same target against that file.

```sh
lockjaw baseline create accepted.json .
lockjaw baseline show accepted.json
lockjaw scan . --baseline accepted.json
```

Creation requires complete coverage and replaces an existing baseline file.
New entries include the rule, repository, path and line alongside the severity
ceiling. Older entries can only show the data originally recorded.
A fingerprint identifies the rule,
repository, path and subject. Moving a line alone preserves it. A higher
severity breaks the acceptance. A local repository is identified by its
absolute root path. Moving it creates a new identity. Use a remote target
for a baseline shared across machines. Keep the baseline outside the control of
untrusted pull requests. Regenerate it only after reviewing the difference.

## Grant a narrow exception

Pass a file you control with `--config policy.yaml`. This example accepts an
exception for one file through the specified UTC date. Replace the sample date,
path and owner before use.

```yaml
fail_on: high
suppressions:
  - rule: LJ-PROV-006
    path: .github/workflows/upgrade.yml
    reason: Scheduled upgrade job opens a reviewed pull request
    owner: platform
    expires: "2027-01-31"
```

A missing `repo`, `path` or `subject` matches any value in that field. Add
the exact report values to narrow the exception. A repository's own
`.lockjaw.yaml` or inline `lockjaw:ignore` comment can describe an exception.
It cannot lower the gate unless the caller explicitly delegates that power
with `--trust-repo-suppressions`. An expired exception no longer grants a pass.
Avoid that flag on untrusted branches.

An unknown field in `--config` stops the scan with exit 2. Check the line
and supported keys in the error. An unknown field in a repository’s
`.lockjaw.yaml` produces a coverage gap with the line and allowed keys.
Lockjaw ignores the invalid file and keeps the original findings. The
default exit is 4. Open the file at that line to see the misspelling.
For an invalid suppression, check its entry number and field in the gap.
Use `lockjaw rules` to look up valid rule IDs. A missing field points
to the start of its entry when the line is available.

Check the environment when a local threshold differs from CI. Explicit flags
take precedence over `LOCKJAW_FAIL_ON`, which overrides the file. Other supported
settings include `LOCKJAW_ALLOW_PARTIAL`, `LOCKJAW_NO_CACHE`, `LOCKJAW_TIMEOUT`,
`LOCKJAW_CONCURRENCY`, `LOCKJAW_PREVIEW`, `LOCKJAW_CACHE_MAX_MB`,
`LOCKJAW_GH_BATCH` and `LOCKJAW_MAX_ARCHIVE_MB`.
