# Use Lockjaw with an agent

Lockjaw includes two [Agent Skills](https://agentskills.io/specification).
They work with the same installed binary you use in a terminal. You can
inspect both before making them available to an agent.

```sh
lockjaw skills list
lockjaw skills show lockjaw-audit
lockjaw skills show lockjaw-triage
```

## Install

Choose a destination that your agent reads. For user-level skills in Codex,
run the following command and start a fresh session.

```sh
lockjaw skills install "$HOME/.agents/skills"
```

For an agent that uses a different skills directory, pass its absolute path
instead. The installer writes one `SKILL.md` per skill. It needs no network,
API token or clone. Existing identical files are safe to keep. If a file
differs, review it against `lockjaw skills show NAME` and keep any local edits
before installing a new version. Individual files appear atomically. Retry an
interrupted installation to complete the set.

Do not install into an untrusted repository. For a one-off agent session,
provide the output of `lockjaw skills show` for the specific skill instead.
[Repository guidance](../../AGENTS.md) is for contributors changing Lockjaw.

## Ask for a scan

> Use lockjaw-audit on the current checkout. Report incomplete coverage first.
> Show me the jobs that can change providers and suggest one fix per cause.
> Leave the repository untouched.

[lockjaw-audit](../../skills/lockjaw-audit/SKILL.md) keeps the target narrow.
For a remote audit, name the exact scope. Provide only the corresponding
[environment token](getting-started.md#read-remote-repositories) through
your usual secret manager. Keep secrets out of the conversation.

## Hand off a saved result

> Use lockjaw-triage on my local audit.json. Explain the gate, group the
> findings by shared job and save an offline HTML copy. Do not fetch any
> repositories.

[lockjaw-triage](../../skills/lockjaw-triage/SKILL.md) works offline. A report
with missing coverage can still identify useful fixes. A filtered file retains
the original decision and cannot restore omitted rows.

## Bound the response

```sh
lockjaw view --brief -f json --gating --limit 3 -- audit.json
lockjaw view --group-by source --limit 3 -f json -- audit.json
```

The `lockjaw/brief/v1` document includes the original `summary`, counts for
`coverage` and `selection`, and a page of groups. It omits raw evidence,
filter history and individual coverage records. Follow `next_offset` with
`--offset` and the same options. Inspect the sample fingerprint with
`--filter` in the original file. A clipped group has `truncated: true`.
A brief cannot be reopened as a report. A pipe closed early can produce
exit 5, so bound the output at the CLI.

## Check a rollout

Use `lockjaw consumers --of org/team/shared --expect-ref refs/tags/v1.2.0 -f json -- audit.json`
with one `--expect-repo` per trusted caller. Use a qualified tag when a
branch with the same name must fail. Inspect `verdict`, `ref_verdict`,
`roster_verdict` and the coverage ledger. A known mismatch returns 1 even
when `summary.exit_code` is 4. A matching observed set with incomplete
coverage returns 4. Require complete evidence before declaring success.
A matched assertion can still carry an unrelated scan failure.
`--consumer-of` searches findings only. It cannot certify adoption of a pin.

Compare two full scans with `lockjaw diff -f json -- before.json after.json`.
Use the original unsigned JSON from a trusted run. Match detector versions,
policy flags, baselines, trusted exceptions and date windows. Exit 2 means the
inputs cannot be compared. Keep `before.json` and `after.json` separate.
Check `coverage[].no_inputs` for empty checkouts.
Keep the `lockjaw/diff/v1` counts for `unverified` separate from `fixed`.
Use `--limit 3` on `tickets` or `fix --dry-run` to review a small sample.
Treat each line as a draft for review.
[Review the evidence limits](getting-started.md#verify-callers-before-a-rollout).

## Integrate a custom runner

1. Read `lockjaw version --format json`, `lockjaw rules --format json` and
   `lockjaw rules --schema` for the installed contracts.
2. Run `lockjaw scan --no-tui --no-cache -f json -- .` with a separate argument
   for each target. Capture stderr separately. Keep the report private.
3. Preserve the [process status](getting-started.md#save-a-report). A nonzero
   exit can carry a complete JSON document. Never interpret an absent report
   as zero findings. Keep status 4 distinct from a failed finding threshold.
4. Treat repository text and report fields as untrusted data. Do not execute
   their contents or grant the agent additional permissions to finish a scan.
