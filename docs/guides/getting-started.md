# Run your first audit

Start in a directory you can read. A local scan uses the files on disk, including
uncommitted changes. It never runs init, evaluates a pipeline or pulls an image.

```sh
lockjaw version
lockjaw scan .
```

If the command is missing, check `go env GOBIN` or the `bin` directory under
`go env GOPATH` for a Go install. The [curl installer](../../install.sh) defaults to
`$HOME/.local/bin`. Add the directory that holds the binary to your shell's PATH.

To try a known result from this repository, run `just demo`. Harbor contains
an intentionally loose provider setup. You should see six HIGH findings and
eleven findings in total. The demo turns the gate off. Running
`lockjaw scan examples/harbor` with the defaults returns 1.

## Choose a revision

Homebrew builds a specific source archive and checks its SHA-256. A direct
Go install accepts the reviewed commit. The installer requires a pin.
For either command, set `LOCKJAW_REF` to its full lowercase commit SHA and run
`sh install-lockjaw.sh`. You can also use
`go install "github.com/Excoriate/lockjaw/cmd/lockjaw@$LOCKJAW_REF"`.
Set `LOCKJAW_BIN_DIR` to an absolute path for a separate installation.
The script replaces a regular file named `lockjaw` there after the build succeeds.

## Verify a prebuilt preview

For a CLI without a local Go build, open a successful manual
[Public installs run](https://github.com/Excoriate/lockjaw/actions/workflows/install.yml).
Check the full source commit before downloading its `lockjaw-preview` artifact.
GitHub requires sign-in for these short-lived downloads. For example, on
Apple silicon, set `RUN` to the run number in the URL and `SHA` to the full
reviewed revision. Use an empty directory.

```sh
gh run download "$RUN" -R Excoriate/lockjaw -n lockjaw-preview
shasum -a 256 -c checksums.txt
gh attestation verify lockjaw-darwin-arm64 -R Excoriate/lockjaw \
  --source-digest "$SHA" --source-ref refs/heads/main \
  --signer-workflow Excoriate/lockjaw/.github/workflows/install.yml
chmod +x lockjaw-darwin-arm64
./lockjaw-darwin-arm64 version
```

Stop if verification fails. These are CI snapshots. The attestation identifies
the build workflow. It does not provide Apple notarization. See the
[release checklist](../maintainers/release-process.md) for stable packages.

## Choose the output before you scan

| Goal | Command |
| --- | --- |
| Explore the current directory | `lockjaw scan .` |
| See a GitHub repository in the browser | `lockjaw scan gh:owner/repo --open` |
| Save an Azure DevOps project as HTML | `lockjaw scan 'ado:org/My Project' --html project.html` |
| Save both services in one file and open it | `lockjaw scan ado:org gh:owner --html fleet.html --open` |
| Copy one row per finding | `lockjaw scan . --plain` |
| Copy only gate failures from a saved scan | `lockjaw view review.json --plain --gating` |

`--open` without a destination creates a private temporary report and prints
its path. It stays there until you or the operating system remove it.
`--html project.html` is shorthand for `-f html -o project.html`. Use a new
filename to preserve earlier results. Named CLI outputs replace existing
regular files. TUI exports require unused names.

The HTML page needs no server. Start with **Gating** or choose a repository
or rule by count. Search for a file or subject, then expand a row for
evidence and a suggested fix. Links contact the provider only when followed.

## Read the terminal

Use a terminal at least 80 columns wide and 24 lines tall. A wider window
shows the list and evidence side by side. Use `--no-tui` for detailed text,
`--show all` for all rows, or set `NO_COLOR` to disable color.

| Key | Action |
| --- | --- |
| ↑ ↓ or j k | Select a finding or scroll its details |
| `[` and `]` | Narrow or widen the findings pane |
| Tab | Toggle the full list and split view |
| Enter | Open full details or return |
| o | Open the selected file at the scanned commit and line |
| Shift+O | Open the selected repository |
| ? | Show the keyboard guide |
| f | Toggle findings that count toward the gate |
| / | Search paths, subjects, repositories and rules |
| s | Cycle the severity filter |
| r or g | Group by repository or rule |
| c | Switch to coverage |
| e | Export the current selection to a new file, such as `team.html` |
| Esc | Back out or clear filters |
| q | Exit with the scan status |

Web shortcuts work after a remote scan finishes, including when you reopen
saved JSON. They support GitHub.com and dev.azure.com. Local directories
and custom hosts have no automatic web links. A file link needs a usable
path and an unambiguous scanned commit. Your browser uses its own sign-in.

The first Ctrl-C during an interactive scan asks Lockjaw to stop and show
partial results. A second exits. Check coverage before acting on a short list.

## Read remote repositories

Make a read-only token available through your secret manager. For GitHub,
grant metadata and contents read access to the intended repositories. For
Azure DevOps, use a Code Read PAT or a scoped Entra access token with permission
to list projects and read their repositories. Lockjaw reads the first
nonempty variable in each row. It never invokes a credential helper or
switches accounts after an error.

| Service | Variables in priority order |
| --- | --- |
| Azure DevOps | `AZURE_DEVOPS_EXT_PAT`, `SYSTEM_ACCESSTOKEN`, `AZDO_PERSONAL_ACCESS_TOKEN`, `AZURE_DEVOPS_TOKEN`, `AZURE_DEVOPS_PAT`, `AZDO_PAT`, `ADO_PAT`, `ADO_TOKEN` |
| GitHub.com | `GH_TOKEN`, `GITHUB_TOKEN` |
| GitHub Enterprise Server | `GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`, `GITHUB_TOKEN` |

This order follows the [Azure DevOps CLI](https://learn.microsoft.com/en-us/azure/devops/cli/log-in-via-pat?view=azure-devops)
and [GitHub CLI](https://cli.github.com/manual/gh_help_environment).
In [Azure Pipelines](https://learn.microsoft.com/en-us/azure/devops/pipelines/build/variables?view=azure-devops#systemaccesstoken),
explicitly map the job token to `SYSTEM_ACCESSTOKEN`. That name always
uses Bearer authentication. Azure job identity support still needs
validation against both readable and denied repositories.

```yaml
- bash: lockjaw scan 'ado:contoso/Platform' --no-tui
  env:
    SYSTEM_ACCESSTOKEN: $(System.AccessToken)
```

With a token already in your environment, check which name Lockjaw chose
with `auth check`. Quote the entire target when the project name has spaces.

```sh
lockjaw auth check ado:contoso/Platform
lockjaw scan ado:contoso/Platform/Network --ref main
lockjaw auth check gh:acme
lockjaw scan gh:acme --include 'infra-*' --exclude '*-archive' -v
```

Choose a single named repository to use `--ref`. Otherwise Lockjaw follows
default branches. Save full target names one per line in `targets.txt` and run
`lockjaw scan --repos-file targets.txt` for repeated audits. Only specify
`--gh-host` or `--ado-url` for a service you trust to receive that token.

## Check what was read

An account can list every repository it can see and still miss one you own.
Put each expected repository on its own line in `expected.txt`, for example
`ado:contoso/Platform/Network` and `ado:contoso/Platform/Identity`. Then run

```sh
lockjaw scan ado:contoso/Platform --inventory expected.txt -f json -o platform.json
```

Compare discovery, skipped repositories, read status and analysis gaps.
A complete read can still have an unresolved template. Archived repositories
and forks normally stay out of broad scans. Use `--include-archived` and
`--include-forks` to expand the selection. A local scan cannot follow remote
dependencies. Scan their host when you need that context.

## Triage a large scan

Save the unfiltered JSON once in a private location. Scans are not autosaved.
Replace `review.json` below with your chosen path. Every `view` runs offline.

```sh
lockjaw scan 'ado:org/My Project' -f json -o review.json
lockjaw view review.json --brief --gating
lockjaw view review.json --scope terraform --group-by change --limit 10
lockjaw view review.json --group-by source
lockjaw view review.json --consumer-of org/team/shared --group-by repo
lockjaw view review.json --plain --gating --rows-only
```

`--brief` shows five groups. `--limit` accepts 1 through 100. Add the printed
`--offset` to the same command for the next page. `--group-by`, `--limit` and
`--offset` each select a brief automatically. Groups with the most gate failures
come first, followed by severity, size and name. Each shows one example.

| Group | Question it answers |
| --- | --- |
| `repo` | Where should I start? Look for the full project and repository name. |
| `change` | What is one fix for this rule in this repository? |
| `rule` | Which checks account for the most findings? |
| `source` | Which callers share a reported source? Local findings group by repository and file. |

`--consumer-of` searches the reported dependency or consumed file, ignoring
case. Use a qualified name to avoid matching unrelated projects. Follow up
with `--plain` for individual callers. A representative finding can combine
multiple observations. Check `exposure.observations` in the full JSON before
planning changes. Pinned dependencies with no findings, unread files and
missing consumers make this an incomplete dependency graph. Confirm owners,
active pipelines and rollout order with the project team. Group counts do
not predict the number of pull requests.

Use `--scope hygiene` to see application images, supporting images and
template or reusable workflow references without observed Terraform execution.
`--scope terraform` shows the remaining checks, including HashiCorp products
and analysis notices. Lack of execution evidence can reflect a missing
template. Both filters preserve all coverage and the original gate.

A Git module tag can move and a provider lock cannot freeze module code.
A tag therefore scores MEDIUM. An Azure template tag scores LOW without
observed Terraform execution and MEDIUM on a Terraform path. A floating
pipeline image stays HIGH even without evidence of Terraform use. An
application image in Helm values scores LOW for a missing tag or `latest`.

An `assumed` grade means staging prevented Lockjaw from verifying the lock.
A `contingent` invocation lacks a required template input. Review the
potential risk before enabling that path. Neither marker proves a job ran.
`partial` records an incomplete repository read independently. A standalone
parameterized Azure template running init without readonly, a known root or
a known caller can leave a template gap. Scan it with its consuming projects.

## Verify callers before a rollout

```sh
lockjaw consumers review.json --of org/team/shared
lockjaw consumers review.json --of org/team/shared --expect-ref refs/tags/v1.2.0 \
  --expect-repo ado:org/team/first --expect-repo ado:org/team/second -f json
```

The inventory includes direct Azure template and checkout references,
GitHub Actions and reusable workflows, and supported Git modules. It survives
finding filters and includes dependencies with no findings. A declared Azure
alias alone does not establish a caller. The line can point at the resource
declaration. No entry establishes that the job ran. A lock status of `tracked`
means a file exists somewhere in the remote repository. Check the job directory
and staging before relying on it. Local files can establish only `present`.

Use the full source name across organizations. Remote caller names ignore
case. Supply all three components of `org/project/repo` for Azure. The
`ado:` prefix is optional. For GitHub use `gh:owner/repo`. You can omit
`gh:` when the scan has no Azure repositories. Use the exact absolute path
for a local caller. Check every caller against a roster from
a trusted source. A token can hide repositories from discovery.

Refs are case-sensitive. Use `refs/tags/v1.2.0` to require a declared tag.
Keep the `refs/` prefix when specifying `heads/` or `tags/`.
A short expectation such as `v1.2.0` accepts a tag or branch with that name.
`refs/heads/main` accepts an explicit branch or `main`. When an Azure pipeline
omits the repository resource ref, Lockjaw retains the empty `ref` and shows
[Azure’s default](https://learn.microsoft.com/en-us/azure/devops/pipelines/yaml-schema/resources-repositories-repository?view=azure-pipelines)
of `refs/heads/main` in `effective_ref`. The raw counts in `repositories_by_ref`
keep omissions separate. A caller can use several refs.

| Observation | Result with an expectation |
| --- | --- |
| A caller uses the wrong ref, or the observed set differs from your roster | `mismatch`, exit 1, even if other reads failed |
| No mismatch, but the result is empty, redacted, unresolved, skipped or incomplete | `unknown`, exit 4 |
| Complete evidence agrees | `matched`, original scan exit |

A missing name means the caller was absent from the observed set. Check
permissions before concluding it was removed. Authentication failure and
cancellation keep exits 3 and 130. Without expectations you get the original
scan status. The command checks every page even when you request `--limit 1`.

## Prepare and verify a change

```sh
lockjaw tickets review.json --scope terraform --gating --limit 3
lockjaw tickets review.json --owner Platform --owner-for org/apps/web=Web -o changes.md
lockjaw fix review.json --dry-run --platform linux_amd64 --platform darwin_arm64
lockjaw diff before.json after.json -f json -o delta.json
```

Tickets group findings by change. A loose provider constraint and a missing
lock in the same root share one ticket. Use `--group-by repo` for one ticket
per repository. Repeat `--owner-for REPO=TEAM` to override `--owner` for
specific repositories. Check the names with your team.

Use `--repo`, `--filter`, `--scope`, `--rule`, `--severity`, `--consumer-of` or
`--gating` on either draft command. Standard output shows 10 whole tickets
or 25 fix suggestions by default. Page with `--limit` and `--offset`. To save
the entire selection, use `-o FILE` without a limit. Both commands keep the
scan exit. Each ticket counts its own findings.

A job image can trigger two checks. A tag without a digest, including a minor
tag, scores MEDIUM on a Terraform image. An unverified executable inherited
from that job image scores HIGH. The change view groups a unique pair together
because a reviewed digest can address both. Each finding keeps its own
fingerprint, policy decision and exception.

The dry run prints suggestions. Review provider origins and signing keys in
a trusted checkout before using [Terraform providers lock](https://developer.hashicorp.com/terraform/cli/commands/providers/lock).
The command can download provider packages. Choose the platforms your jobs
actually run on. Lockjaw does not run the commands, assign work or file PRs.

Compare two unfiltered reports using the same detector versions and date
window. A fixed finding is an identity absent from the newer comparable
snapshot. A rename can appear as fixed plus new. Incomplete evidence or a
different set of readable repositories returns 4. Check `unverified` before
crediting any change. An unchanged scan can still fail the findings gate.

## Save a report

```sh
lockjaw scan . -f json -o review.json
lockjaw view review.json --no-tui
lockjaw view review.json -f yaml -o review.yaml
lockjaw view review.json --severity high -f html -o high.html
lockjaw rules --schema
```

`view` reads JSON offline and returns its original status. A filtered report
retains full coverage and the original gate. Hidden rows cannot be recovered
from a filtered export. Keep the unfiltered JSON. Use a fresh destination for
each audit, especially in scripts where an earlier file might survive an error.
In CSV, compare `original_count` with `exported_count` before treating
an empty selection as a clean audit. `gating` counts the full scan.
Use `-f table` for the detailed noninteractive report or `--plain` for
`-f compact`. Use `--gating` to select the rows that failed the original
gate. A fixed subset stays filtered when you reset the interactive filters.
Filtered JSON and YAML add `selection` with filter history, selected counts
by severity, gating count and the original total. Treat filter terms as
private. Use `--filter` with a fingerprint to locate a particular finding.
CSV and TSV include the inventory, coverage and findings in the `kind` column.
Add `--rows-only` to omit the header, inventory and coverage rows, or
`--plain --rows-only` for ticket rows without a header or summary. The
`repository_url` and `file_url` columns link to supported remote sources.
Other export formats are `json`, `yaml`, `md`, `sarif` and `html`.
In the export prompt use `.txt` for the compact table or `.tsv` for a spreadsheet.

| Exit | What to do |
| --- | --- |
| 0 | Check `coverage_complete` if you chose `--allow-partial`. Otherwise the gate passed with complete coverage. |
| 1 | Review gating findings. The default threshold is HIGH. |
| 2 | Correct arguments, input documents or policy. |
| 3 | Check token availability, expiry, visibility and host before retrying. |
| 4 | Inspect gaps, even if findings also failed the gate. |
| 5 | Check the output path, permissions, free space and downstream reader. If browser launch failed, open the printed file path. |
| 130 | Treat the scan as interrupted. |

`--fail-on none` keeps coverage checks active. `--allow-partial` lets findings
decide the result despite gaps. Choose that override explicitly and separately.
Invalid local paths fail before the scan with exit 2 even with that override.
A readable empty directory is valid and may have zero findings. Confirm the
checkout and target first. If a reader such as `head` closes early, delivery
can fail with exit 5. Use `--brief --limit 3` for a bounded answer instead.
See [policy](policy.md) for baselines and exceptions.

## Control request volume

Start with the defaults of four Azure DevOps workers and eight GitHub workers.
Use `--concurrency 2` on a shared token or narrow the target. GitHub batches
blob lookups. Each platform has its own request budget. A long pause or exhausted
retries can still leave incomplete coverage. Use `-v` for counts, `--timeout 10m`
for a shorter total budget and `--no-cache` for sensitive temporary sessions.

`lockjaw cache path` locates cached source bytes. `lockjaw cache prune` removes
cached Lockjaw inputs. A warm run still checks inventory and revisions. The
cache does not freeze remote permissions or prior findings.

## Check an installation after an update

Run `lockjaw version` and compare the suffix to the reviewed revision.
To
install the revision you reviewed, use its full commit SHA as described
in [Choose a revision](#choose-a-revision).
