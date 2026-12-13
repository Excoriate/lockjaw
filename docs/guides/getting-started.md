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

The [install commands](../../README.md#install) use the same source revision
as the [Action example](github-action.md). Homebrew checks the source archive’s
SHA-256. The Homebrew, Go and curl preview versions end in `eb7feff9f8e6`.
Check the revision with `lockjaw version --format json`. Go can display a
longer version because it includes the nearest earlier tag and timestamp.

To review a different commit, set `LOCKJAW_REF` to its full lowercase SHA
and choose one installer.

- **Go** runs `go install "github.com/Excoriate/lockjaw/cmd/lockjaw@$LOCKJAW_REF"`.
- **curl** downloads `install.sh` from that revision. Export `LOCKJAW_REF`
  before running `sh install-lockjaw.sh`. Set `LOCKJAW_BIN_DIR` to an
  absolute path to choose a different installation directory.

The script replaces a regular file named `lockjaw` there after the build succeeds.

## Verify a prebuilt preview

For a CLI without a local Go build, open a successful manual
[Public installs run](https://github.com/Excoriate/lockjaw/actions/workflows/install.yml).
Choose a run with all six **Run preview** jobs passing. Each job runs the
downloaded binary on its target platform and checks a known finding.
Check the full source commit before downloading the `lockjaw-preview` artifact.
GitHub requires sign-in for these short-lived downloads. For example, on
Apple silicon, set `RUN` to the run ID after `/actions/runs/` in the URL.
Set `SHA` to the full commit hash you reviewed. Use an empty directory.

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
`--html project.html` is shorthand for `-f html -o project.html`.
For `scan` and `view`, the filename can select the format. Try `-o review.json`,
`-o team.md` or `-o findings.tsv`. An explicit `-f` wins. `diff` and `consumers`
also recognize `.json`.

Report commands refuse to overwrite a file and return 5. Choose a new name
or pass `--force` to replace a regular file. Input files remain protected.
Interactive exports always need a new name. The separate `baseline create`
command can replace an existing baseline.

The HTML page needs no server. Start with **Gating** or choose a repository
or rule by count. Search for a file or subject, then expand a row for
evidence and a suggested fix. Links contact the provider only when followed.

## Read the terminal

Use a terminal at least 80 columns wide and 24 lines tall. A wider window
shows the list and evidence side by side. Use `--no-tui` for detailed text,
`--show all` for all rows, or set `NO_COLOR` to disable color.
`--color always` styles a supported terminal. `NO_COLOR` and `TERM=dumb` take
precedence. Pipes and files stay plain.

Starting in a smaller window shows a short preview. Shrinking a running
session pauses interaction. Enlarge it to resume at the same row with your
filters intact, or press `q` to quit.

For completion in an interactive shell, run `source <(lockjaw completion bash)`
in Bash or `source <(lockjaw completion zsh)` after `compinit` in Zsh.
Fish users can run `lockjaw completion fish | source`. In PowerShell, save
`lockjaw completion powershell` to a new script, review it and dot-source it.
The scripts offer commands and flags without contacting a provider.

| Key | Action |
| --- | --- |
| ↑ ↓ or j k | Select a finding or scroll its details |
| ← and → or `[` and `]` | Narrow or widen the findings pane |
| Home and End | Jump to the first or last row |
| Tab | Toggle the full list and split view |
| Enter | Open full details or return |
| o | Open the selected file at the scanned commit and line |
| Shift+O | Open the selected repository |
| ? | Show the keyboard guide |
| f | Toggle findings that count toward the gate |
| / | Search paths, subjects, repositories, rules or the first 8+ characters of a fingerprint |
| s | Cycle the severity filter |
| r or g | Group by repository or rule |
| c | Switch to coverage, with failed reads and gaps first |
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

`--include` and `--exclude` filter remote repository listings. For a local
directory or an explicit repository, use `--filter` to narrow visible rows.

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

A complete read with `no_inputs: true` found no supported files. Check the
checkout path before treating it as evidence. Run `lockjaw scan . --require-inputs`
in CI to fail with exit 4 in that case. The GitHub Action enables this
check by default. It applies to each read repository. Combining
`--require-inputs` with `--allow-partial` returns usage error 2. Use `--inventory` to
require specific repositories when a remote listing could be empty.
The local working-tree hash tracks scan inputs and root hints. Changing a
file outside that set leaves the hash unchanged. An empty directory and
a directory containing only prose have the same input hash.

If a pipeline runs `init` in
a named directory without Terraform configuration, inspect the directory
gap. Check whether a checkout, template or build step supplies that path.

A provider block or a file ending in `.tfvars`, `.tfvars.json`, `.tfstate`
or `.tfstate.backup` can indicate a root that uses local state. Lockjaw
looks in the configuration directory and under its `config`, `configs`,
`configuration`, `configurations`, `env`, `envs`, `environment`, `environments`,
`vars`, `variables` and `tfvars` folders. For example, `config/envs/prod/prod.tfvars`
can mark a root. The closest nested configuration owns its inputs. Files
in documentation, example, test, vendor and module folders cannot mark
a parent root. Lockjaw uses filenames only and labels inferred provider
findings with `root_basis`. Check legacy child modules that configure their
own providers. A module with its own `config/dev.tfvars` can be an
inferred root even inside `modules/`. Confirm how the team runs it.
With only `required_providers`, Lockjaw treats the directory
as a module. Confirm the deployment directory separately in that case.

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

Record the starting report with the same Lockjaw build and policy you plan
to use for the follow-up. Compare the expected repository list with coverage.
A skipped fork can still be part of a rollout. Review findings below the
gate too. A HIGH threshold leaves MEDIUM findings out of `--gating`.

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

A working tree can show that a GitHub Action step declares a full commit SHA.
Lockjaw records `pin-only` for that step. It checks the declaration and
supported inputs without fetching the Action. A local scan can therefore
pass while `consumers --expect-ref` still returns `unknown` and exit 4.
Use a remote scan to check the implementation.
`lockjaw explain pin-only` describes this distinction. In a consumer report,
`pin_only` counts the selected source’s unresolved references checked by
declaration. `coverage.pin_only` counts those steps across the whole scan.
Both counts cover every page.

Use the full source name across organizations. Remote caller names ignore
case. Supply all three components of `org/project/repo` for Azure. The
`ado:` prefix is optional. For GitHub use `gh:owner/repo`. You can omit
`gh:` when the scan has no Azure repositories. Use the exact absolute path
for a local caller. Check every caller against a roster from
a trusted source. A token can hide repositories from discovery.

Refs are case-sensitive. Use `refs/tags/v1.2.0` to require a declared tag.
Keep the `refs/` prefix when specifying `heads/` or `tags/`.
A short expectation such as `v1.2.0` accepts a tag or branch with that name.
When grading an Azure template reference, Lockjaw treats an unqualified
version as a branch. Use a full commit ID for exact commit comparisons.
An abbreviated SHA does not match a longer SHA by prefix.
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
scan status. A source with no direct references has verdict `not_observed`.
Check its spelling and the scope. With an expectation, inspect `reason` when
the verdict is `unknown`. The command checks every page even with `--limit 1`.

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
window. Match `--fail-on`, `--gate-scope`, `--preview`, `--allow-partial`,
`--require-inputs` and `--trust-repo-suppressions` across scans. A change to these settings returns
2. The baseline ceilings and trusted suppressions must also match. Lockjaw
compares their `options.acceptance_digest` without embedding the baseline.
Review changes to exceptions separately. Reports are unsigned. The digest
checks policy consistency and cannot authenticate an edited report.
For rollout decisions, use original artifacts from a trusted CI run.

A fixed finding is an identity absent from the newer comparable snapshot. A rename can appear as fixed plus new. Incomplete evidence or a
different set of readable repositories returns 4. Check `unverified` before
crediting any change. A repository with no supported files cannot establish
a fix. An unchanged scan can still fail the findings gate.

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
private. Use `--filter` with a full fingerprint or a prefix of at least
eight characters to locate a finding. Short searches skip fingerprints.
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
On Unix, Go redirects a standard descriptor closed before startup (`>&-`)
to `/dev/null`. This discards the output without a write error.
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

Run `lockjaw version --format json`. If `commit` is present and differs
from `unknown`, compare it with the full SHA you reviewed. If it says
`unknown`, check `version` against the tag and verify the revision you
passed to the [installer](#choose-a-revision). The version string alone
cannot prove which commit you installed.
