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
Go install and the shell installer follow `main` by default. To reproduce a
reviewed build, set `LOCKJAW_REF` to its full lowercase commit SHA and run
`sh install-lockjaw.sh`. You can also use
`go install "github.com/Excoriate/lockjaw/cmd/lockjaw@$LOCKJAW_REF"`.
Set `LOCKJAW_BIN_DIR` to an absolute path for a separate installation.
The script replaces a regular file named `lockjaw` there after the build succeeds.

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
shows the list and evidence side by side. Use `--no-tui` for a plain summary,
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
CSV and TSV include the inventory, coverage and findings. The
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
The Go module proxy can briefly return an older commit for `@main`. To
install the revision you reviewed, use its full commit SHA as described
in [Choose a revision](#choose-a-revision).
