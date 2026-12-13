# Audit a pull request with Lockjaw

[Lockjaw Terraform Pin Audit](https://github.com/marketplace/actions/lockjaw-terraform-pin-audit)
is available on GitHub Marketplace. Use the full commit in this guide.
It includes the offline pin check. The original `v0.1.0-action.1` prerelease
returns exit 4 when it sees the pinned steps in its own workflow.
The standalone CLI remains a preview.

Save this as `.github/workflows/lockjaw.yml` in the repository you want to scan.
The checkout supplies the files under review. The second step builds Lockjaw
from a pinned revision, checks those files and fails the job on HIGH findings
or incomplete coverage. The final step prints counts even if the scan fails.

```yaml
name: Lockjaw
on: pull_request
permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: Excoriate/lockjaw@eb7feff9f8e6417c3a92ee4caa8848565ea00594
        id: scan
        with:
          format: json
      - name: Summarize findings
        if: always() && steps.scan.outputs.published == 'true'
        env:
          REPORT: ${{ steps.scan.outputs.path }}
        run: |
          jq '.summary + {pin_only: ([.dependencies[] | select(.status == "pin-only")] | length)}' "$REPORT"
```

The example needs no repository secrets. Setup downloads Go and the
dependencies listed in the Action’s module. The local scan runs offline.
For a step pinned to a full commit SHA, Lockjaw checks the declaration and
supported inputs. It records `pin-only` in `dependencies[].status`. It does
not fetch the Action or verify that the commit exists. Mutable references
and external reusable workflows still leave a coverage gap offline.

To test the gate in a disposable branch, add a file named
`.terraform-version` containing `latest`. Expect a HIGH finding and exit 1.

## Choose a target

Use `.` for a pull request. A remote target reads the repository’s default
branch, which can differ from the change under review. For a scheduled audit
on a trusted branch, replace the scan step with the following example.
Replace the target names with your own and keep only the credentials you need.

```yaml
- uses: Excoriate/lockjaw@eb7feff9f8e6417c3a92ee4caa8848565ea00594
  id: scan
  with:
    targets: |
      gh:acme/platform
      ado:contoso/Infrastructure/Network
    token: ${{ secrets.PLATFORM_READ_TOKEN }}
    format: json
    fail-on: medium
  env:
    AZURE_DEVOPS_EXT_PAT: ${{ secrets.AZURE_DEVOPS_EXT_PAT }}
```

An explicit `token` input wins. Otherwise the Action uses `GH_TOKEN`,
`GITHUB_TOKEN` or the workflow token, in that order. For other private
GitHub repositories, grant contents and metadata read access to the selected
repositories. Azure DevOps reads the same environment variables as the CLI,
including `AZURE_DEVOPS_TOKEN` and `ADO_TOKEN`. See [credential scopes](getting-started.md#read-remote-repositories).
Keep secrets, target selection and [baselines](policy.md) under the control
of a trusted workflow. A local scan can’t resolve remote templates.

## Inputs

| Input | Default | What to set |
| --- | --- | --- |
| `targets` | `.` | One directory or remote target per line. Spaces inside names are preserved. |
| `fail-on` | `high` | `high`, `medium`, `low` or `none`. Choosing `none` leaves coverage checks active. |
| `gate-scope` | `all` | Choose `terraform` or `hygiene` to gate just that category. All findings and coverage remain in the report. |
| `require-inputs` | `true` | Fail with exit 4 when a repository read contains no supported files. Set `false` only if that is expected. |
| `format` | `sarif` | `sarif`, `json`, `yaml`, `csv`, `tsv`, `md`, `html`, `compact` or `table`. |
| `baseline` | Unset | Path to a trusted baseline. Local identities include the absolute checkout path. |
| `output` | Private file under `runner.temp` | A new file directly under `runner.temp`, such as `${{ runner.temp }}/lockjaw.sarif`. Custom paths require Python 3 and hard links. |
| `token` | Environment, then `github.token` | Read token for GitHub targets. |

## Keep the result and the gate

In a SARIF report, `properties.lockjaw.pinOnly` counts steps checked by declaration alone.
The Action writes one report on the runner. It never uploads it. Use
`steps.scan.outputs.path` only when `steps.scan.outputs.published` is
`'true'`. That flag means this run wrote a fresh report. A failed gate
can still produce a report. A reused filename fails with exit 5.

Use `steps.scan.outputs.exit-code` to distinguish [findings, coverage gaps
and errors](getting-started.md#save-a-report). If setup or compilation
fails, the exit code can be absent. Leave the scan step blocking and use
the `always()` condition above for a follow-up that needs the file.

For code scanning, choose SARIF and pass only the new report to a separate
upload job with `security-events: write`. The output path is local to the
scan job, so transfer the file explicitly. Review who can read the report
before retaining it. It can identify private repositories and file paths.

## What the repository tests

[The Action contract](../../.github/workflows/action.yml) runs the composite
Action directly from the checkout on Linux. It checks five outcomes.

| Scan | Expected result |
| --- | --- |
| Empty checkout with `fail-on: none` | Failed step, exit 4 and a `no-inputs` gap |
| Only the workflow above | Success, two `pin-only` steps, no findings, exit 0 |
| `examples/pinned` | Success, no findings, exit 0 |
| `examples/harbor` | Failed step, six HIGH findings, exit 1 and a new file under the runner’s temporary directory |
| Lockjaw’s entire checkout | Failed step, exit 4, a parse gap for the deliberately unfinished Terraform file and the loose Harbor version |

Only the three expected failures use `continue-on-error`. The next step checks
the original outcome, output values and report. An unexpected success also
fails this test. Keep that test pattern out of your deployment gate.

The [public installation workflow](../../.github/workflows/install.yml) calls
the pinned Action without checking out Lockjaw. It copies the first workflow
above into a separate project. The job checks both pins, adds a floating
version and verifies that the Action reports the caller’s file.

## Troubleshooting

- **No output path.** Check the Go setup and build steps. Use an Ubuntu runner
  with Bash and outbound access to GitHub and the Go module proxy.
- **Exit 4 on a checkout.** Check `coverage[].gaps` in JSON. A checkout alone
  cannot establish what an external template contains. Use a remote target
  in a trusted workflow to follow references the token can read.
- **Exit 5.** Choose a new filename under `runner.temp` or omit `output` to
  let Lockjaw create a private directory. The Action preserves existing files.
