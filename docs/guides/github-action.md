# Audit a pull request with Lockjaw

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
      - uses: Excoriate/lockjaw@db8658c0708e7040dc70955f209862c0ed4723a6
        id: scan
        with:
          format: json
      - name: Summarize findings
        if: always() && steps.scan.outputs.published == 'true'
        env:
          REPORT: ${{ steps.scan.outputs.path }}
        run: jq '.summary | {by_severity, coverage_complete, exit_code}' "$REPORT"
```

The example needs no repository secrets. Setup downloads Go and the
dependencies listed in the Action’s module. The local scan runs offline.
To test the gate in a disposable branch, add a file named
`.terraform-version` containing `latest`. Expect a HIGH finding and exit 1.

## Choose a target

Use `.` for a pull request. A remote target reads the repository’s default
branch, which can differ from the change under review. For a scheduled audit
on a trusted branch, replace the scan step with the following example.
Replace the target names with your own and keep only the credentials you need.

```yaml
- uses: Excoriate/lockjaw@db8658c0708e7040dc70955f209862c0ed4723a6
  id: scan
  with:
    targets: |
      gh:acme/platform
      ado:contoso/Infrastructure/Network
    token: ${{ secrets.PLATFORM_READ_TOKEN }}
    format: json
    fail-on: medium
  env:
    ADO_TOKEN: ${{ secrets.ADO_TOKEN }}
```

The `token` input defaults to the workflow token. For other private GitHub
repositories, provide a token with contents and metadata read access to
the selected repositories. Azure DevOps reads `ADO_TOKEN` from the step
environment. See [credential scopes](getting-started.md#read-remote-repositories).
Keep secrets, target selection and [baselines](policy.md) under the control
of a trusted workflow. A local scan can’t resolve remote templates.

## Inputs

| Input | Default | What to set |
| --- | --- | --- |
| `targets` | `.` | One directory or remote target per line. Spaces inside names are preserved. |
| `fail-on` | `high` | `high`, `medium`, `low` or `none`. Choosing `none` leaves coverage checks active. |
| `format` | `sarif` | `sarif`, `json`, `yaml`, `csv`, `md`, `html` or `table`. |
| `baseline` | Unset | Path to a trusted baseline. Local identities include the absolute checkout path. |
| `output` | Private file under `runner.temp` | A new file directly under `runner.temp`, such as `${{ runner.temp }}/lockjaw.sarif`. Custom paths require Python 3 and hard links. |
| `token` | `github.token` | Read token for GitHub targets. |

## Keep the result and the gate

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
