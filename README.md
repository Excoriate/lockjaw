![Lockjaw terminal showing a provider upgrade in Harbor](docs/assets/lockjaw.svg)

# Lockjaw

**What can change the next time CI runs `terraform init`?**

Lockjaw traces version constraints, provider locks, shared workflows and container
images back to the jobs that use them. Platform teams can check a working tree
offline or audit repositories across GitHub and Azure DevOps from one terminal.

**Source preview** · [First scan](docs/guides/getting-started.md) · [Examples](examples/README.md) · [GitHub Action](docs/guides/github-action.md) · [Agent skills](docs/guides/agents.md) · [MIT](LICENSE)

```sh
lockjaw scan .
```

![Lockjaw opens an upgrade finding, searches provider rules, checks coverage and exports an HTML report.](docs/assets/harbor.gif)

In this example, a workflow runs `terraform init -upgrade`. Select the finding to
see which directory it touches, where the version came from and what to change.
Press **c** to see what Lockjaw could read. The gate stays visible even when
you filter the list down to one finding.

## Why Lockjaw exists

In [HCSEC-2026-64](https://discuss.hashicorp.com/t/78844), HashiCorp reported
malicious activity in its CI systems and unauthorized access affecting a
subset of HCP Terraform customers. Its December 11 update reported direct
customer notifications. HashiCorp found no evidence that published product
releases had been compromised.

During an incident, a list of version numbers leaves two questions open.
**Which jobs can silently select a different version? Which repositories
could we actually inspect?** Lockjaw connects a workflow or pipeline to its
installer, working directory, lock file and image. It also flags possible
HCP Terraform use. Check actual run history and customer notices before
drawing conclusions about impact. [Walk through an incident review](docs/guides/incident-response.md).

## Install

Choose one of the source installs below or [verify a prebuilt preview](docs/guides/getting-started.md#verify-a-prebuilt-preview). Homebrew supplies the build
toolchain. The other two need Go 1.27 or newer.

```sh
brew install Excoriate/tap/lockjaw
```

```sh
go install github.com/Excoriate/lockjaw/cmd/lockjaw@ea95fe98dccfa224249fd71a4b3a2086dc210d9d
```

```sh
export LOCKJAW_REF=ea95fe98dccfa224249fd71a4b3a2086dc210d9d
curl -fsSL "https://raw.githubusercontent.com/Excoriate/lockjaw/$LOCKJAW_REF/install.sh" -o install-lockjaw.sh
sh install-lockjaw.sh
```

The script installs to `~/.local/bin`. Inspect it before running. For a
repeatable build, [choose a revision](docs/guides/getting-started.md#choose-a-revision).
Once installed, local scans need no account, checkout helper or Terraform binary.

## Choose a view

Use the same target in every view. Quote the whole target if a project name
contains spaces. Use `ado:org` or `gh:owner` to scan all visible repositories.

| What you need | Command |
| --- | --- |
| Interactive terminal | `lockjaw scan 'ado:org/My Project'` |
| Open an HTML report now | `lockjaw scan gh:owner/repo --open` |
| Save and open a project report | `lockjaw scan 'ado:org/My Project' --html audit.html --open` |
| Copy gate failures into a ticket | `lockjaw scan gh:owner/repo --plain --gating` |
| Open in a spreadsheet | `lockjaw scan . -f tsv -o audit.tsv` |
| Keep a full audit for later | `lockjaw scan . -f json -o review.json` |
| Reopen without scanning | `lockjaw view review.json --open` |
| Plan fixes by repository and rule | `lockjaw view review.json --group-by change --gating` |
| Check direct callers, including pinned ones | `lockjaw consumers review.json --of org/team/shared` |
| Check a required tag | `lockjaw consumers review.json --of org/team/shared --expect-ref refs/tags/v1.2.0` |
| Preview three proposed changes | `lockjaw tickets review.json --scope terraform --limit 3` |
| Write Markdown tickets | `lockjaw tickets review.json --gating --owner Platform -o changes.md` |
| Preview lock commands | `lockjaw fix review.json --dry-run --platform linux_amd64` |
| Compare full reports | `lockjaw diff before.json after.json` |
| Give an agent a small response | `lockjaw view review.json --brief -f json` |

Choose a new path for each report. `-o audit.md` selects Markdown and
`-o review.json` saves a report you can reopen. Use `--force` only to
replace a report you no longer need.

In the terminal, press **←** or **→** to resize the list, **Tab** to expand it
and **Enter** for details. Press **o** for the file at the scanned revision
or **Shift+O** for the repository. Press **?** for all shortcuts.

For an incident review, start with `--scope terraform`. Use `--scope hygiene`
to review other pipeline references and application images separately.
Both views keep the full scan’s exit status. [Caller checks](docs/guides/getting-started.md#verify-callers-before-a-rollout)
can flag a known mismatch even when the scan has gaps.
To gate only Terraform findings in CI, use `lockjaw scan . --gate-scope terraform`. Coverage checks still apply. [Read the selection counts](docs/guides/getting-started.md#triage-a-large-scan)
before drawing conclusions from a short list.

The HTML report ranks the repositories and rules behind the most gate
failures. Select a group to focus on those findings. Coverage stays visible.
Keep the JSON to reopen in the terminal or export YAML, CSV, Markdown or SARIF.
**Exit 1** means the gate failed. **Exit 4** means some coverage is missing.
Both can produce useful reports.

For remote scans, supply just the token for the selected service through your
environment. Use a read-only token and replace the example names with your own.

| With this variable | Try this command |
| --- | --- |
| `AZURE_DEVOPS_EXT_PAT`, `AZURE_DEVOPS_TOKEN` or `ADO_TOKEN` | `lockjaw scan ado:contoso/Platform` |
| `GH_TOKEN` or `GITHUB_TOKEN` | `lockjaw scan gh:acme/infra` |
| Both | `lockjaw scan ado:contoso gh:acme -v -f html -o fleet.html` |

Already have a pipeline or Terraform provider token? Check the [accepted names and precedence](docs/guides/getting-started.md#read-remote-repositories).
Discovery reflects the token's visibility. Use [an expected inventory](docs/guides/getting-started.md#check-what-was-read)
to catch a missing repository. Remote scans read source into a private local cache.
Use `--no-cache` to avoid saving those inputs.

## Use it with your team

**GitHub Actions.** The [composite action](docs/guides/github-action.md)
scans a checkout, enforces the gate and leaves a report on the runner.
It fails on an empty checkout. Use `lockjaw scan . --require-inputs` to
check the same condition locally.
The guide includes a workflow pinned to a full commit and shows how to
read its outputs when the gate fails. Add this step after checkout on an
Ubuntu runner with `contents: read` permission.

```yaml
- uses: Excoriate/lockjaw@ea95fe98dccfa224249fd71a4b3a2086dc210d9d
  with:
    targets: .
    fail-on: high
    format: json
```

[See Lockjaw audit its own checkout](https://github.com/Excoriate/lockjaw/actions/workflows/action.yml).
The test checks the report even when our deliberately incomplete example
makes the scan fail.

**Agents.** Run `lockjaw skills list` to see the built-in audit and triage
skills. [Install them](docs/guides/agents.md) to let an agent run a scoped
audit or interpret a saved report without fetching code again.

**Examples.** Compare [pinned Terraform](examples/pinned/) with
[an outdated lock](examples/terraform/), trace a [Docker build](examples/containers/)
or try a [Terragrunt unit](examples/terragrunt/). The [example guide](examples/README.md)
lists expected findings and exit codes for all eleven trees.

## What gets checked

| Question | Evidence |
| --- | --- |
| Could the CLI or provider change? | Version files, installers, HCL, lock files, ignore rules and init arguments |
| Which job could pick it up? | GitHub Actions, reusable workflows, Azure Pipelines, variable templates and shared repositories |
| What else can drift? | Terraform modules, Docker stages, service images, Compose, tool downloads and update automation |
| Which code needs manual review? | Incomplete reads, unsupported expressions, missing references and possible HCP Terraform use |

Run `lockjaw rules` for the installed catalog or `lockjaw explain LJ-PROV-006`
to inspect a rule. Lockjaw reads configuration without executing the scanned
code. It cannot establish which bytes ran in a historical build.

## Where it fits

| Tool | Use it to |
| --- | --- |
| [Terraform dependency lock file](https://developer.hashicorp.com/terraform/language/files/dependency-lock) | Record selected provider versions and checksums |
| [Renovate](https://docs.renovatebot.com/modules/manager/terraform/) | Propose Terraform dependency updates |
| [TFLint](https://github.com/terraform-linters/tflint) | Lint Terraform with language and provider rules |
| [Checkov](https://www.checkov.io/5.Policy%20Index/terraform.html) and [Trivy](https://trivy.dev/docs/latest/scanner/misconfiguration/) | Check infrastructure definitions against security policies |
| [OpenSSF Scorecard](https://github.com/ossf/scorecard/blob/main/docs/checks.md#pinned-dependencies) | Assess repository practices including pinned dependencies |
| Lockjaw | Follow the path from an installer or lock to a CI job and report the evidence missing from that assessment |

## Work on Lockjaw

Run `just demo` to explore Harbor with the gate disabled, `just record` to
rebuild the recording, or `just verify` for the local test and verification suites. Start with the
[development guide](docs/guides/local-development.md). Read the
[contribution guide](CONTRIBUTING.md) before proposing a rule and use
[private reporting](SECURITY.md) for security issues.

The preview supports workstation scans. [Release checks](docs/maintainers/release-process.md)
track the remaining validation for a stable release.
