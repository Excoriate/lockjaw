![Lockjaw terminal showing a provider upgrade in Harbor](docs/assets/lockjaw.svg)

# Lockjaw

**What can change the next time CI runs `terraform init`?**

Lockjaw traces version constraints, provider locks, shared workflows and container
images back to the jobs that use them. Platform teams can check a working tree
offline or audit repositories across GitHub and Azure DevOps from one terminal.

**CLI preview** · [Install](#install) · [First scan](docs/guides/getting-started.md) · [GitHub Marketplace](https://github.com/marketplace/actions/lockjaw-terraform-pin-audit) · [Examples](examples/README.md) · [Agent skills](docs/guides/agents.md) · [MIT](LICENSE)

On macOS or Linux, start in your Terraform checkout. For Windows, see the
[verified downloads](docs/guides/getting-started.md#verify-a-prebuilt-preview).

```sh
brew install Excoriate/tap/lockjaw
lockjaw scan .
```

![Lockjaw opens an upgrade finding in Harbor, resizes the panes, filters to one rule, checks coverage and saves an HTML report.](docs/assets/harbor.gif)

To reproduce the recording from a Lockjaw checkout, run
`lockjaw scan examples/harbor`. [Harbor’s workflow](examples/harbor/.github/workflows/plan.yml#L12)
runs `terraform init -upgrade` in `infra/network`. Press **Enter** for
details and **Esc** to return. Type `/LJ-PROV-006` and press **Enter**
to isolate one finding. The gate still counts all six HIGH findings.
Press **c** to check coverage or **e** to export the selection.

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

The Homebrew command above builds the preview on macOS and Linux.
For macOS, Linux or Windows you can also [verify a prebuilt preview](docs/guides/getting-started.md#verify-a-prebuilt-preview).
The two source installs below require Go 1.27 or newer.

**Go**

```sh
go install github.com/Excoriate/lockjaw/cmd/lockjaw@eb7feff9f8e6417c3a92ee4caa8848565ea00594
```

**curl**

```sh
export LOCKJAW_REF=eb7feff9f8e6417c3a92ee4caa8848565ea00594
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
and **Enter** for details. Press **?** for all shortcuts. On GitHub.com and
dev.azure.com results, **o** opens the file at the scanned commit and
**Shift+O** opens the repository.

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

**GitHub Actions.** [Lockjaw Terraform Pin Audit](https://github.com/marketplace/actions/lockjaw-terraform-pin-audit)
is available on GitHub Marketplace as a [prerelease](https://github.com/Excoriate/lockjaw/releases).
Add this step after checkout on an Ubuntu runner with `contents: read`
permission. The [workflow guide](docs/guides/github-action.md) shows how
to read the report even when the gate fails.

```yaml
- uses: Excoriate/lockjaw@eb7feff9f8e6417c3a92ee4caa8848565ea00594
  with:
    targets: .
    fail-on: high
    format: json
```

The Action rejects an empty checkout. Use `lockjaw scan . --require-inputs`
to check the same condition locally. An offline check of a step pinned to a
full SHA covers its declaration and supported inputs. Run `lockjaw explain
pin-only` for details.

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
rebuild the recording, or `just verify` for the local tests and
[formal checks](verification/README.md). Start with the
[development guide](docs/guides/local-development.md). Read the
[contribution guide](CONTRIBUTING.md) before proposing a rule and use
[private reporting](SECURITY.md) for security issues.

The preview supports workstation scans. [Release checks](docs/maintainers/release-process.md)
track the remaining validation for a stable release.
