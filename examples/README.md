# Try Lockjaw offline

Start with two release jobs. One has an exact CLI version, a matching provider
lock and a Docker image digest. The other runs a readonly init with an outdated
lock and a child module that adds a second provider.

From the repository root, run each command separately.

```sh
lockjaw scan examples/pinned --no-tui
lockjaw scan examples/terraform --no-tui --show all
```

The first command returns **0** with no findings. The second returns **1**.
Open [the lock](terraform/.terraform.lock.hcl) next to
[the requirement](terraform/main.tf). Version 3.5.1 falls below the requested
3.6. A readonly init can fail here. It cannot supply the missing selection.

These are synthetic inputs for the scanner. Leave the workflows, hooks,
scripts and builds unexecuted. The abbreviated locks omit checksums and the
sample digest is illustrative. Generate and verify your own pins before use.

## Pick a working tree

Scan each directory separately so paths, version files and templates resolve
from its own root. Counts include LOW and INFO. The default gate fails on
HIGH. Exit **4** means some coverage is missing, even if the report also
contains HIGH findings.

| Run `lockjaw scan examples/<name>` | Exit | Findings | What to look for |
| --- | ---: | ---: | --- |
| [pinned](pinned/) | 0 | 0 | An exact release, a compatible lock, a digest and a Renovate waiting period |
| [harbor](harbor/) | 1 | 11 | The README demo. Six HIGH findings include an ignored lock and an upgrade during init. |
| [terraform](terraform/) | 1 | 5 | A stale lock and the undeclared provider behind a child module's `local_file` |
| [terragrunt](terragrunt/) | 1 | 3 | Two units use one local module. Only production carries a lock. |
| [containers](containers/) | 1 | 8 | A Docker build argument, two kinds of stage copy, Compose, Helm values and a Kubernetes pod |
| [github](github/) | 1 | 5 | A local reusable workflow, a Vault service, pre-commit validation and Dependabot auto-merge |
| [azure](azure/) | 1 | 11 | Two jobs share an init template. One receives `latest` and the other omits a required input. |
| [hosted](hosted/) | 0 | 4 | Four informational HCP Terraform markers, with a self-hosted endpoint for comparison |
| [toolchain](toolchain/) | 1 | 9 | OpenTofu, asdf, mise, shell and PowerShell downloads, Make, Just and Renovate |
| [external](external/) | 4 | 9 | Action tags, a reusable workflow, an Azure template and checkout, Git and registry modules |
| [incomplete](incomplete/) | 4 | 5 | Unfinished HCL, Terraform JSON, a dynamic working directory and a copy that may drop the lock |

## Follow the evidence

### Which copy of Terraform enters the image?

```sh
lockjaw scan examples/containers --no-tui --show all
lockjaw explain LJ-IMG-001
```

In the [Dockerfile](containers/Dockerfile), `FROM` resolves the default
`TERRAFORM_VERSION` to `latest`. The first `COPY` reads that local stage.
The next `COPY` pulls Packer from another image. Its version tag still needs a
digest. Compare the [pinned Dockerfile](pinned/Dockerfile) and look for the
absence of a second finding for the stage name.

### Can one job protect another?

```sh
lockjaw scan examples/azure --no-tui --rule LJ-PROV-007
lockjaw scan examples/terragrunt --no-tui --rule LJ-PROV-004
```

The [Azure jobs](azure/azure-pipelines.yml) both reach
[the same init](azure/templates/init.yml). The missing input can stop template
compilation. Supplying it would still leave both calls without a provider lock.
Look for the image declared as `builder` under its registry name.

The [dev](terragrunt/live/dev/terragrunt.hcl) and
[prod](terragrunt/live/prod/terragrunt.hcl) units also share source. Only dev
appears under `LJ-PROV-004`. Filtering changes what's visible. It preserves the
original gate and exit code.

### Was the scan complete?

```sh
lockjaw scan examples/hosted --no-tui --show all
lockjaw scan examples/external -f json -o external.json
lockjaw view external.json
```

Hosted markers distinguish explicit endpoints from possible integrations. A
secret reference contributes its name only. The
[private endpoint](hosted/enterprise/main.tf) contributes no hosted finding.
Configuration alone cannot establish that anyone accessed a workspace.

The external scan writes JSON and returns 4. Press **c** in the terminal view
to see six unresolved references. A local scan can inspect a Git ref or an
action version without fetching the code behind it. The incomplete example
shows a different failure mode where files are available but some facts remain
unknown. Use [the coverage guide](../docs/guides/getting-started.md#check-what-was-read)
to investigate your own report.

## Find a rule

Each number below follows its family prefix. For instance, provider check
006 is `LJ-PROV-006`. Run `lockjaw rules` for descriptions and fixes.

| Family | Working trees and rule numbers |
| --- | --- |
| PROV | Harbor 001, 002, 003, 006, 007, 010 · Terragrunt 004 · Terraform 005 · GitHub 008 |
| CORE | Azure 001, 002, 009 · Toolchain 003, 005 · Terraform 004, 007 · GitHub 006 · Containers 008 |
| TMPL | External 001, 003, 004, 005, 007 |
| MOD | External 001, 002 |
| FETCH | Toolchain 001, 003 · Azure 002 |
| IMG | Containers 001, 002, 003, 004 |
| BOT | GitHub and Toolchain 001 |
| HCP | Hosted and External 001 |
| META | Incomplete 001, 002 · Azure 003 |

Six checks need evidence beyond one working tree.

- [The shared-template fixture](../internal/rules/testdata/manual.json) pairs a
  caller with the template at the consumed revision. It shows an unlocked
  caller (`LJ-TMPL-002`), an unpinned runner binary (`LJ-TMPL-006`) and a shared
  init that can rewrite locks (`LJ-PROV-009`).
- [The release-window tests](../internal/registry/window_test.go) supply
  simulated registry responses. They distinguish a selected release
  (`LJ-WIN-001`), a matching version range (`LJ-WIN-002`) and a missing date
  (`LJ-WIN-003`). A real [date review](../docs/guides/incident-response.md#review-a-date-range)
  opts into publisher lookups.

To check the examples against a local build, run
`python3 tests/examples.py bin/lockjaw` from the repository root. The test
checks every reported rule and grade, coverage, exit codes and request counts.
It also removes pins in a disposable copy to verify that the findings change.
