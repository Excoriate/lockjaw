# Develop locally

Use Go 1.27.5, Just 1.59, golangci-lint 2.16, Python 3.11 or later and
Java 25 for the full check. The default menu lists recipes by task.

```sh
just --list
just build
just demo
just html
```

Open `bin/harbor.html` and filter for `LJ-PROV-006`. The sample lives in
[examples/harbor](../../examples/harbor). For arbitrary arguments use
`just run scan examples/harbor --no-tui --fail-on none`. To install the checkout
into your configured Go binary directory, run `just install`.

## Choose a check

| Command | Scope |
| --- | --- |
| `just ci` | Formatting, module integrity, vet, lint, race tests and build |
| `just acceptance` | Run the compiled executable through pipes, files and a terminal |
| `just examples` | Check the published examples and their rule and severity counts |
| `just action-test` | Exercise the composite action from a separate caller directory |
| `just test-policy` | Run policy, grading and Go law tests without local HTTP servers |
| `just deadcode` | Find Go functions unreachable from the shipped executable |
| `just formal` | Check the finite outcome model, witnesses, Go laws and controls |
| `just security` | Check reachable Go advisories and workflow syntax |
| `just verify` | Run the CI, acceptance, examples, action, dead-code, formal and security checks |
| `just coverage` | Write a coverage profile and list function coverage |
| `just docker-run` | Build and run the [container example](docker.md) |
| `just snapshot` | Build local archives with GoReleaser 2.20.6 and Syft 1.57.2 |

Use a fresh `dist` directory for a snapshot. First runs may download modules,
tools and the checksum-verified TLC jar. The advisory check uses the public
Go vulnerability database. The test suite uses synthetic inputs and needs
no repository tokens. See [verification](../../verification/README.md)
before refreshing evidence. Run `just fmt` to format the Go code and Justfile.
Use `just tidy` when a dependency change is intentional.

## Trace a result

`internal/target` parses selections. `internal/source` reads remote trees,
while `internal/scan` reserves inventory and follows references at resolved
revisions. `internal/extract` records facts. `internal/rules` joins them with
consumer context. `internal/policy` computes the gate before `internal/report`
and `internal/tui` filter or render the result. A new output format must leave
that decision intact.

## Record the demo

On a Unix terminal with Python 3.11+ and asciinema agg 1.9 available, run
`just record`. It builds the CLI, drives the sample in a temporary directory
and saves a cast in `bin` and a GIF in `docs/assets`. The recorder substitutes
a display path of the same width for the temporary directory. Check the
pane resize, the single filtered row, coverage and the saved HTML filename
before committing.

## Maintainer instructions

The shared rules and two maintainer procedures live in
[.ai/harness](../../.ai/harness/AGENTS.md). Read them directly or start
with [AGENTS.md](../../AGENTS.md). Native editor copies are optional.
With a trusted installation of the codebase-harness skill, use
`just agent-rules "$HOME/.agents/skills/codebase-harness"` in a clean
checkout to generate and check the rule wrappers. The command can update
generated Copilot instructions. Review the diff before committing.
It installs no startup hooks. The [CLI skills](agents.md) work independently.

## Review a dependency change

The formal correspondence includes the Go module files. Even an update that
changes no policy can report `correspondence-stale`. Review the dependency,
the checksums and the policy mapping. Follow [the lock review](../../verification/README.md#investigate-a-failure)
and include the refreshed evidence with the change. Avoid automatically
approving a lock refresh from a dependency bot.
