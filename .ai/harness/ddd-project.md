---
name: ddd-project
description: Lockjaw maintainer guide
type: ddd
---
# Lockjaw

The CLI reads working trees and remote repository snapshots, reports dependency exposure and keeps a separate record of coverage. A finding identifies a review decision. It cannot establish that an incident affected a deployment.

## Where to start

- `cmd/lockjaw/main.go` enters `internal/cli`. Check options, exit handling and the report schema there.
- `internal/target` parses requests. `internal/identity` and `internal/source` handle credentials and provider reads. `internal/cache` stores reusable data.
- `internal/scan` coordinates discovery, analysis and coverage. See `context/pattern-map.md` for the path from facts to decisions.
- `internal/model` supplies shared records. `internal/report` encodes them and `internal/tui` provides interactive navigation.
- `examples/README.md` describes offline inputs. `docs/guides/policy.md` explains gates. `verification/README.md` explains the model and controls. `docs/maintainers/release-process.md` owns release steps.

## Sources

`go.mod` and `go.sum` pin Go dependencies including pflag, HCL, YAML, Bubble Tea and Lip Gloss. The Justfile owns local checks. CI selects tool versions in `.github/workflows/ci.yml`. Check `.golangci.yml` for import restrictions. This guide makes no additional vendor API assumptions.

## Agent support

The core files and route catalog drive generated client instructions. The optional local rule plan under `.ai/harness/state/` maps clients to files. Optional client leases and runtime evidence stay local. See `context/gotchas-limitations.md` for examples and `health-report.md` for limits.
