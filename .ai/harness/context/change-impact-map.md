# What can change together

| If you touch | Inspect | Exercise |
| --- | --- | --- |
| A detector or fact | catalog, titles, rule tests, examples and policy guide | `just test-policy`, `just examples` |
| Provider reads, references or cache | coverage rows, interruption, retries and credential boundaries | `just test` with local loopback |
| Release window | `internal/registry/window.go`, `TestWindowLaw`, `internal/scan/scan.go` and coverage gaps | `just test` with synthetic registry responses |
| Policy or report fields | correspondence, model, controls, report schema and CLI reopening | `just laws`, `just formal`, `just acceptance` |
| Terminal interaction or output | report encoders, TUI, getting started guide and README recording | `just acceptance`, `just demo` |
| Portable agent instructions | embedded files under `skills/`, CLI and installation guide | `just test`, `just acceptance` |
| Installer, embedded skills or Harbor | `.github/workflows/install.yml` and its separate tap and action pins | Check each authorized install from outside the checkout |
| Packaging | installer, release workflow, Dockerfile, composite action and caller workspace | `just action-test`, `just docker-run` |
| Build inputs or recipes | CI versions, lint configuration, module files and generated paths | `just verify` and inspect ignored outputs |

## Harness impact

These are starting points for reviewing changes. The Justfile owns local commands. CI additionally runs platform-specific checks.
