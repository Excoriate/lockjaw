# How a scan becomes a report

| Change | Sources and reusable patterns |
| --- | --- |
| Read or classify a file | `internal/scan/read.go` selects input. The parsers in `internal/extract/hcl.go` and `internal/extract/yaml.go` record locations in the types from `internal/extract/facts.go`. |
| Bind one invocation | `internal/rules/automation.go` and `internal/rules/terraform.go` use the facts and index passed to `Assess`. The catalog owns rule names. The report package supplies short labels. |
| Keep reports reproducible | `internal/rules/evaluate.go` orders gaps and groups witnesses. `internal/model/report.go` defines comparison. `internal/scan/scan.go` joins work across targets. |
| Check a failed read | `internal/scan/scan_test.go` separates failed analysis from failed reads. `internal/source/ado_test.go` and `internal/source/github_test.go` exercise provider edges locally. |
| Check what a person sees | `internal/tui/tui_test.go` covers the model. `tests/acceptance.py` drives the compiled program through streams and a terminal. |
| Format changes | `.golangci.yml` selects gofmt, goimports and import restrictions. The Justfile checks formatting and a read-only build. |

## Harness impact

The rule-change skill pairs an input change with its effect on findings and coverage. Publication-window data enters separately through `internal/registry`.
