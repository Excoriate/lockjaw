---
schema: verification-surface/v1
generated_at: 2026-12-13T16:19:37Z
source_fingerprint: sha256:0569bce3568a3bd5c3cf8439e0d327cf3f91ccf42ee8cac2037e8529304c78a2
status: fresh
ci_relation: drift
---
# Verification Surface

Select every row matching the changed paths. Only `discriminating` evidence can close a behavioral claim; other states expose a check or a promotion blocker, not correctness.

| Match | State | Command | Pass proves | Does not prove | CI |
|---|---|---|---|---|---|
| `**/*.go` | `declared-but-unverified` | `golangci-lint run` | the Go module satisfies declared golangci-lint rules | tests or runtime behavior | `drift` |
| `**/*.go` | `declared-but-unverified` | `go test ./...` | the Go module test suite completes | external systems or untested build tags | `drift` |
| `**/*` | `declared-but-unverified` | `client-native LSP diagnostics` | the configured language server reports no selected diagnostics | tests, build, runtime behavior, or client-independent availability | `drift` |
| `**/*` | `declared-but-unverified` | `just --justfile Justfile action-test` | the declared Just recipe action-test completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `declared-but-unverified` | `just --justfile Justfile ci` | the declared Just recipe ci completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `declared-but-unverified` | `just --justfile Justfile fmt-check` | the declared Just recipe fmt-check completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `declared-but-unverified` | `just --justfile Justfile lint` | the declared Just recipe lint completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `declared-but-unverified` | `just --justfile Justfile lint-config` | the declared Just recipe lint-config completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `declared-but-unverified` | `just --justfile Justfile test` | the declared Just recipe test completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `declared-but-unverified` | `just --justfile Justfile test-policy` | the declared Just recipe test-policy completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `declared-but-unverified` | `just --justfile Justfile verify` | the declared Just recipe verify completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
| `**/*` | `declared-but-unverified` | `just --justfile Justfile vet` | the declared Just recipe vet completed for its mapped behavior | unselected recipes, external side effects, or unasserted behavior | `drift` |
