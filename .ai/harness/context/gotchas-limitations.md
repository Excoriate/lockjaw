# Cases worth reproducing

- The default scan of `examples/hosted` exits 0 with findings. Policy grades severity separately from the visible list. Compare `examples/README.md` and `internal/policy/decision.go`.
- `examples/incomplete` exits 4 even with high severity findings. Unreadable evidence takes precedence. See `verification/outcome_test.go`.
- An unchanged list of findings can hide lost coverage after a cancelled read. Compare discovery counts to the reserved rows in `internal/scan/scan_test.go`.
- A full version in a lock for a different root cannot satisfy the caller. Compare `examples/pinned` with `examples/terraform`.
- A passing model check covers the finite outcome model. HTTP pagination still needs provider tests. See `verification/correspondence.md`.

## Harness impact

The startup guide pairs clean, gating and incomplete scans. Lesson LL-001 points to the boundary between visible findings and coverage.
