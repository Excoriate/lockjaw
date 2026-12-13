set minimum-version := "1.55.0"
set default-list
set positional-arguments
set shell := ["bash", "-euo", "pipefail", "-c"]

# Build a standalone binary in bin/
[group("develop")]
build:
    CGO_ENABLED=0 go build -mod=readonly -trimpath -o bin/lockjaw ./cmd/lockjaw

# Build and pass arguments directly to the CLI
[group("develop")]
run *args: build
    @bin/lockjaw "$@"

# Explore a small repository offline without failing the release gate
[group("develop")]
demo: build
    @bin/lockjaw scan examples/harbor --show all --fail-on none

# Write a shareable HTML example to bin/harbor.html
[group("develop")]
html: build
    bin/lockjaw scan examples/harbor --fail-on none -f html -o bin/harbor.html --force

# Rewrite Go imports, Go formatting and this menu
[group("develop")]
fmt:
    just --fmt
    golangci-lint fmt

# Reconcile module manifests after an intentional dependency change
[group("develop")]
tidy:
    go mod tidy

# Check formatting and module integrity without editing sources
[group("check")]
fmt-check:
    just --fmt --check
    go mod verify
    go mod tidy -diff
    files=$(gofmt -l cmd internal skills verification) && test -z "$files"

[private]
lint-config:
    golangci-lint config verify

# Check the linter configuration and run the project linters
[group("check")]
lint: lint-config
    golangci-lint run ./...

# Run Go's static checks with a frozen dependency graph
[group("check")]
vet:
    go vet -mod=readonly ./...

# Run fresh tests with the race detector
[group("check")]
test:
    go test -mod=readonly -race -count=1 -shuffle=on ./...

[private]
coverage-profile:
    mkdir -p bin
    go test -mod=readonly -coverpkg=./internal/... -coverprofile=bin/coverage.out ./...

# Print coverage and write a profile in bin/
[group("check")]
coverage: coverage-profile
    go tool cover -func=bin/coverage.out

# Verify the CLI through its exit status, streams and terminal
[group("check")]
acceptance: build
    python3 -W error tests/acceptance.py bin/lockjaw

# Test all sample trees and their intended findings
[group("check")]
examples: build
    python3 -W error tests/examples.py bin/lockjaw

# Run the composite action against a separate caller workspace
[group("check")]
action-test: build
    python3 -W error tests/action.py

# Fail if any Go function is unreachable from the shipped executable
[group("check")]
deadcode:
    mkdir -p bin
    go run golang.org/x/tools/cmd/deadcode@v0.48.0 ./... > bin/deadcode.txt
    cat bin/deadcode.txt
    test ! -s bin/deadcode.txt

# Model-check the outcome laws and exercise negative controls
[group("check")]
formal:
    python3 verification/check.py

# Show stale evidence without refreshing any locks
[group("check")]
laws:
    python3 verification/fv.py status

# Check reachable Go vulnerabilities and workflow syntax
[group("check")]
security:
    go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
    go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12 .github/workflows/*.yml

# Run the Go checks used by CI
[group("check")]
ci: fmt-check vet lint test build

# Run the full local verification suite
[group("check")]
verify: ci acceptance examples action-test deadcode formal security

# Install the current checkout into GOBIN or GOPATH/bin
[group("package")]
install:
    CGO_ENABLED=0 go install -mod=readonly -trimpath ./cmd/lockjaw

# Validate distribution settings, then build local archives in a fresh dist/
[group("package")]
snapshot:
    goreleaser check
    goreleaser release --snapshot --skip=publish

[private]
linux-binary:
    mkdir -p dist/linux/$(go env GOARCH)
    CGO_ENABLED=0 GOOS=linux go build -mod=readonly -trimpath -o dist/linux/$(go env GOARCH)/lockjaw ./cmd/lockjaw

# Package the Linux CLI for the local Docker engine
[group("package")]
docker-build: linux-binary
    docker build --platform linux/$(go env GOARCH) --iidfile dist/image.id -t lockjaw:local .

# Try the container on Harbor without network access
[group("package")]
docker-run: docker-build
    docker run --pull=never --rm --network none -v "$PWD/examples/harbor:/work:ro" "$(cat dist/image.id)" scan /work --fail-on none

# Re-record the README terminal tour with Python 3.11+ and agg
[group("develop")]
record: build
    python3 tools/demo.py

# Check grading, gates and the Go laws without starting HTTP test servers
[group("check")]
test-policy:
    go test -mod=readonly -count=1 ./internal/policy ./internal/rules ./verification

# Regenerate native editor rules using an installed codebase-harness
[group("develop")]
agent-rules harness:
    python3 "$1/scripts/dedup-generate-rule-wrappers.py" generate "$PWD"
    python3 "$1/scripts/dedup-generate-rule-wrappers.py" check "$PWD"
