package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/rules"
)

func TestAzureResourceConsumption(t *testing.T) {
	target := snapshot(t, "infra", map[string]string{"main.tf": config, "noop.yml": "steps:\n- bash: echo hello"})
	for _, tc := range []struct {
		name, ref, steps, grade string
		requests                int
	}{
		{"unused", "refs/heads/main", "- bash: echo hello", "MEDIUM", 0},
		{"unused tag", "refs/tags/v1", "- checkout: self", "LOW", 0},
		{"checkout", "refs/heads/main", "- checkout: source", "HIGH", 1},
		{"checkout short version", "v1.2.0", "- checkout: source", "HIGH", 1},
		{"unused short version", "v1.2.0", "- checkout: self", "MEDIUM", 0},
		{"checkout tag", "refs/tags/v1", "- checkout: source", "MEDIUM", 1},
		{"template", "refs/heads/main", "- template: noop.yml@source", "MEDIUM", 1},
		{"checkout and template", "refs/heads/main", "- template: noop.yml@source\n- checkout: source", "HIGH", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf("resources:\n  repositories:\n  - repository: source\n    name: infra\n    ref: %s\nsteps:\n%s", tc.ref, tc.steps)
			f := snapshot(t, "caller", map[string]string{"ci.yml": body})
			idx := rules.Index{}
			for _, r := range f.Refs {
				idx[r] = rules.Resolution{Caller: f.Repo, Facts: &target}
			}
			check(t, f, idx, []string{"ci.yml TMPL-001 acme/infra/infra@" + tc.ref + " " + tc.grade}, 0)
			if len(f.Refs) != tc.requests {
				t.Errorf("want %d consumed refs, got %+v", tc.requests, f.Refs)
			}
		})
	}
	for _, alias := range []string{"unknown", "self", "none"} {
		f := snapshot(t, "caller", map[string]string{"ci.yml": "steps:\n- checkout: " + alias})
		_, gaps, _ := rules.Assess(f, nil)
		if (len(gaps) > 0) != (alias == "unknown") {
			t.Errorf("checkout %s gaps %+v", alias, gaps)
		}
	}
}

func TestAzureContainerResource(t *testing.T) {
	for _, tc := range []struct {
		name, image, job, command, rule, grade string
		pinned, gap                            bool
	}{
		{"runs", "example/runner:1.0", "builder", "terraform plan", "IMG-001", "MEDIUM", false, false},
		{"runs variable", "example/runner:1.0", "$(SELECTED)", "terraform plan", "IMG-001", "MEDIUM", false, false},
		{"non Terraform", "example/runner:1.0", "builder", "echo hello", "IMG-002", "LOW", false, false},
		{"digest", "example/runner@sha256:" + strings.Repeat("a", 64), "builder", "terraform plan", "", "", true, false},
		{"floating", "example/runner:latest", "builder", "terraform plan", "IMG-001", "HIGH", false, false},
		{"unknown", "$(MISSING)", "builder", "terraform plan", "", "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf("resources:\n  containers:\n  - container: builder\n    image: %s\nvariables:\n  SELECTED: builder\njobs:\n- job: build\n  container: %s\n  steps:\n  - bash: %s", tc.image, tc.job, tc.command)
			f := snapshot(t, "caller", map[string]string{"ci.yml": body})
			_, gaps, _ := rules.Assess(f, nil)
			if (len(gaps) > 0) != tc.gap {
				t.Errorf("gaps %+v", gaps)
			}
			for _, rule := range []string{"IMG-001", "IMG-002"} {
				if rule == tc.rule {
					got := result(t, f, nil, rule, tc.grade)[0]
					if got.Subject != "example/runner" || got.Line != 4 {
						t.Errorf("wrong image or location %+v", got)
					}
				} else {
					result(t, f, nil, rule)
				}
			}
			if tc.pinned || tc.command == "echo hello" {
				result(t, f, nil, "CORE-004")
			} else {
				source := result(t, f, nil, "CORE-004", "HIGH")[0]
				if source.Exposure["install"] != "job container without a verified tool pin" {
					t.Fatalf("misidentified container source: %+v", source)
				}
			}
		})
	}
}

func TestOnlyJobBoundInitReachesLooseModule(t *testing.T) {
	for _, bound := range []bool{false, true} {
		files := map[string]string{"modules/example/main.tf": strings.Replace(config, "  backend \"local\" {}", "", 1), "docs.yml": "variables: {example: modules/example}", "ci.yml": "steps:\n- bash: terraform init"}
		if bound {
			files["ci.yml"] += "\n  workingDirectory: modules/example"
		}
		f := snapshot(t, "caller", files)
		if bound {
			result(t, f, nil, "PROV-007", "HIGH")
		} else {
			result(t, f, nil, "PROV-007")
			result(t, f, nil, "PROV-010", "INFO")
		}
	}
}

func TestAzureContainerJobTemplate(t *testing.T) {
	f := snapshot(t, "caller", map[string]string{
		"ci.yml": `resources:
  containers:
  - container: builder
    image: example/runner:1.0
  - container: other
    image: example/other:1.0
jobs:
- template: jobs.yml
- job: display
  container: builder
  steps:
  - bash: echo hello`,
		"jobs.yml": "jobs:\n- job: deploy\n  container: builder\n  steps:\n  - bash: terraform apply",
	})
	if got := result(t, f, nil, "IMG-001", "MEDIUM")[0]; got.Subject != "example/runner" || got.Path != "ci.yml" {
		t.Errorf("wrong job image %+v", got)
	}
	if got := result(t, f, nil, "IMG-002", "LOW")[0]; got.Subject != "example/other" {
		t.Errorf("unused resource became a job image %+v", got)
	}
}
