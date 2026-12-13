package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/rules"
)

// All 64 combinations distinguish same-job evidence from unrelated strings.
// The oracle only knows the intended controls. It does not call the parser,
// classifier, lock predicate or any grading implementation.
func TestProtectionScopeLaw(t *testing.T) {
	for state := range 64 {
		lockMatches := state&1 != 0
		staged := state&2 != 0
		installed := state&4 != 0
		readonly := state&8 != 0
		unrelated := state&16 != 0
		deferred := state&32 != 0
		files := map[string]string{"root/main.tf": config}
		files["root/.terraform.lock.hcl"] = lock
		if !lockMatches {
			files["root/.terraform.lock.hcl"] = strings.ReplaceAll(lock, "aws", "random")
		}
		installer := "  - task: TerraformInstaller@1\n    inputs: {terraformVersion: 1.7.2}\n"
		ci := "jobs:\n- job: deploy\n  steps:\n"
		if installed {
			ci += installer
		}
		if staged {
			ci += "  - template: stage.yml\n"
			files["stage.yml"] = "steps:\n- task: CopyFiles@2\n"
		}
		ci += "  - script: terraform -chdir=root init"
		if readonly {
			ci += " -lockfile=readonly"
		}
		ci += "\n"
		if deferred {
			ci += installer
		}
		if unrelated {
			ci += "- job: unrelated\n  steps:\n" + installer + "  - script: terraform -chdir=other init -lockfile=readonly\n"
		}
		files["ci.yml"] = ci
		findings, gaps, _ := rules.Assess(snapshot(t, "law", files), nil)
		var directory, lineage bool
		for _, gap := range gaps {
			switch gap.Kind {
			case "directory":
				directory = strings.Contains(gap.Reason, "other")
			case "lineage":
				lineage = true
			default:
				t.Fatalf("state %06b unexpected gap %+v", state, gap)
			}
		}
		if lineage != staged || directory != unrelated {
			t.Fatalf("state %06b gaps %+v", state, gaps)
		}
		grades := map[string]string{}
		for _, row := range findings {
			if row.Rule == "LJ-PROV-001" && row.Exposure["readonly"] != fmt.Sprint(readonly) {
				t.Fatalf("state %06b readonly leaked %+v", state, row.Exposure)
			}
			grades[row.Rule] = row.Severity
		}
		covered := lockMatches && !staged
		if (grades["LJ-PROV-001"] == "LOW") != covered ||
			(grades["LJ-PROV-007"] == "HIGH") == covered ||
			(grades["LJ-CORE-004"] == "HIGH") == installed ||
			(grades["LJ-CORE-007"] == "LOW") != installed {
			t.Fatalf("state %06b grades %v", state, grades)
		}
	}
}

func TestRuntimeDirectoryResolutionAndSilence(t *testing.T) {
	f := snapshot(t, "ci", map[string]string{
		"infra/east/main.tf": config,
		".github/workflows/test.yml": `defaults:
  run: {working-directory: infra}
jobs:
  check:
    steps:
    - run: |
        echo terraform init -upgrade
        cd east
        terraform plan
    - run: terraform -chdir=east validate`,
	})
	result(t, f, nil, "PROV-006")
	v := result(t, f, nil, "PROV-007", "HIGH")
	if v[0].Subject != "check/infra/east" || !strings.Contains(v[0].Exposure["observations"], "validate") {
		t.Fatalf("wrong runtime path %+v", v)
	}
}

func TestVersionSelectionCannotBeBorrowed(t *testing.T) {
	f := snapshot(t, "workflow", map[string]string{
		"main.tf":                      config,
		"unrelated/.terraform-version": "1.0.0",
		"ci.yml": `steps:
- task: TerraformInstaller@1
  condition: false
  inputs: {terraformVersion: 1.6.1}
- bash: terraform init
- task: TerraformInstaller@1
  inputs: {terraformVersion: "$(unknown)"}`,
	})
	result(t, f, nil, "CORE-004", "HIGH")
	result(t, f, nil, "CORE-007", "MEDIUM")
	result(t, f, nil, "CORE-001", "MEDIUM")
	_, gaps, _ := rules.Assess(f, nil)
	if len(gaps) != 1 || gaps[0].Kind != "expression" {
		t.Fatalf("missing dynamic gap %+v", gaps)
	}
}

func TestTransitiveModuleGapAndCredentialRemoval(t *testing.T) {
	caller := snapshot(t, "caller", map[string]string{"main.tf": `module "dep" { source = "git::https://placeholder@github.com/acme/net?ref=main&extra=placeholder" }`})
	target := snapshot(t, "target", map[string]string{"main.tf": `module "layer" { source = "./inner" }`, "inner/main.tf": `module "next" { source = "git::https://github.com/acme/log?ref=v5" }`})
	idx := rules.Index{caller.Refs[0]: {Caller: caller.Repo, Facts: &target}}
	findings, gaps, _ := rules.Assess(caller, idx)
	if len(gaps) != 1 || gaps[0].Path != "main.tf" || strings.Contains(fmt.Sprint(findings, gaps), "placeholder") {
		t.Fatalf("transitive evidence %+v %+v", findings, gaps)
	}
}
