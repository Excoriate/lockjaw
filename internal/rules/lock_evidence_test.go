package rules_test

import (
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/rules"
)

func TestStagedLockEvidence(t *testing.T) {
	for _, external := range []bool{false, true} {
		for _, staged := range []bool{false, true} {
			ci := "steps:\n"
			if staged {
				ci += "- task: CopyFiles@2\n"
			}
			cmd := "- bash: terraform init -upgrade\n"
			idx := rules.Index{}
			id := "PROV-007"
			if external {
				ci = "resources:\n  repositories:\n  - repository: t\n    name: infra/tools\n" + ci + "- template: init.yml@t\n"
				id = "TMPL-002"
			} else {
				ci += cmd
			}
			f := snapshot(t, "app", map[string]string{"ci.yml": ci, "main.tf": config + "\nresource \"random_id\" \"suffix\" {}\n", ".terraform.lock.hcl": lock + "\n" + strings.ReplaceAll(lock, "aws", "random")})
			if external {
				target := snapshot(t, "tools", map[string]string{"init.yml": "steps:\n" + cmd})
				idx[f.Refs[0]] = rules.Resolution{Caller: f.Repo, Facts: &target}
			}
			_, gaps, _ := rules.Assess(f, idx)
			if !staged {
				if len(gaps) != 0 {
					t.Errorf("unexpected gaps %+v", gaps)
				}
				result(t, f, idx, id)
				for rule, severity := range map[string]string{"PROV-001": "LOW", "PROV-005": "MEDIUM"} {
					x := result(t, f, idx, rule, severity)[0].Exposure
					if x["assumed"] != "" || x["lock"] != "matching provider" {
						t.Errorf("known lock reported as uncertain: %+v", x)
					}
				}
				continue
			}
			if len(gaps) != 1 || gaps[0].Kind != "lineage" || gaps[0].Path != "ci.yml" {
				t.Fatalf("missing staging gap %+v", gaps)
			}
			for _, rule := range []string{"PROV-001", "PROV-005", id} {
				row := result(t, f, idx, rule, "HIGH")[0]
				if row.Exposure["assumed"] != "true" || row.Exposure["lock"] != "undetermined after staging" {
					t.Errorf("staged lock presented as known: %+v", row)
				}
			}
			if row := result(t, f, idx, "PROV-006", "HIGH")[0]; row.Exposure["assumed"] != "" {
				t.Errorf("actual upgrade mislabeled as assumed: %+v", row)
			}
		}
	}
}

func TestTemplateConsumerEvidence(t *testing.T) {
	const src = `parameters:
- name: version
  default: '1.8.4'
steps:
- task: TerraformInstaller@1
  inputs: {terraformVersion: '${{ parameters.version }}'}
- script: terraform init`
	caller := snapshot(t, "caller", map[string]string{"ci.yml": "resources:\n  repositories:\n  - repository: t\n    name: infra/tools\nsteps:\n- template: init.yml@t\n"})
	template := snapshot(t, "tools", map[string]string{"init.yml": src})
	idx := rules.Index{caller.Refs[0]: {Caller: caller.Repo, Facts: &template}}
	rows, gaps, _ := rules.Assess(template, idx)
	if len(gaps) != 0 {
		t.Fatalf("known consumer gave gaps %+v, findings %+v", gaps, rows)
	}
	row := result(t, template, idx, "PROV-009", "MEDIUM")[0]
	if row.Path != "init.yml" || row.Line != 7 || row.Exposure["readonly"] != "false" || !strings.Contains(row.Evidence, caller.Repo.Label()) {
		t.Errorf("missing consumer evidence %+v", row)
	}
	other := template
	other.Commit = "different"
	result(t, other, idx, "PROV-009")
	if _, gaps, _ := rules.Assess(other, idx); len(gaps) != 1 || gaps[0].Kind != "template" {
		t.Errorf("consumer at another revision concealed a gap: %+v", gaps)
	}
	for _, files := range []map[string]string{
		{"init.yml": src, "ci.yml": "steps:\n- template: init.yml\n"},
		{"init.yml": src, "main.tf": config},
	} {
		f := snapshot(t, "local", files)
		result(t, f, nil, "PROV-009")
		if _, gaps, _ := rules.Assess(f, nil); len(gaps) != 0 {
			t.Errorf("local binding gave gaps %+v", gaps)
		}
	}
}

func TestMissingVersionOnlyMarksItsExecutionChain(t *testing.T) {
	const pipeline = `resources:
  repositories:
  - repository: t
    name: infra/tools
jobs:
- job: blocked
  steps:
  - template: install.yml@t
- job: supplied
  steps:
  - template: install.yml@t
    parameters: {terraformVersion: '1.8.4'}`
	const installer = `parameters:
- name: terraformVersion
  type: string
steps:
- task: TerraformInstaller@1
  inputs: {terraformVersion: '${{ parameters.terraformVersion }}'}
- template: init.yml`
	for _, tc := range []struct {
		name, argument string
		missing        bool
	}{
		{"omitted", "", true},
		{"explicit", "\n    parameters: {terraformVersion: '1.7.5'}", false},
		{"dynamic", "\n    parameters: {terraformVersion: '$(VERSION)'}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Replace(pipeline, "- template: install.yml@t", "- template: install.yml@t"+tc.argument, 1)
			caller := snapshot(t, "app", map[string]string{"main.tf": config, "ci.yml": body})
			target := snapshot(t, "tools", map[string]string{"install.yml": installer, "init.yml": "steps:\n- bash: terraform init\n"})
			idx := rules.Index{}
			for _, r := range caller.Refs {
				idx[r] = rules.Resolution{Caller: caller.Repo, Facts: &target}
			}
			if tc.missing {
				row := result(t, caller, idx, "CORE-009", "MEDIUM")[0]
				if row.Path != "ci.yml" || row.Line != 8 {
					t.Errorf("wrong missing input site %+v", row)
				}
			} else {
				result(t, caller, idx, "CORE-009")
			}
			for _, f := range result(t, caller, idx, "TMPL-002", "HIGH", "HIGH") {
				want := tc.missing && f.Exposure["job"] == "blocked"
				if (f.Exposure["contingent"] == "true") != want || (f.Exposure["missing_input"] == "terraformVersion") != want {
					t.Errorf("wrong call chain %+v", f)
				}
			}
			if f := result(t, caller, idx, "PROV-001", "HIGH")[0]; f.Exposure["contingent"] != "" {
				t.Errorf("declaration leaked invocation state %+v", f)
			}
		})
	}
}

func TestMergedInvocationsKeepTheBoundWitness(t *testing.T) {
	const pipeline = `resources:
  repositories:
  - repository: t
    name: infra/tools
    ref: refs/tags/v3
steps:
- template: install.yml@t
- template: install.yml@t
  parameters: {terraformVersion: '1.8.4'}`
	caller := snapshot(t, "app", map[string]string{"ci.yml": pipeline, "main.tf": config})
	target := snapshot(t, "tools", map[string]string{
		"install.yml":    "parameters:\n- name: terraformVersion\n  type: string\nsteps:\n- template: tasks/init.yml\n",
		"tasks/init.yml": "steps:\n- bash: terraform init\n",
	})
	idx := rules.Index{}
	for _, r := range caller.Refs {
		idx[r] = rules.Resolution{Caller: caller.Repo, Facts: &target}
	}
	f := result(t, caller, idx, "TMPL-002", "HIGH")[0]
	x := f.Exposure
	if f.Line != 8 || x["contingent"] != "" || x["missing_input"] != "" || strings.Count(x["observations"], "contingent=true") != 1 || !strings.Contains(x["observations"], "missing_input=terraformVersion") {
		t.Errorf("a blocked call overshadowed a bound invocation: %+v", f)
	}
	if x["commit"] != target.Commit || x["ref"] != "refs/tags/v3" || x["consumed"] != "acme/infra/tools/tasks/init.yml@refs/tags/v3:2" || f.Subject != "acme/infra/tools/install.yml@refs/tags/v3 default/." {
		t.Errorf("lost declared identity or actual source: %+v", f)
	}
}

func TestMergedModuleWitnessesKeepRefs(t *testing.T) {
	f := snapshot(t, "app", map[string]string{"main.tf": `module "one" { source = "git::https://github.com/acme/vpc?ref=main" }
module "two" { source = "git::https://github.com/acme/vpc?ref=feature/v2" }`})
	row := result(t, f, nil, "MOD-001", "HIGH")[0]
	if observations := row.Exposure["observations"]; !strings.Contains(observations, "ref=main") || !strings.Contains(observations, "ref=feature/v2") {
		t.Fatalf("lost contributing refs %+v", row)
	}
}

func TestRequiredInputsNeverBecomeLiteralDirectoryOrFlags(t *testing.T) {
	const params = "parameters:\n- name: option\n  type: string\nsteps:\n"
	for kind, body := range map[string]string{
		"directory":  "- script: terraform init -lockfile=readonly\n  workingDirectory: ${{ parameters.option }}",
		"expression": "- script: terraform init -lockfile=readonly ${{ parameters.option }}",
	} {
		f := snapshot(t, "shared", map[string]string{"job.yml": params + body})
		_, gaps, _ := rules.Assess(f, nil)
		if len(gaps) != 1 || gaps[0].Kind != kind || gaps[0].Line != 5 {
			t.Errorf("%s input lost: %+v", kind, gaps)
		}
		row := result(t, f, nil, "CORE-004", "HIGH")[0]
		if strings.ContainsRune(row.Subject+row.Exposure["directory"], 0) {
			t.Errorf("internal marker in report %+v", row)
		}
	}
}

func TestMergedInvocationsKeepTheObservedLockState(t *testing.T) {
	const pipeline = `resources:
  repositories:
  - repository: t
    name: infra/tools
steps:
- template: init.yml@t
  condition: true
  parameters: {stage: true}
- template: init.yml@t
  parameters: {stage: false}`
	const template = `parameters:
- name: stage
  type: boolean
steps:
- ${{ if eq(parameters.stage, true) }}:
  - task: CopyFiles@2
- bash: terraform init`
	caller := snapshot(t, "app", map[string]string{"ci.yml": pipeline, "main.tf": config})
	target := snapshot(t, "tools", map[string]string{"init.yml": template})
	idx := rules.Index{}
	for _, r := range caller.Refs {
		idx[r] = rules.Resolution{Caller: caller.Repo, Facts: &target}
	}
	row := result(t, caller, idx, "TMPL-002", "HIGH")[0]
	if row.Line != 9 || row.Exposure["assumed"] != "" || row.Exposure["lock"] != "none" || strings.Count(row.Exposure["observations"], "assumed=true") != 1 {
		t.Errorf("observed exposure hidden by uncertain staging: %+v", row)
	}
}
