package rules_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/extract"
	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/rules"
)

const config = `terraform {
  backend "local" {}
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}`

const lock = `provider "registry.terraform.io/hashicorp/aws" {
  version = "5.2.0"
}`

func result(t *testing.T, f extract.Facts, idx rules.Index, rule string, want ...string) []model.Finding {
	t.Helper()
	findings, _, _ := rules.Assess(f, idx)
	var got []string
	var selected []model.Finding
	for _, v := range findings {
		if v.Rule == "LJ-"+rule {
			selected = append(selected, v)
			got = append(got, v.Severity)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%s wanted %v, got %v\nall %+v", rule, want, got, findings)
	}
	return selected
}

func TestLocalRootHintsStayWithTheirConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name         string
		nested, root bool
	}{
		{"envs/prod.tfvars", false, true},
		{"envs/prod/eu/prod.tfvars", false, true},
		{"config/envs/prod/prod.tfvars", false, true},
		{"configs/prod.tfvars", false, true},
		{"variables/prod.tfvars", false, true},
		{"environment/prod.tfvars", false, true},
		{"envs/docs/prod.tfvars", false, false},
		{"config/examples/prod.tfvars", false, false},
		{"docs/envs/prod.tfvars", false, false},
		{"envs/.terraform/providers/demo.tfvars", false, false},
		{"envs/dev.tfvars.json", true, false},
		{"examples/prod.tfvars", false, false},
		{"terraform.tfstate.backup", false, true},
		{"terraform.tfstate.backup.txt", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.NewReplacer(`backend "local" {}`, "", "~> 5.0", ">= 5.0").Replace(config)
			files := map[string][]byte{"main.tf": []byte(body)}
			if tc.nested {
				files["envs/main.tf"] = []byte("locals { env = \"dev\" }")
			}
			s := model.Snapshot{Files: files}
			s.RootHints.Note(tc.name)
			f := extract.Extract(s)
			findings, gaps, _ := rules.Assess(f, nil)
			if len(gaps) != 0 || f.Dirs["."].RootHint != tc.root {
				t.Fatalf("root=%v, gaps=%v", f.Dirs["."].RootHint, gaps)
			}
			if tc.nested && !f.Dirs["envs"].RootHint {
				t.Error("lost nested root")
			}
			rule, severity := "LJ-PROV-010", "LOW"
			if tc.root {
				rule, severity = "LJ-PROV-001", "HIGH"
			}
			i := slices.IndexFunc(findings, func(f model.Finding) bool { return f.Rule == rule })
			if i < 0 || findings[i].Path != "main.tf" || findings[i].Line != 5 || findings[i].Severity != severity ||
				strings.Contains(findings[i].Exposure["root_basis"], "filename") != tc.root {
				t.Fatalf("want %s %s at main.tf, got %+v", rule, severity, findings)
			}
		})
	}
}

func TestPerAddressAndPerInvocation(t *testing.T) {
	files := map[string]string{"root/main.tf": config, "root/.terraform.lock.hcl": lock, "ci.yml": `jobs:
- job: stable
  steps:
  - task: TerraformInstaller@1
    inputs: {terraformVersion: 1.2.3}
  - script: terraform init -lockfile=readonly
    workingDirectory: root
- job: floating
  steps:
  - bash: |
      cd root
      terraform init
      terraform plan
  - task: TerraformInstaller@1
    inputs: {terraformVersion: 1.2.3}`}
	f := snapshot(t, "roots", files)
	result(t, f, nil, "PROV-001", "LOW")
	result(t, f, nil, "PROV-007")
	result(t, f, nil, "CORE-004", "HIGH")
	result(t, f, nil, "CORE-007", "MEDIUM")
	for _, content := range []string{strings.ReplaceAll(lock, "aws", "random"), strings.ReplaceAll(lock, "5.2.0", "4.1.0"), ""} {
		files["root/.terraform.lock.hcl"] = content
		f = snapshot(t, "roots", files)
		result(t, f, nil, "PROV-001", "HIGH")
		sites := result(t, f, nil, "PROV-007", "HIGH", "HIGH")
		if sites[0].Exposure["readonly"] != "true" || sites[1].Exposure["readonly"] != "false" || !strings.Contains(sites[1].Exposure["observations"], "command=plan") {
			t.Errorf("cross-site evidence %+v", sites)
		}
	}
}

func TestRootScopeAndConstraints(t *testing.T) {
	for _, tc := range []struct{ version, namespace, dir, want string }{
		{"~> 5.2.0", "hashicorp", "root", "MEDIUM"},
		{">=4, <6", "company", "root", "LOW"},
		{"!= 2", "company", "root", "HIGH"},
		{"not valid", "hashicorp", "root", "HIGH"},
		{">=4", "hashicorp", "examples/e", "LOW"},
	} {
		body := strings.NewReplacer("~> 5.0", tc.version, "hashicorp", tc.namespace).Replace(config)
		f := snapshot(t, "root", map[string]string{tc.dir + "/main.tf": body})
		result(t, f, nil, "PROV-001", tc.want)
	}
	for _, n := range []int{1, 3, 7} {
		files := map[string]string{}
		for i := range n {
			files[fmt.Sprintf("deploy-%d/main.tf", i)] = config
		}
		findings, gaps, _ := rules.Assess(snapshot(t, "root", files), nil)
		if len(gaps) != 0 || len(findings) != 3*n {
			t.Errorf("%d input paths gave %d findings, gaps %+v", n, len(findings), gaps)
		}
	}
}

func TestStagingAndPathBinding(t *testing.T) {
	for _, stage := range []string{
		"- script: cp *.tf dest/",
		"- bash: rsync -r *.tf dest/",
		"- task: CopyFiles@2",
		"- task: PublishPipelineArtifact@1\n  inputs: {patterns: '!.terraform*'}",
	} {
		f := snapshot(t, "root", map[string]string{
			"base/sub/main.tf": config, "base/sub/.terraform.lock.hcl": lock,
			"ci.yaml": "variables:\n  WORK: base\n  TF_CLI_ARGS_init: -upgrade\nsteps:\n" + stage + "\n- script: terraform -chdir=sub init\n  workingDirectory: $(WORK)\n",
		})
		result(t, f, nil, "PROV-001", "HIGH")
		result(t, f, nil, "PROV-006", "HIGH")
		result(t, f, nil, "PROV-007", "HIGH")
		_, gaps, _ := rules.Assess(f, nil)
		if len(gaps) != 1 || gaps[0].Kind != "lineage" {
			t.Errorf("stage %q gaps %+v", stage, gaps)
		}
	}
}

func TestIgnorePrecedence(t *testing.T) {
	for _, tc := range []struct {
		outer, inner, lock string
		want               []string
	}{
		{"**/.terraform*", "!.terraform.lock.hcl", "", nil},
		{"*.hcl\n!**/.terraform.lock.hcl", "", "", nil},
		{"!*.hcl\n*.hcl", "", "", []string{"HIGH"}},
		{"outer/\n!outer/r/.terraform.lock.hcl", "!.terraform.lock.hcl", "", []string{"HIGH"}},
		{"/.terraform.lock.hcl", "", "", nil},
		{"*.hcl", "!.terraform*\n/.terraform.lock.hcl", lock, []string{"MEDIUM"}},
	} {
		files := map[string]string{"outer/r/main.tf": config, ".gitignore": tc.outer, "outer/r/.gitignore": tc.inner}
		if tc.lock != "" {
			files["outer/r/.terraform.lock.hcl"] = tc.lock
		}
		f := snapshot(t, "ignores", files)
		result(t, f, nil, "PROV-003", tc.want...)
	}
}

func TestModuleScope(t *testing.T) {
	files := map[string]string{
		"root/main.tf":        config + "\nmodule \"kid\" { source = \"./kid\" }",
		"root/kid/module.tf":  `data "random_string" "value" {}`,
		"unrelated/main.tf":   `resource "azurerm_resource_group" "hidden" {}`,
		"live/terragrunt.hcl": `terraform { source = "../lib" }`,
		"lib/main.tf": `terraform {
 required_providers {
  aws = { version = "4.1.1" }
 }
}`,
	}
	f := snapshot(t, "roots", files)
	result(t, f, nil, "PROV-005", "HIGH")
	result(t, f, nil, "PROV-004", "MEDIUM")
	files["root/.terraform.lock.hcl"] = strings.ReplaceAll(lock, "aws", "random")
	files["lib/main.tf"] = strings.ReplaceAll(files["lib/main.tf"], "4.1.1", "~> 4.1")
	f = snapshot(t, "roots", files)
	result(t, f, nil, "PROV-005", "MEDIUM")
	result(t, f, nil, "PROV-004", "HIGH")
}

func TestWindowSelection(t *testing.T) {
	files := map[string]string{
		"main.tf": config, ".terraform.lock.hcl": lock,
		".tool-versions": "terraform 1.7.1\ntofu 1.8.2\nterragrunt 0.62.1",
		"modules/vpc/main.tf": `terraform {
 required_providers {
   aws = {version = "= 3.2.1"}
 }
}`,
	}
	f := snapshot(t, "release", files)
	_, _, selections := rules.Assess(f, nil)
	if len(selections) != 5 {
		t.Fatalf("pinned selections %+v", selections)
	}
	for _, s := range selections {
		if s.Version == "" || s.Publisher == "" || s.Path == "" || s.Line < 1 {
			t.Fatalf("bad exact selection %+v", s)
		}
	}
	delete(files, ".terraform.lock.hcl")
	_, _, unlocked := rules.Assess(snapshot(t, "release", files), nil)
	for _, s := range unlocked {
		if s.Source == "registry.terraform.io/hashicorp/aws" && s.Version == "" && s.Constraint == "~> 5.0" {
			return
		}
	}
	t.Fatal("loose unlocked provider omitted")
}
