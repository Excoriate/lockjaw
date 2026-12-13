package extract

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

func TestConstraintClasses(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"  ", "MISSING"}, {"1.2.3", "EXACT"}, {"= 1.2.3", "EXACT"}, {"!= 1, != 2", "EXCLUSION_ONLY"},
		{"~> 1.2.3", "PATCH_FLOAT"}, {"~> 1.2", "MINOR_FLOAT"}, {"~> 1", "MINOR_FLOAT"},
		{">=1.0, <2", "RANGE_CAPPED"}, {">=1,~>1.2", "RANGE_CAPPED"}, {"<=1", "RANGE_CAPPED"},
		{"> 1, != 2", "UNBOUNDED"}, {"!= 2, >=1", "UNBOUNDED"}, {"broken <2", "INVALID"}, {"~>", "INVALID"},
	} {
		if got := Classify(tc.raw); got != tc.want {
			t.Errorf("%q = %s, want %s", tc.raw, got, tc.want)
		}
	}
}

func TestHCLDoesNotEvaluateExpressions(t *testing.T) {
	f := Extract(model.Snapshot{Files: map[string][]byte{"main.tf": []byte(`terraform {
 required_providers {
  aws = { source = "hashicorp/aws", version = var.constraint, configuration_aliases = [aws.other] }
  random = "3.1.0"
 }
}
module "child" { source = "${var.module}" }
`)}})
	d := f.Dirs["."]
	if len(f.Gaps) != 2 || len(d.Providers) != 2 || len(f.Refs) != 0 || d.Providers[0].Source != "registry.terraform.io/hashicorp/aws" || d.Providers[1].Constraint != "3.1.0" {
		t.Fatalf("facts = %#v", f)
	}
}

func TestReferenceSelection(t *testing.T) {
	s := model.Snapshot{Repo: model.Repo{Platform: "ado", ID: "1", Org: "tools", Project: "ops"}, Commit: "base", Files: map[string][]byte{
		"main.tf": []byte(`module "core" { source = "git::https://github.com/acme/vpc.git//src?ref=v2.0.0" }`),
		"ci.yml": []byte(`resources:
  repositories:
  - repository: tpl
    name: infra/template
    ref: refs/tags/v3
steps:
- template: /steps/deploy.yml@tpl
  parameters:
    terraformVersion: '1.2.3'`),
		"dynamic.yml": []byte(`steps:
- uses: acme/promote@${{ inputs.version }}`),
	}}
	f := Extract(s)
	if len(f.Refs) != 2 || len(f.Gaps) != 1 {
		t.Fatalf("refs=%#v gaps=%#v", f.Refs, f.Gaps)
	}
	a, b := f.Refs[0], f.Refs[1]
	if a.From != s.Repo.Key() || a.Commit != "base" || a.Org != "tools" || a.Project != "infra" || a.Name != "template" || a.File != "steps/deploy.yml" || a.Raw != "refs/tags/v3" || b.Kind != "module" || b.Org != "acme" || b.Name != "vpc" || b.File != "src" || b.Raw != "v2.0.0" {
		t.Errorf("wrong revision requests %#v", f.Refs)
	}
	if !reflect.DeepEqual(f, Extract(s)) {
		t.Error("extraction depends on map iteration")
	}
}

func TestSelectorsAndMalformedInputs(t *testing.T) {
	for _, file := range []string{"Dockerfile.test", "foo/extra.Dockerfile", "nested/Makefile", "justfile", "scripts/test.ps1", "a/terragrunt.hcl", ".github/workflows/test.yaml", "main.tf", "main.tf.json", ".mise.toml", ".renovaterc.json5"} {
		if !Input(file) {
			t.Errorf("missing selector for %s", file)
		}
	}
	for _, file := range []string{"README.md", "terraform.tfstate", "terraform.tfvars", "auth.json", ".env", "main.tf.bak"} {
		if Input(file) {
			t.Errorf("unexpected selector for %s", file)
		}
	}
	for _, tc := range []struct{ file, source string }{
		{"main.tf", "terraform {"}, {"app.yaml", "map: ["}, {"app.yaml", "k: 1\nk: 2"}, {"ci.yml", "test: &a [*a]"},
		{"bad.tf", string([]byte{0xff})}, {"mise.toml", "[tools"}, {"renovate.json", "{"}, {"Dockerfile", "FROM"},
		{"a.yml", strings.Repeat("[", 150) + strings.Repeat("]", 150)},
	} {
		if len(Extract(model.Snapshot{Files: map[string][]byte{tc.file: []byte(tc.source)}}).Gaps) == 0 {
			t.Errorf("no gap for %s", tc.file)
		}
	}
}

func FuzzInput(f *testing.F) {
	f.Add("terraform {}\n")
	f.Add("jobs:\n  stage:\n    steps:\n    - run: terraform init")
	f.Add("~> 1.2.3")
	f.Add("steps: &a [*a]")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 32768 {
			t.Skip()
		}
		Classify(s)
		for _, p := range []string{"ci.yaml", "main.tf", ".terraform.lock.hcl", "Dockerfile", "test.sh", "mise.toml", "renovate.json"} {
			Extract(model.Snapshot{Files: map[string][]byte{p: []byte(s)}})
		}
	})
}
