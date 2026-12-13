package rules_test

import (
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/policy"
	"github.com/Excoriate/lockjaw/internal/rules"
)

func TestCLIAndImageKeepSeparateDecisions(t *testing.T) {
	for tag, grade := range map[string]string{"": "HIGH", ":latest": "HIGH", ":1.7": "MEDIUM"} {
		t.Run(grade+tag, func(t *testing.T) {
			body := "jobs:\n- job: plan\n  container: registry.example:5000/runner" + tag + "\n  steps:\n  - bash: terraform plan"
			f := snapshot(t, "app", map[string]string{"ci.yml": body})
			cli := result(t, f, nil, "CORE-004", "HIGH")[0]
			img := result(t, f, nil, "IMG-001", grade)[0]
			_, gaps, _ := rules.Assess(f, nil)
			if len(gaps) != 0 || cli.Subject != "plan/." || cli.Line != 5 || img.Line != 3 || img.Subject != "registry.example:5000/runner" ||
				cli.Exposure["job_image"] != img.Subject || cli.Exposure["image_site"] != "ci.yml:3" || cli.Exposure["tool"] != "terraform" {
				t.Fatalf("wrong job pairing: cli %+v image %+v gaps %+v", cli, img, gaps)
			}
			p := policy.Policy{Options: model.Options{FailOn: "high"}}
			p.Apply(&img, nil)
			p.Baseline = map[string]string{img.Fingerprint: img.Severity}
			if !p.Apply(&cli, nil) || cli.Fingerprint == img.Fingerprint {
				t.Fatal("image-only baseline hid an unverified CLI")
			}
			p.Baseline = map[string]string{cli.Fingerprint: cli.Severity}
			if p.Apply(&img, nil) != (grade == "HIGH") {
				t.Fatal("CLI-only baseline changed the independent image decision")
			}
		})
	}
}

func TestCLIImageBindingScope(t *testing.T) {
	for _, tc := range []struct {
		name, body, tool, image, site string
	}{
		{"resource", "resources:\n  containers:\n  - container: build\n    image: acme/runner:1.6\ncontainer: build\nsteps:\n- bash: terraform plan", "terraform", "acme/runner", "ci.yml:4"},
		{"service", "services: {db: acme/runner}\nsteps:\n- bash: terraform plan", "terraform", "", ""},
		{"adjacent job", "jobs:\n- job: build\n  container: acme/runner\n  steps: []\n- job: plan\n  steps:\n  - bash: terraform plan", "terraform", "", ""},
		{"unknown", "container: $(IMAGE)\nsteps:\n- bash: terraform plan", "terraform", "", ""},
		{"product", "container: hashicorp/vault\nsteps:\n- bash: terraform plan", "terraform", "", ""},
		{"different tool", "container: acme/runner\nsteps:\n- bash: tofu plan", "opentofu", "", ""},
		{"local template", "container: acme/runner\nsteps:\n- template: plan.yml", "terraform", "acme/runner", "ci.yml:1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"ci.yml": tc.body}
			if tc.name == "local template" {
				files["plan.yml"] = "steps:\n- bash: terraform plan"
			}
			f := snapshot(t, "app", files)
			cli := result(t, f, nil, "CORE-004", "HIGH")[0]
			if cli.Exposure["job_image"] != tc.image || cli.Exposure["image_site"] != tc.site || cli.Exposure["tool"] != tc.tool {
				t.Fatalf("wrong job source %+v", cli)
			}
		})
	}
}

func TestIndependentCLIPinAndImages(t *testing.T) {
	const prefix = "container: acme/runner:1.7\nsteps:\n"
	for _, files := range []map[string]string{
		{"ci.yml": prefix + "- bash: terraform plan", ".terraform-version": "1.7.5"},
		{"ci.yml": prefix + "- task: TerraformInstaller@1\n  inputs: {terraformVersion: 1.7.5}\n- bash: terraform plan"},
		{"Dockerfile": "FROM hashicorp/terraform:1.7"},
	} {
		f := snapshot(t, "app", files)
		result(t, f, nil, "CORE-004")
		result(t, f, nil, "IMG-001", "MEDIUM")
	}
	f := snapshot(t, "app", map[string]string{"ci.yml": "container: acme/runner@sha256:" + strings.Repeat("a", 64) + "\nsteps:\n- bash: terraform plan"})
	result(t, f, nil, "CORE-004")
	result(t, f, nil, "IMG-001")
}

func TestCLIImageBindingAcrossStages(t *testing.T) {
	f := snapshot(t, "app", map[string]string{"ci.yml": `stages:
- stage: first
  jobs:
  - job: plan
    container: acme/first
    steps:
    - bash: terraform plan
- stage: second
  jobs:
  - job: plan
    container: acme/second
    steps:
    - bash: terraform plan`})
	cli := result(t, f, nil, "CORE-004", "HIGH")[0]
	result(t, f, nil, "IMG-001", "HIGH", "HIGH")
	x := cli.Exposure
	if x["job_image"] != "" || x["image_site"] != "" ||
		!strings.Contains(x["observations"], "job_image=acme/first") || !strings.Contains(x["observations"], "job_image=acme/second") {
		t.Fatalf("ambiguous CLI attributed to one image: %+v", cli)
	}
}

func TestExternalTemplateKeepsItsOwnToolEvidence(t *testing.T) {
	f := snapshot(t, "app", map[string]string{"ci.yml": `resources:
  repositories:
  - repository: shared
    name: infra/tools
    ref: refs/tags/v2
container: acme/runner:1.6
steps:
- template: plan.yml@shared`})
	template := snapshot(t, "tools", map[string]string{"plan.yml": "steps:\n- bash: terraform plan"})
	idx := rules.Index{f.Refs[0]: {Caller: f.Repo, Facts: &template}}
	result(t, f, idx, "CORE-004")
	result(t, f, idx, "IMG-001", "MEDIUM")
	row := result(t, f, idx, "TMPL-006", "MEDIUM")[0]
	if row.Exposure["job_image"] != "" || row.Exposure["image_site"] != "" ||
		row.Exposure["tool"] != "terraform" || row.Exposure["consumed"] != "acme/infra/tools/plan.yml@refs/tags/v2:2" {
		t.Fatalf("template execution misattributed: %+v", row)
	}
}
