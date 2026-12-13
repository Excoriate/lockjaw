package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/rules"
)

func TestTemplatesUseTheConsumedCommit(t *testing.T) {
	caller := snapshot(t, "caller", map[string]string{
		"main.tf": config,
		"ci.yml": `resources:
  repositories:
  - repository: reviewed
    name: infra/template
    ref: refs/tags/v2
  - repository: old
    name: infra/template
    ref: refs/heads/v1
jobs:
- job: reviewed
  steps:
  - template: init.yml@reviewed
    parameters: {terraformVersion: 1.4.0}
- job: old
  steps:
  - template: init.yml@old`,
	})
	reviewed := snapshot(t, "template", map[string]string{"init.yml": `parameters:
- name: terraformVersion
  type: string
steps:
- task: TerraformInstaller@1
  inputs:
    terraformVersion: ${{ parameters.terraformVersion }}
- bash: terraform init -lockfile=readonly`})
	old := snapshot(t, "template", map[string]string{"init.yml": "steps:\n- script: terraform init\n- script: terraform plan\n"})
	old.Commit = "old"
	idx := rules.Index{}
	for _, r := range caller.Refs {
		target := &reviewed
		if r.Raw == "refs/heads/v1" {
			target = &old
		}
		idx[r] = rules.Resolution{Caller: caller.Repo, Facts: target}
	}
	result(t, caller, idx, "CORE-009")
	result(t, caller, idx, "CORE-001")
	result(t, caller, idx, "TMPL-001", "HIGH", "MEDIUM")
	result(t, caller, idx, "TMPL-002", "HIGH", "HIGH")
	unpinned := result(t, caller, idx, "TMPL-006", "MEDIUM")
	if unpinned[0].Exposure["job"] != "old" || !strings.Contains(unpinned[0].Exposure["observations"], "plan") {
		t.Errorf("wrong target %+v", unpinned)
	}
	result(t, old, idx, "PROV-009", "MEDIUM")
	result(t, reviewed, idx, "PROV-009")
	result(t, reviewed, idx, "CORE-001", "LOW")
	for _, r := range caller.Refs {
		if r.Raw == "refs/heads/v1" {
			idx[r] = rules.Resolution{Caller: caller.Repo, Reason: "denied"}
		}
	}
	_, gaps, _ := rules.Assess(caller, idx)
	if len(gaps) != 1 || gaps[0].Reason != "denied" {
		t.Errorf("missing blocked join %+v", gaps)
	}
	result(t, caller, idx, "TMPL-001", "MEDIUM", "MEDIUM")
	result(t, caller, idx, "TMPL-006")
}

func TestTemplateTransitiveCoverage(t *testing.T) {
	for _, count := range []int{2, 5, 6} {
		start := snapshot(t, "root", map[string]string{".github/workflows/build.yml": "jobs:\n  build:\n    uses: acme/next/.github/workflows/run.yml@main\n"})
		idx := rules.Index{}
		source := &start
		for i := range count {
			body := "jobs:\n  apply:\n    uses: acme/next/.github/workflows/run.yml@main"
			if i == count-1 {
				body = "jobs:\n  apply:\n    steps:\n    - run: terraform init"
			}
			f := snapshot(t, fmt.Sprint(i), map[string]string{".github/workflows/run.yml": body})
			idx[source.Refs[0]] = rules.Resolution{Caller: source.Repo, Facts: &f}
			source = &f
		}
		_, gaps, _ := rules.Assess(start, idx)
		if (len(gaps) > 0) != (count > 5) {
			t.Errorf("depth %d gaps %+v", count, gaps)
		}
	}
	for _, s := range []string{"steps:\n- template: missing.yml", "steps:\n- template: cycle.yml", "steps:\n- bash: terraform -chdir=$(UNKNOWN) init"} {
		f := snapshot(t, "cycle", map[string]string{"cycle.yml": s})
		_, gaps, _ := rules.Assess(f, nil)
		if len(gaps) == 0 || gaps[0].Path != "cycle.yml" {
			t.Errorf("missing named gap %+v", gaps)
		}
	}
}

func TestActionReferenceKinds(t *testing.T) {
	for _, tc := range []struct {
		ref  string
		want []string
	}{
		{"main", []string{"HIGH"}}, {"", []string{"HIGH"}}, {"v3", []string{"MEDIUM"}}, {strings.Repeat("a", 40), nil},
	} {
		for _, action := range []string{"hashicorp/setup-terraform", "opentofu/setup-opentofu", "gruntwork-io/terragrunt-action", "terraform-linters/setup-tflint"} {
			f := snapshot(t, "workflow", map[string]string{".github/workflows/run.yml": fmt.Sprintf("jobs:\n  deploy:\n    steps:\n    - uses: %s@%s\n      with: {terraform_version: 1.6.1}", action, tc.ref)})
			result(t, f, nil, "TMPL-003", tc.want...)
			result(t, f, nil, "TMPL-004")
		}
	}
}

func TestDownloadMustBeComparedBeforeUse(t *testing.T) {
	url := "https://releases.hashicorp.com/terraform/1.5.0/terraform.zip"
	fetch := "curl -fsSL " + url + " -o archive.zip\n"
	check := "echo '" + strings.Repeat("a", 64) + "  archive.zip' | sha256sum -c -\n"
	for _, tc := range []struct {
		script string
		want   []string
	}{
		{fetch + check + "terraform init", nil},
		{check + fetch, []string{"MEDIUM"}},
		{fetch + "terraform init\n" + check, []string{"MEDIUM"}},
		{fetch + "unzip archive.zip\n" + check, []string{"MEDIUM"}},
		{fetch + strings.ReplaceAll(check, "archive.zip", "different.zip"), []string{"MEDIUM"}},
		{fetch + "gpg --verify SHA256SUMS.sig SHA256SUMS", []string{"MEDIUM"}},
		{fetch + "curl " + url + ".sha256 | sha256sum -c -", []string{"MEDIUM"}},
	} {
		f := snapshot(t, "checksums", map[string]string{"download.sh": tc.script})
		result(t, f, nil, "CORE-005", tc.want...)
	}
}

func TestVersionAndCommandSurfaces(t *testing.T) {
	for path, body := range map[string]string{
		".terraform-version": "1.0", ".opentofu-version": "latest", ".terragrunt-version": "main",
		".tool-versions": "node 20\nterraform latest", "mise.toml": "[tools]\nterraform = 'latest'",
	} {
		result(t, snapshot(t, "versions", map[string]string{path: body}), nil, "CORE-003", "HIGH")
	}
	for _, p := range []string{"Makefile", "justfile", "bootstrap.sh", "run.ps1"} {
		f := snapshot(t, "local", map[string]string{p: "terraform init -upgrade"})
		result(t, f, nil, "PROV-006", "MEDIUM")
	}
	f := snapshot(t, "ci", map[string]string{"pipelines/plan.yml": "steps:\n- task: TerraformTaskV4@4\n  inputs:\n    command: init\n    commandOptions: -upgrade"})
	result(t, f, nil, "PROV-006", "HIGH")
}

func TestPrecommitRequiresWorkflowAndAppliesPerJob(t *testing.T) {
	files := map[string]string{
		"infra/main.tf":           config,
		".pre-commit-config.yaml": "repos:\n- repo: local\n  hooks:\n  - id: terraform_validate\n",
		"ci.yml": `jobs:
- job: pinned
  steps:
  - task: TerraformInstaller@1
    inputs: {terraformVersion: 1.5.0}
  - bash: pre-commit run --all-files
- job: floating
  steps:
  - bash: pre-commit run --all-files`,
	}
	f := snapshot(t, "hooks", files)
	result(t, f, nil, "CORE-006", "MEDIUM")
	result(t, f, nil, "PROV-008", "HIGH", "HIGH")
	delete(files, ".pre-commit-config.yaml")
	f = snapshot(t, "hooks", files)
	result(t, f, nil, "CORE-006")
	result(t, f, nil, "PROV-008")
}

func TestImagesAndBots(t *testing.T) {
	stages := snapshot(t, "stages", map[string]string{"Dockerfile": "FROM alpine:3.20 AS base\nFROM base\nRUN terraform validate\nFROM scratch"})
	result(t, stages, nil, "IMG-001", "MEDIUM")
	pinned := snapshot(t, "image", map[string]string{"ci.yml": "jobs:\n- job: preview\n  container: ghcr.io/acme/runner@sha256:" + strings.Repeat("a", 64) + "\n  steps:\n  - bash: terraform plan"})
	result(t, pinned, nil, "CORE-004")
	f := snapshot(t, "images", map[string]string{
		"main.tf":                     config,
		".github/workflows/ci.yml":    "jobs:\n  build:\n    container: ubuntu:24.04\n    steps:\n    - run: terraform validate\n",
		"values.yaml":                 "image:\n  repository: acme/app\n  tag: latest\n",
		"prod.yaml":                   "spec:\n  containers:\n    - image: nginx\n    - image: nginx:1.27\n",
		"Dockerfile":                  "FROM alpine:3.20\nFROM hashicorp/terraform@sha256:" + strings.Repeat("a", 64),
		".github/dependabot.yml":      "updates:\n- package-ecosystem: terraform\n",
		".github/workflows/merge.yml": "jobs:\n  merge:\n    if: github.actor == 'dependabot[bot]'\n    steps:\n    - run: gh pr merge --auto",
		".github/renovate.json":       `{"automerge":true,"minimumReleaseAge":"3 days"}`,
	})
	result(t, f, nil, "IMG-001", "MEDIUM")
	result(t, f, nil, "IMG-002", "LOW")
	result(t, f, nil, "IMG-003", "LOW", "LOW")
	result(t, f, nil, "BOT-001", "MEDIUM")
}

func TestCatalogAndMetadata(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range rules.Catalog() {
		if seen[r.ID] || r.Fix == "" || r.Why == "" || r.Name == "" {
			t.Errorf("invalid rule %+v", r)
		}
		seen[r.ID] = true
	}
	if len(seen) != 43 {
		t.Errorf("catalog has %d rules", len(seen))
	}
	f := snapshot(t, "site", map[string]string{"ci.yml": "steps:\n- script: terraform init"})
	result(t, f, nil, "META-003", "INFO")
	_, g, _ := rules.Assess(f, nil)
	if len(g) > 0 {
		t.Errorf("UI assurance limit misreported %+v", g)
	}
	r := rules.Catalog()
	r[0] = model.Rule{}
	if rules.Catalog()[0].ID == "" {
		t.Fatal("catalog mutation escaped the caller")
	}
}
