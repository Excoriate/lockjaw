package rules_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/rules"
)

func TestHostedConfiguration(t *testing.T) {
	for _, tc := range []struct{ name, block, certainty string }{
		{"default", "cloud {}", "explicit"},
		{"organization", `cloud { organization = "demo" }`, "explicit"},
		{"hostname", `cloud { hostname = "app.terraform.io" }`, "explicit"},
		{"legacy", `backend "remote" {}`, "explicit"},
		{"legacy hosted", `backend "remote" { hostname = "app.terraform.io" }`, "explicit"},
		{"dynamic", `cloud { hostname = var.host }`, "possible"},
		{"custom", `cloud { hostname = "enterprise.example.org" }`, ""},
		{"lookalike", `backend "remote" { hostname = "app.terraform.io.example.org" }`, ""},
		{"unrelated", `backend "s3" {}`, ""},
		{"comment", `# backend "remote" {}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := snapshot(t, "tf", map[string]string{"main.tf": "terraform {\n  " + tc.block + "\n}"})
			if tc.certainty == "" {
				result(t, f, nil, "HCP-001")
				return
			}
			findings := result(t, f, nil, "HCP-001", "INFO")
			row := findings[0]
			if row.Line != 2 || row.Exposure["certainty"] != tc.certainty || row.Exposure["scope"] != "configuration only" || strings.Contains(row.Evidence, "demo") {
				t.Errorf("incorrect configuration evidence %+v", row)
			}
			_, gaps, _ := rules.Assess(f, nil)
			if (tc.name == "dynamic") != (len(gaps) > 0) {
				t.Errorf("unexpected gaps %+v", gaps)
			}
		})
	}
}

func TestHostedMarkersAreNameOnly(t *testing.T) {
	for _, tc := range []struct{ file, source, marker, certainty string }{
		{".github/workflows/test.yml", "env:\n  TF_TOKEN_app_terraform_io: placeholder-omit\njobs: {}", "TF_TOKEN_app_terraform_io", "explicit"},
		{".github/workflows/test.yml", "env:\n  TF_API_TOKEN: ${{ secrets.TF_TOKEN_app_terraform_io }}\njobs: {}", "TF_TOKEN_app_terraform_io", "explicit"},
		{"azure-pipelines.yml", "variables:\n- name: TF_TOKEN_app_terraform_io\n  value: placeholder-omit\nsteps:\n- bash: terraform init", "TF_TOKEN_app_terraform_io", "explicit"},
		{"ci.yml", "variables:\n  TF_CLOUD_ORGANIZATION: placeholder-omit\nsteps: []", "TF_CLOUD_ORGANIZATION", "possible"},
		{"ci.yml", "steps:\n- bash: |\n    export TF_TOKEN_app_terraform_io=placeholder-omit\n    terraform init", "TF_TOKEN_app_terraform_io", "explicit"},
		{"test.sh", "export TF_TOKEN_app_terraform_io=placeholder-omit\nterraform init", "TF_TOKEN_app_terraform_io", "explicit"},
		{"test.sh", "curl -H 'Authorization: placeholder-omit' https://app.terraform.io/api/v2/organizations", "app.terraform.io API", "explicit"},
		{".github/workflows/test.yml", "jobs:\n  tf:\n    steps:\n    - uses: hashicorp/setup-terraform@v3\n      with:\n        cli_config_credentials_token: placeholder-omit", "CLI_CONFIG_CREDENTIALS_TOKEN", "possible"},
		{".github/workflows/test.yml", "jobs:\n  tf:\n    steps:\n    - uses: hashicorp/tfc-workflows-github/actions/create-run@v1", "hashicorp/tfc-workflows-*", "possible"},
	} {
		t.Run(tc.file+"/"+tc.marker, func(t *testing.T) {
			f := snapshot(t, "ci", map[string]string{tc.file: tc.source})
			v := result(t, f, nil, "HCP-001", "INFO")[0]
			if v.Subject != tc.marker || v.Exposure["certainty"] != tc.certainty {
				t.Errorf("unexpected marker %+v", v)
			}
			findings, gaps, versions := rules.Assess(f, nil)
			data, err := json.Marshal([]any{f, findings, gaps, versions})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "placeholder-omit") {
				t.Error("configuration value survived extraction")
			}
		})
	}
}

func TestHostedExclusions(t *testing.T) {
	f := snapshot(t, "ci", map[string]string{
		".github/workflows/check.yml": `env:
  TF_CLOUD_HOSTNAME: enterprise.example.org
  TF_CLOUD_ORGANIZATION: demo
jobs:
  test:
    steps:
    # - uses: hashicorp/tfc-workflows-github/actions/create-run@v1
    - uses: hashicorp/setup-terraform@v3
      with:
        cli_config_credentials_hostname: enterprise.example.org
        cli_config_credentials_token: ${{ secrets.DEMO }}
    - run: |
        # export TF_TOKEN_app_terraform_io=ignored
        echo 'https://app.terraform.io'
        terraform init`,
		"ci.yml": `variables:
- name: TFE_HOSTNAME
  value: enterprise.example.org
- name: TFE_TOKEN
  value: $(DEMO)
steps:
- script: terraform init`,
		"run.sh": "# TF_TOKEN_app_terraform_io=test\ncurl https://app.terraform.io.example.org\nterraform login enterprise.example.org\n",
	})
	result(t, f, nil, "HCP-001")
}

func TestActionPinningIsIndependentOfHostedEvidence(t *testing.T) {
	for _, tc := range []struct {
		ref  string
		want []string
	}{
		{"@main", []string{"HIGH"}}, {"", []string{"HIGH"}}, {"@v2.0.0", []string{"MEDIUM"}}, {"@" + strings.Repeat("b", 40), nil},
	} {
		f := snapshot(t, "ci", map[string]string{".github/workflows/plan.yml": "jobs:\n  plan:\n    steps:\n    - uses: hashicorp/tfc-workflows-github/actions/create-run" + tc.ref})
		result(t, f, nil, "HCP-001", "INFO")
		result(t, f, nil, "TMPL-007", tc.want...)
		result(t, f, nil, "TMPL-003")
		vault := snapshot(t, "ci", map[string]string{".github/workflows/vault.yml": "jobs:\n  plan:\n    steps:\n    - uses: hashicorp/vault-action" + tc.ref})
		result(t, vault, nil, "TMPL-007", tc.want...)
		result(t, vault, nil, "HCP-001")
	}
	f := snapshot(t, "ci", map[string]string{
		".github/workflows/plan.yml": "jobs:\n  plan:\n    steps:\n    - uses: hashicorp/setup-terraform@v3\n    - uses: mirror/hashicorp/vault-action@main",
		"azure-pipelines.yml":        "steps:\n- task: TerraformInstaller@1\n  inputs: {terraformVersion: latest}\n- bash: terraform init -upgrade",
	})
	result(t, f, nil, "TMPL-007")
	result(t, f, nil, "TMPL-003", "MEDIUM")
	result(t, f, nil, "TMPL-004", "HIGH")
	result(t, f, nil, "CORE-001", "HIGH")
	result(t, f, nil, "PROV-006", "HIGH")
	result(t, f, nil, "HCP-001")
}

func TestProductImageSurfaces(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("b", 64)
	for path, format := range map[string]string{
		"Dockerfile":                      "FROM %s",
		"compose.yaml":                    "services:\n  test:\n    image: %s",
		".github/workflows/plan.yml":      "jobs:\n  plan:\n    container: %s\n    steps: []",
		".github/workflows/services.yml":  "jobs:\n  plan:\n    services:\n      db:\n        image: %s",
		".github/workflows/container.yml": "jobs:\n  plan:\n    steps:\n    - uses: docker://%s",
		"azure-pipelines.yml":             "jobs:\n- job: plan\n  container: %s\n  steps: []",
		"ado.yml":                         "jobs:\n- job: plan\n  services:\n    state: %s",
		"ci.yml":                          "steps:\n- bash: docker run --rm %s",
		"test.sh":                         "docker image pull %s",
		"flags.sh":                        "docker run --name demo --platform linux/arm64 --rm %s",
		"ado-pull.yml":                    "steps:\n- task: Docker@2\n  inputs:\n    command: pull\n    arguments: %s",
		"run.ps1":                         "podman run %s",
	} {
		t.Run(path, func(t *testing.T) {
			for img, level := range map[string]string{
				"hashicorp/vault": "HIGH", "docker.io/hashicorp/consul:latest": "HIGH",
				"hashicorp/nomad:1.9.4": "MEDIUM", "hashicorp/packer:1.2.3": "MEDIUM",
				"ghcr.io/hashicorp/boundary:0.18": "MEDIUM", "hashicorp/vault-k8s:1.2.3": "MEDIUM",
				"hashicorp/vault:latest" + digest: "", "hashicorp/consul" + digest: "",
				"vendor/vault:latest": "", "mirror.example.org/hashicorp/nomad:1.2": "",
			} {
				f := snapshot(t, "images", map[string]string{path: fmt.Sprintf(format, img)})
				if level == "" {
					result(t, f, nil, "IMG-004")
					continue
				}
				result(t, f, nil, "IMG-004", level)
				result(t, f, nil, "HCP-001")
				result(t, f, nil, "IMG-001")
				result(t, f, nil, "IMG-002")
				result(t, f, nil, "IMG-003")
			}
		})
	}
	f := snapshot(t, "images", map[string]string{"Dockerfile": "# FROM hashicorp/vault:latest\nFROM hashicorp/terraform:1.6.1", "run.sh": "# docker pull hashicorp/vault\necho 'docker pull hashicorp/nomad'\ndocker run alpine echo hashicorp/vault"})
	result(t, f, nil, "IMG-001", "MEDIUM")
	result(t, f, nil, "IMG-004")
}
