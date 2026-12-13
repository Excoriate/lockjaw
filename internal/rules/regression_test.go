package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/rules"
)

func TestAzureExpansion(t *testing.T) {
	parameter := "parameters:\n- name: deploy\n  type: boolean\n  default: true\n"
	guard := "${{ if eq(parameters.deploy, true) }}"
	for kind, body := range map[string]string{
		"step":  "steps:\n- " + guard + ":\n  - bash: terraform init -upgrade",
		"job":   "jobs:\n- " + guard + ":\n  - job: Deploy\n    steps:\n    - bash: terraform init -upgrade",
		"stage": "stages:\n- " + guard + ":\n  - stage: release\n    jobs:\n    - job: Deploy\n      steps:\n      - bash: terraform init -upgrade",
	} {
		t.Run(kind, func(t *testing.T) {
			for _, value := range []string{"true", "false", "$(unknown)"} {
				f := snapshot(t, "ci", map[string]string{"ci.yml": strings.Replace(parameter, "true", value, 1) + body})
				_, gaps, _ := rules.Assess(f, nil)
				if (len(gaps) > 0) != (value == "$(unknown)") {
					t.Fatalf("value %s gave gaps %+v", value, gaps)
				}
				if value == "false" {
					result(t, f, nil, "PROV-006")
				} else {
					result(t, f, nil, "PROV-006", "HIGH")
				}
			}
		})
	}
	f := snapshot(t, "ci", map[string]string{"ci.yml": `jobs:
- deployment: app
  strategy:
    runOnce:
      preDeploy:
        steps:
        - task: TerraformInstaller@1
          inputs: {terraformVersion: 1.7.1}
        - bash: terraform init -upgrade
      deploy:
        steps:
        - bash: terraform plan`})
	result(t, f, nil, "PROV-006", "HIGH")
	unpinned := result(t, f, nil, "CORE-004", "HIGH")
	if unpinned[0].Exposure["job"] != "app/deploy" {
		t.Fatal("installer crossed lifecycle hooks")
	}
}

func TestVariableTemplatesAndCheckout(t *testing.T) {
	files := map[string]string{"ci.yml": "variables:\n- template: vars.yml\nsteps:\n- bash: terraform init", ".terraform-version": "1.7.1"}
	f := snapshot(t, "ci", files)
	_, gaps, _ := rules.Assess(f, nil)
	if len(gaps) == 0 || gaps[0].Kind != "reference" {
		t.Fatal("missing variable template must leave a gap")
	}
	files["vars.yml"] = "variables:\n  TF_CLI_ARGS_init: -upgrade"
	f = snapshot(t, "ci", files)
	result(t, f, nil, "PROV-006", "HIGH")
	files["vars.yml"] = "variables:\n- template: vars.yml"
	f = snapshot(t, "ci", files)
	_, gaps, _ = rules.Assess(f, nil)
	if len(gaps) == 0 {
		t.Fatal("variable cycle ignored")
	}
	f = snapshot(t, "ci", map[string]string{"ci.yml": "steps:\n- checkout: git://sample/infra@refs/heads/main"})
	if len(f.Refs) != 1 || f.Refs[0].Project != "sample" || f.Refs[0].Name != "infra" || f.Refs[0].Raw != "refs/heads/main" {
		t.Fatal(f.Refs)
	}
	result(t, f, nil, "TMPL-001", "MEDIUM")
}

func TestDockerSources(t *testing.T) {
	for _, body := range []string{
		"ARG IMAGE=hashicorp/terraform:latest\nFROM ${IMAGE}",
		"ARG TAG=latest\nFROM hashicorp/terraform:$TAG",
		"FROM scratch\nCOPY --from=hashicorp/terraform:latest /bin/terraform /bin/terraform",
		"FROM scratch\n# ignored \\\nCOPY --from=hashicorp/terraform:latest /bin/terraform /bin/terraform",
	} {
		result(t, snapshot(t, "build", map[string]string{"Dockerfile": body}), nil, "IMG-001", "HIGH")
	}
	for _, body := range []string{
		"FROM scratch\nRUN echo start && \\\n docker pull hashicorp/vault",
		"FROM scratch\nRUN docker run --pull always --rm hashicorp/vault",
	} {
		result(t, snapshot(t, "build", map[string]string{"Dockerfile": body}), nil, "IMG-004", "HIGH")
	}
	f := snapshot(t, "build", map[string]string{"Dockerfile": "FROM hashicorp/terraform@sha256:" + strings.Repeat("a", 64) + " AS tf\nFROM scratch\nCOPY --from=tf /a /b\nCOPY --from=0 /c /d"})
	result(t, f, nil, "IMG-001")
	_, gaps, _ := rules.Assess(snapshot(t, "build", map[string]string{"Dockerfile": "ARG IMAGE\nFROM $IMAGE"}), nil)
	if len(gaps) == 0 {
		t.Fatal("unresolved Docker build argument appeared clean")
	}
}

func TestWorkflowArguments(t *testing.T) {
	run := func(env, script string, want ...string) {
		t.Helper()
		f := snapshot(t, "ci", map[string]string{".terraform-version": "1.7.1", ".github/workflows/test.yml": "on: push\n" + env + "jobs:\n  check:\n    steps:\n    - run: |\n        " + strings.ReplaceAll(script, "\n", "\n        ")})
		result(t, f, nil, "PROV-006", want...)
	}
	for _, arg := range []string{"'-upgrade'", "--upgrade=true", "-upgrade=true", "-upgrade=false -upgrade=true"} {
		run("", "terraform init "+arg, "HIGH")
	}
	run("", "terraform init -upgrade -upgrade=false")
	env := "env:\n  TF_CLI_ARGS_init: -upgrade\n"
	run(env, "TF_CLI_ARGS_init=-lockfile=readonly terraform init\nterraform init", "HIGH")
	run(env, "TF_CLI_ARGS_init=-lockfile=readonly true\nterraform init", "HIGH")
	run(env, "TF_CLI_ARGS_init=-lockfile=readonly\nterraform init")
	for _, img := range []string{`"$IMAGE"`, "${{ env.IMAGE }}"} {
		f := snapshot(t, "ci", map[string]string{".github/workflows/test.yml": "on: push\nenv: {IMAGE: 'hashicorp/terraform:latest'}\njobs:\n  check:\n    steps:\n    - run: docker run --rm " + img + " init"})
		result(t, f, nil, "IMG-001", "HIGH")
	}
	f := snapshot(t, "ci", map[string]string{"run.sh": `terraform login "app.terraform.io"`})
	result(t, f, nil, "HCP-001", "INFO")
}

func TestWorkflowKeepsIndependentDispatch(t *testing.T) {
	for _, direct := range []bool{false, true} {
		dispatch := ""
		if direct {
			dispatch = "  workflow_dispatch:\n    inputs:\n      args: {type: string, default: '-upgrade'}\n"
		}
		f := snapshot(t, "ci", map[string]string{
			".terraform-version":      "1.7.1",
			".github/workflows/a.yml": "on: push\njobs:\n  caller:\n    uses: ./.github/workflows/z.yml\n    with: {args: '-lockfile=readonly'}",
			".github/workflows/z.yml": "on:\n  workflow_call:\n    inputs:\n      args: {type: string, default: '-lockfile=readonly'}\n" + dispatch + "jobs:\n  check:\n    steps:\n    - run: terraform init ${{ inputs.args }}",
		})
		if direct {
			result(t, f, nil, "PROV-006", "HIGH")
		} else {
			result(t, f, nil, "PROV-006")
		}
	}
}

func TestPrecommitNeedsSelectedBinary(t *testing.T) {
	files := map[string]string{".terraform-version": "1.7.1", ".pre-commit-config.yml": "repos:\n- hooks:\n  - id: terraform_validate", "ci.yml": "steps:\n- script: pre-commit run --all-files\n- script: terraform init"}
	f := snapshot(t, "ci", files)
	result(t, f, nil, "CORE-006", "MEDIUM")
	result(t, f, nil, "CORE-004")
	files["ci.yml"] = "steps:\n- task: TerraformInstaller@1\n  inputs: {terraformVersion: 1.7.1}\n- script: pre-commit run --all-files"
	result(t, snapshot(t, "ci", files), nil, "CORE-006")
}

func TestChildProviderNameAndLocalCycle(t *testing.T) {
	root := `terraform {
 backend "local" {}
}
module "child" { source = "./kid" }`
	for _, name := range []string{"rng", "random"} {
		for _, v := range []string{"", "2.1.0", "3.1.0"} {
			files := map[string]string{
				"main.tf": root,
				"kid/main.tf": fmt.Sprintf(`terraform {
 required_providers {
  %[1]s = {source = "hashicorp/random", version = ">= 3"}
 }
}
resource "random_id" "sample" { provider = %[1]s }`, name),
			}
			if v != "" {
				files[".terraform.lock.hcl"] = fmt.Sprintf(`provider "registry.terraform.io/hashicorp/random" { version = "%s" }`, v)
			}
			want := "HIGH"
			if v == "3.1.0" {
				want = "MEDIUM"
			}
			result(t, snapshot(t, "tf", files), nil, "PROV-005", want)
		}
	}
	for _, source := range []string{"./", "../kid", "..", "./missing", ""} {
		body := ""
		if source != "" {
			body = fmt.Sprintf(`module "back" { source = "%s" }`, source)
		}
		f := snapshot(t, "tf", map[string]string{"main.tf": root + "\nmodule \"second\" {source=\"./kid\"}", "kid/main.tf": body})
		_, gaps, _ := rules.Assess(f, nil)
		if (len(gaps) > 0) != (source != "") {
			t.Errorf("local source %s gaps %+v", source, gaps)
		}
	}
}

func TestConsumedFilesKeepEvidence(t *testing.T) {
	commit := strings.Repeat("a", 40)
	workflow := ".github/workflows/run.yml"
	for _, tc := range []struct {
		name, rootPath, caller string
		files                  map[string]string
		gap                    bool
	}{
		{"service", workflow, "jobs:\n  build:\n    uses: acme/hub/" + workflow + "@" + commit, map[string]string{workflow: "on: workflow_call\njobs:\n  build:\n    services:\n      secrets:\n        image: hashicorp/vault:latest"}, false},
		{"alias", workflow, "jobs:\n  build:\n    steps:\n    - uses: acme/hub@" + commit, map[string]string{"action.yaml": "runs:\n  using: composite\n  steps:\n  - &task {run: echo ok}\n  - *task"}, true},
		{"child", "main.tf", `module "dep" { source = "github.com/acme/hub?ref=` + commit + `" }`, map[string]string{"main.tf": `module "nested" { source = "./child" }`, "child/main.tf": "", "child/bad.tf": "invalid {"}, true},
		{"unrelated", "main.tf", `module "dep" { source = "github.com/acme/hub?ref=` + commit + `" }`, map[string]string{"main.tf": `module "nested" { source = "./child" }`, "child/main.tf": "", "other/bad.tf": "invalid {"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := snapshot(t, "caller", map[string]string{tc.rootPath: tc.caller})
			hub := snapshot(t, "hub", tc.files)
			idx := rules.Index{f.Refs[0]: {Caller: f.Repo, Facts: &hub}}
			_, gaps, _ := rules.Assess(f, idx)
			if (len(gaps) > 0) != tc.gap {
				t.Errorf("unexpected gaps %+v", gaps)
			}
			if tc.name == "service" {
				result(t, f, idx, "IMG-004", "HIGH")
			}
		})
	}
}

func TestConsumedContainerBoundOnce(t *testing.T) {
	const workflow = ".github/workflows/run.yml"
	sha := strings.Repeat("a", 40)
	f := snapshot(t, "caller", map[string]string{workflow: "jobs:\n  call:\n    uses: acme/hub/" + workflow + "@" + sha + "\n    with:\n      image: hashicorp/terraform@sha256:" + strings.Repeat("b", 64)})
	for _, container := range []string{"container: ${{ inputs.image }}", "container:\n      image: ${{ inputs.image }}"} {
		hub := snapshot(t, "hub", map[string]string{workflow: "on:\n  workflow_call:\n    inputs:\n      image: {type: string, required: true}\njobs:\n  build:\n    " + container + "\n    services:\n      vault:\n        image: hashicorp/vault:latest\n    steps:\n    - run: terraform init"})
		idx := rules.Index{f.Refs[0]: {Caller: f.Repo, Facts: &hub}}
		_, gaps, _ := rules.Assess(f, idx)
		if len(gaps) > 0 {
			t.Errorf("%s unexpectedly unresolved %+v", container, gaps)
		}
		result(t, f, idx, "IMG-001")
		result(t, f, idx, "IMG-004", "HIGH")
		result(t, f, idx, "TMPL-006")
	}
}

func TestAzureJobNamesCannotChangeTemplateScope(t *testing.T) {
	for _, name := range []string{"default", "Deploy"} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{
				"azure-pipelines.yml": "jobs:\n- job: " + name + "\n  variables:\n  - template: vars.yml\n  steps:\n  - bash: terraform init\n",
				".terraform-version":  "1.7.1",
			}
			_, gaps, _ := rules.Assess(snapshot(t, "ci", files), nil)
			if len(gaps) == 0 || gaps[0].Kind != "reference" {
				t.Fatal("missing job variables must leave a gap")
			}
			files["vars.yml"] = "variables:\n  TF_CLI_ARGS_init: -upgrade"
			result(t, snapshot(t, "ci", files), nil, "PROV-006", "HIGH")
		})
	}
}
