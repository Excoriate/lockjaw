package extract

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

func TestAzureModuleNames(t *testing.T) {
	for _, source := range []string{
		"git@ssh.dev.azure.com:v3/Acme/Project%20With%20Spaces/Network",
		"ssh://git@ssh.dev.azure.com/v3/Acme/Project%20With%20Spaces/Network",
		"https://Acme@dev.azure.com/Acme/Project%20With%20Spaces/_git/Network",
		"https://dev.azure.com/Acme/Project With Spaces/_git/Network",
		"https://identity:placeholder@dev.azure.com/Acme/Project With Spaces/_git/Network",
	} {
		body := fmt.Sprintf(`module "vpc" { source = "git::%s//modules/node?ref=v4.0.0" }`, source)
		f := Extract(model.Snapshot{Files: map[string][]byte{"main.tf": []byte(body)}})
		if len(f.Refs) != 1 || len(f.Gaps) != 0 {
			t.Fatalf("%q %+v", source, f.Gaps)
		}
		r := f.Refs[0]
		if r.Platform != "ado" || r.Org != "Acme" || r.Project != "Project With Spaces" || r.Name != "Network" || r.Raw != "v4.0.0" || r.File != "modules/node" {
			t.Errorf("unexpected ref %+v", r)
		}
		if strings.Contains(fmt.Sprintf("%+v", f.Dirs["."].Modules), "placeholder") {
			t.Error("credential field retained")
		}
	}
}

func TestHelmTemplateGap(t *testing.T) {
	f := Extract(model.Snapshot{Files: map[string][]byte{
		"charts/staging/templates/pod.yaml": []byte(`{{- if .Values.enabled }}
kind: Pod
spec:
  containers:
    - image: "{{ .Values.repository }}:{{ .Values.tag }}"
    - image: redis:latest
{{- end }}`),
		"templates/build.yml": []byte("steps:\n- task: TerraformInstaller@1\n  inputs:\n    terraformVersion: ${{ parameters.terraformVersion }}"),
	}})
	if len(f.Gaps) != 1 || f.Gaps[0].Kind != "image" || f.Gaps[0].Line != 5 || len(f.Images) != 1 || len(f.Pipelines) != 1 {
		t.Fatalf("%+v", f)
	}
}
