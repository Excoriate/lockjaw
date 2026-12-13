package scan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/policy"
)

const initTemplate = `parameters:
- name: workingDirectory
  type: string
  default: deploy
steps:
- task: TerraformInstaller@1
  inputs: {terraformVersion: '1.9.8'}
- bash: |
    terraform init
    terraform validate
  workingDirectory: ${{ parameters.workingDirectory }}
`

func templateRun(t *testing.T, body string) Run {
	t.Helper()
	s := &repositorySet{rows: []model.Candidate{candidate("templates")}}
	s.read = func(c model.Candidate, _ string) model.Snapshot {
		return model.Snapshot{Repo: c.Repo, Commit: "abc", Files: map[string][]byte{"build.yaml": []byte(body)}}
	}
	return remoteRun(t, s, "gh:team")
}

func TestStandaloneTemplateCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, prefix, command, suffix string
		exit                          int
	}{
		{"unbound", "", "init", "", 4},
		{"flag", "", "init -lockfile=readonly", "", 0},
		{"environment", "", "init", "  env: {TF_CLI_ARGS_init: -lockfile=readonly}\n", 0},
		{"comment", "", "init # -lockfile=readonly", "", 4},
		{"override", "", "init -lockfile=readonly -lockfile=update", "", 4},
		{"upgrade", "", "init -upgrade", "", 1},
		{"validation", "", "validate", "", 0},
		{"trigger", "trigger: none\n", "init", "", 4},
		{"pr", "pr: none\n", "init", "", 4},
		{"schedule", "schedules: []\n", "init", "", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.prefix + strings.Replace(initTemplate, "terraform init", "terraform "+tc.command, 1) + tc.suffix
			run := templateRun(t, body)
			run.Policy.Options.FailOn = "medium"
			r := run.Execute(t.Context())
			if r.Summary.ExitCode != tc.exit || r.Summary.CoverageComplete != (tc.exit != 4) || len(r.Coverage) != 1 || r.Coverage[0].Read != "complete" {
				t.Fatalf("summary %+v coverage %+v", r.Summary, r.Coverage)
			}
			for _, f := range r.Findings {
				if f.Rule == "LJ-PROV-009" || f.Partial {
					t.Fatalf("invented shared consumer or incomplete read: %+v", f)
				}
			}
			if tc.exit != 4 {
				return
			}
			gaps := r.Coverage[0].Gaps
			kind, clue := "template", "-lockfile=readonly"
			if tc.prefix != "" {
				kind, clue = "directory", "deploy"
			}
			if len(gaps) != 1 || gaps[0].Kind != kind || gaps[0].Path != "build.yaml" || gaps[0].Line != 9+strings.Count(tc.prefix, "\n") || !strings.Contains(gaps[0].Reason, clue) {
				t.Fatalf("missing actionable init location: %+v", gaps)
			}
			run.Policy.Options.AllowPartial = true
			if partial := run.Execute(t.Context()); partial.Summary.ExitCode != 0 || partial.Summary.CoverageComplete || len(partial.Coverage[0].Gaps) != 1 {
				t.Fatalf("partial policy lost evidence: %+v", partial)
			}
		})
	}
}

func TestBaselineCannotHideTemplateGap(t *testing.T) {
	safe := templateRun(t, strings.Replace(initTemplate, "terraform init", "terraform init -lockfile=readonly", 1))
	saved, err := json.Marshal(policy.Record(safe.Execute(t.Context())))
	if err != nil {
		t.Fatal(err)
	}
	run := templateRun(t, initTemplate)
	run.Policy.Baseline, err = policy.ParseBaseline(saved)
	if err != nil {
		t.Fatal(err)
	}
	r := run.Execute(t.Context())
	if r.Summary.ExitCode != 4 || r.Summary.CoverageComplete || r.Summary.Gating != 0 {
		t.Fatalf("unbound template silently accepted: %+v", r.Summary)
	}
}
