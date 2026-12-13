package scan

import (
	"encoding/json"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/policy"
	"github.com/Excoriate/lockjaw/internal/report"
)

func imageRun(t *testing.T, path, body string) Run {
	t.Helper()
	s := &repositorySet{rows: []model.Candidate{candidate("images")}}
	s.read = func(c model.Candidate, _ string) model.Snapshot {
		return model.Snapshot{Repo: c.Repo, Commit: "abc", Files: map[string][]byte{path: []byte(body)}}
	}
	return remoteRun(t, s, "gh:team")
}

func TestImageContext(t *testing.T) {
	const values = "image:\n  repository: acme/web\n  tag: latest\n"
	type result struct {
		rule, severity, category, title string
		exit                            int
	}
	app := result{"LJ-IMG-003", "LOW", "FLOATING_APP", "Mutable application image", 0}
	pipeline := result{"LJ-IMG-001", "HIGH", "pipeline", "Floating pipeline image", 1}
	support := result{"LJ-IMG-002", "LOW", "pipeline", "Image lacks a digest", 0}
	terraform := result{"LJ-IMG-001", "HIGH", "Terraform", "Mutable Terraform image", 1}
	for _, tc := range []struct {
		path, body string
		line       int
		result
	}{
		{"charts/values.yaml", values, 2, app},
		{"pipelines/charts/values.yaml", values, 2, app},
		{"values-prod.yaml", "parameters: {}\n" + values, 3, app},
		{"deploy/compose.yaml", "variables: {}\nservices:\n  web:\n    image: acme/web\n", 4, app},
		{"pipelines/manifests/pod.yaml", "kind: Pod\nspec:\n  containers:\n  - image: acme/web\n", 4, app},
		{"pipelines/manifests/all.yaml", "kind: Pod\nimage: acme/db:1.0\n---\nimage: acme/web", 4, app},
		{"helm/values.yml", "jobs:\n  clean:\n    enabled: true\n    image: acme/web", 4, app},
		{"helm/values-dev.yml", "jobs:\n- name: clean\n  image: acme/web", 3, app},
		{"helm/values-prod.yml", "steps: [begin, end]\non: true\nextends: common\nimage: acme/web", 4, app},
		{"helm/values.yaml", "parameters: {}\nimage: acme/web\n---\nparameters: {}\nimage: acme/db:2", 2, app},
		{"helm/overrides.yaml", "variables: {}\nimage: acme/web\n---\nvariables: {}\nimage: acme/db:2", 2, app},
		{".github/workflows/test.yml", "jobs:\n  test:\n    services:\n      web:\n        image: acme/web\n", 5, pipeline},
		{"charts/values.yml", "jobs:\n- job: test\n  container: acme/web\n  steps: []", 3, pipeline},
		{"build.yml", "services: {db: redis}\nsteps: []", 1, pipeline},
		{"variables.yml", "variables: {DB: 'redis:7'}\nservices: {db: $(DB)}\nsteps: []", 2, support},
		{"alias.yml", "resources:\n  containers:\n  - container: db\n    image: redis:7\nservices: {cache: db}\nsteps: []", 4, support},
		{"docker.yml", "steps:\n- bash: docker run acme/web", 2, pipeline},
		{"task.yml", "steps:\n- task: Docker@2\n  inputs: {command: run, repository: acme/web}", 2, pipeline},
		{"action.yml", "runs:\n  using: docker\n  image: docker://acme/web", 3, pipeline},
		{"templates/build.yml", "resources:\n  containers:\n  - container: web\n    image: acme/web:latest\n", 4, pipeline},
		{"azure-pipelines.yml", "variables: {RUNNER: 'acme/web:latest'}\nsteps: []\ncontainer: $(RUNNER)\n", 3, pipeline},
		{"ci.yml", "jobs:\n- job: test\n  container: acme/web:1.0\n  steps: []\n", 3, support},
		{"workflow.yml", "jobs:\n- job: test\n  container: hashicorp/terraform:latest\n  steps: []\n", 3, terraform},
	} {
		t.Run(tc.path, func(t *testing.T) {
			r := imageRun(t, tc.path, tc.body).Execute(t.Context())
			if !r.Summary.CoverageComplete || r.Summary.ExitCode != tc.exit || len(r.Findings) != 1 {
				t.Fatalf("summary %+v coverage %+v findings %+v", r.Summary, r.Coverage, r.Findings)
			}
			f := r.Findings[0]
			if f.Rule != tc.rule || f.Severity != tc.severity || f.Exposure["category"] != tc.category ||
				f.Path != tc.path || f.Line != tc.line || report.Title(f) != tc.title {
				t.Errorf("got %+v title %q", f, report.Title(f))
			}
		})
	}
}

func TestLocalActionDockerfileIsNotAnImage(t *testing.T) {
	run := imageRun(t, "action.yml", "runs:\n  using: docker\n  image: Dockerfile")
	if r := run.Execute(t.Context()); !r.Summary.CoverageComplete || len(r.Findings) != 0 {
		t.Fatal(r)
	}
}

func TestImageContextUnresolved(t *testing.T) {
	for _, body := range []string{
		"image: $(UNKNOWN)",
		"steps: []\ncontainer: $(UNKNOWN)",
		"services: {db: $(UNKNOWN)}\nsteps: []",
		"parameters:\n- name: db\nservices:\n  db: ${{ parameters.db }}\nsteps: []",
	} {
		r := imageRun(t, "pipelines/config.yml", body).Execute(t.Context())
		if r.Summary.CoverageComplete || r.Summary.ExitCode != 4 || len(r.Findings) != 0 || len(r.Coverage) != 1 || len(r.Coverage[0].Gaps) != 1 || r.Coverage[0].Gaps[0].Kind != "image" {
			t.Errorf("lost unresolved image for %q: %+v", body, r)
		}
	}
}

func TestImageContextBaseline(t *testing.T) {
	const path = "pipelines/config.yml"
	run := imageRun(t, path, "image: acme/web:latest")
	saved, err := json.Marshal(policy.Record(run.Execute(t.Context())))
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := policy.ParseBaseline(saved)
	if err != nil {
		t.Fatal(err)
	}
	run = imageRun(t, path, "steps: []\ncontainer: acme/web:latest")
	run.Policy.Baseline = baseline
	if r := run.Execute(t.Context()); !r.Summary.CoverageComplete || r.Summary.ExitCode != 1 || r.Summary.Gating != 1 {
		t.Fatalf("application baseline hid a pipeline image: %+v", r)
	}
}
