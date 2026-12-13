package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/report"
)

func TestPinnedDirectDependenciesSurviveCleanScan(t *testing.T) {
	pin := strings.Repeat("a", 40)
	caller := candidate("caller")
	caller.Repo.URL = "https://placeholder.invalid/org/caller"
	caller.Repo.Branch = "refs/heads/main"
	s := &repositorySet{rows: []model.Candidate{caller, candidate("tools"), candidate("base")}}
	s.read = func(c model.Candidate, ref string) model.Snapshot {
		v := model.Snapshot{Repo: c.Repo, Commit: pin, Files: map[string][]byte{}}
		switch c.Repo.Name {
		case "caller":
			v.Files[".github/workflows/test.yml"] = []byte("jobs:\n  test:\n    steps:\n    - uses: team/tools@" + pin + "\n    - uses: team/tools@" + pin + "\n")
		case "tools":
			v.Files["action.yaml"] = []byte("runs:\n  using: composite\n  steps:\n  - uses: team/base@" + pin + "\n")
		case "base":
			v.Files["action.yml"] = []byte("runs:\n  using: node24\n  main: index.js")
		}
		if c.Repo.Name != "caller" && ref != pin {
			t.Errorf("wrong revision %q", ref)
		}
		return v
	}
	run := remoteRun(t, s, "gh:team/caller")
	repo := candidate("caller").Repo
	first := model.Dependency{Repo: repo, Lock: "absent", Path: ".github/workflows/test.yml", Line: 4, Kind: "action", Platform: "gh", Source: "team/tools", File: "action.yaml", Ref: pin, Commit: pin, Status: "resolved"}
	second := first
	second.Line++
	for _, n := range []int{1, 8} {
		run.Plan.Concurrency = n
		r := run.Execute(t.Context())
		if !slices.Equal(r.Dependencies, []model.Dependency{first, second}) || r.Summary.ExitCode != 0 || len(r.Findings) != 0 || s.reads.Swap(0) != 3 {
			t.Fatalf("unexpected reads, findings or indirect dependencies: %+v", r)
		}
	}
}

func TestNoDependenciesIsDifferentFromLegacyArchive(t *testing.T) {
	s := &repositorySet{rows: []model.Candidate{candidate("a")}, read: loose}
	r := remoteRun(t, s, "gh:team").Execute(t.Context())
	if r.Dependencies == nil || len(r.Dependencies) != 0 {
		t.Fatalf("missing dependency inventory: %+v", r)
	}
	var legacy model.Report
	if err := json.Unmarshal([]byte(`{}`), &legacy); err != nil || legacy.Dependencies != nil {
		t.Fatalf("unknown inventory must remain nil, %v", err)
	}
}

func TestDirectDependenciesPreserveScopeAndOmitURLCredentials(t *testing.T) {
	const pipeline = `resources:
  repositories:
  - repository: shared
    name: Cloud Team/Templates
    ref: refs/tags/v3
steps:
- template: tasks/init.yml@shared
- template: tasks/init.yml@shared
- checkout: shared`
	const modules = `module "safe" { source = "git::https://example:placeholder@dev.azure.com/Acme/Cloud%20Team/_git/Shared//network?ref=v2&secret=placeholder#fragment" }
module "bad" { source = "git::https://github.com/acme/tool?ref=%24%28DYNAMIC%29" }`
	s := &repositorySet{rows: []model.Candidate{candidate("caller")}}
	s.read = func(c model.Candidate, _ string) model.Snapshot {
		return model.Snapshot{Repo: c.Repo, Commit: "abc", Files: map[string][]byte{"main.tf": []byte(modules), "ci.yml": []byte(pipeline)}}
	}
	r := remoteRun(t, s, "gh:team/caller").Execute(t.Context())
	if r.Summary.ExitCode != 4 || r.Summary.CoverageComplete || s.reads.Load() != 1 {
		t.Fatalf("lost offline coverage or extra reads: %+v", r)
	}
	want := []model.Dependency{
		{Repo: candidate("caller").Repo, Lock: "absent", Path: "ci.yml", Line: 3, Kind: "checkout", Platform: "ado", Source: "team/Cloud Team/Templates", Ref: "refs/tags/v3", Status: "unresolved"},
		{Repo: candidate("caller").Repo, Lock: "absent", Path: "ci.yml", Line: 3, Kind: "template", Platform: "ado", Source: "team/Cloud Team/Templates", File: "tasks/init.yml", Ref: "refs/tags/v3", Status: "unresolved"},
		{Repo: candidate("caller").Repo, Lock: "absent", Path: "main.tf", Line: 1, Kind: "module", Platform: "ado", Source: "Acme/Cloud Team/Shared", File: "network", Ref: "v2", Status: "unresolved"},
	}
	if !slices.Equal(r.Dependencies, want) {
		t.Fatalf("bad dependency data %+v", r.Dependencies)
	}
}

func TestDependencyStatusDescribesConsumedRevision(t *testing.T) {
	pin := strings.Repeat("b", 40)
	for _, tc := range []struct {
		name, status string
		exit         int
	}{
		{"unrelated-parse-gap", "resolved", 0},
		{"missing-module", "incomplete", 4},
		{"broken-module", "incomplete", 4},
		{"partial-read", "incomplete", 4},
		{"denied", "unresolved", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &repositorySet{rows: []model.Candidate{candidate("caller"), candidate("library")}}
			s.read = func(c model.Candidate, ref string) model.Snapshot {
				v := model.Snapshot{Repo: c.Repo, Commit: pin, Files: map[string][]byte{}}
				if c.Repo.Name == "caller" {
					v.Files["main.tf"] = []byte(`module "lib" { source = "git::https://github.com/team/library//src?ref=` + pin + `" }`)
					return v
				}
				if ref != pin {
					t.Errorf("wrong target revision %q", ref)
				}
				v.Files["src/main.tf"] = []byte("terraform {}")
				switch tc.name {
				case "unrelated-parse-gap":
					v.Files["unrelated/main.tf"] = []byte("terraform {")
				case "missing-module":
					delete(v.Files, "src/main.tf")
				case "broken-module":
					v.Files["src/broken.tf"] = []byte("terraform {")
				case "partial-read":
					v.Missing = []string{"src/other.tf"}
				case "denied":
					return model.Snapshot{Repo: c.Repo, Reason: "denied"}
				}
				return v
			}
			r := remoteRun(t, s, "gh:team/caller").Execute(t.Context())
			if len(r.Dependencies) != 1 || r.Summary.ExitCode != tc.exit || s.reads.Load() != 2 {
				t.Fatalf("wrong scope or decision %+v", r)
			}
			d := r.Dependencies[0]
			if d.Kind != "module" || d.Ref != pin || d.Status != tc.status || d.File != "src" || d.Source != "team/library" || (d.Commit == pin) != (tc.status != "unresolved") {
				t.Errorf("wrong source status %+v", d)
			}
		})
	}
}

func TestDependencyInventoryRejectsUnsafePathData(t *testing.T) {
	for _, unsafe := range []string{"https://placeholder.invalid/file", "file?user=placeholder", "$VARIABLE", "../outside", "a\u200bb", "a\ufeffb", "a\u2060b", "a\tb"} {
		if dependencyPath(unsafe) {
			t.Errorf("accepted unsafe path %q", unsafe)
		}
	}
}

func TestAzureDependenciesAreStableAcrossOverlappingTargets(t *testing.T) {
	const pipeline = `resources:
  repositories:
  - repository: shared
    name: Cloud Team/Templates
steps:
- template: tasks/init.yml@shared
- checkout: shared`
	newRepo := func(project, name string) model.Candidate {
		return model.Candidate{Repo: model.Repo{Platform: "ado", Org: "acme", Project: project, Name: name, ID: "id-" + name}}
	}
	a, b := newRepo("Provision", "app-a"), newRepo("Provision", "app-b")
	templates := newRepo("Cloud Team", "Templates")
	s := &repositorySet{rows: []model.Candidate{b, a, templates}}
	s.read = func(c model.Candidate, ref string) model.Snapshot {
		files := map[string][]byte{"build.yml": []byte(pipeline)}
		if c.Repo == templates.Repo {
			if ref != "refs/heads/main" {
				t.Errorf("implicit pipeline resource used repo HEAD: %q", ref)
			}
			files = map[string][]byte{"tasks/init.yml": []byte("steps: []")}
		}
		return model.Snapshot{Repo: c.Repo, Commit: "abc", Files: files}
	}
	run := Run{Plan: Plan{
		Targets: targets(t, "ado:acme/Provision/app-b", "ado:acme/Provision"),
		Remotes: map[Scope]Remote{Account("ado", "acme"): {Reader: s}},
	}}
	var want []model.Dependency
	for _, c := range []model.Candidate{a, b} {
		d := model.Dependency{Repo: c.Repo, Lock: "absent", Path: "build.yml", Line: 3, DefaultRef: "refs/heads/main", Kind: "checkout", Platform: "ado", Source: "acme/Cloud Team/Templates", Commit: "abc", Status: "resolved"}
		want = append(want, d)
		d.Kind, d.File = "template", "tasks/init.yml"
		want = append(want, d)
	}
	for _, n := range []int{1, 8} {
		run.Plan.Concurrency = n
		r := run.Execute(t.Context())
		if !slices.Equal(r.Dependencies, want) || !r.Summary.CoverageComplete || s.reads.Swap(0) != 3 {
			t.Fatalf("unexpected Azure reads or unstable dependencies %+v", r)
		}
	}
}

func TestWorkingTreeCannotProveALockIsTracked(t *testing.T) {
	dir := t.TempDir()
	write := func(file string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, file), []byte(""), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "ci.yml"), []byte("steps:\n- checkout: git://Shared/Templates@refs/tags/v3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, ".terraform"), 0700); err != nil {
		t.Fatal(err)
	}
	write(".terraform/.terraform.lock.hcl")
	run := Run{Plan: Plan{Targets: targets(t, dir)}}
	for _, want := range []string{"absent", "present"} {
		if want == "present" {
			write(".terraform.lock.hcl")
		}
		r := run.Execute(t.Context())
		if len(r.Dependencies) != 1 || r.Dependencies[0].Lock != want || r.Dependencies[0].Status != "unresolved" || r.Stats.Calls != 0 || r.Summary.ExitCode != 4 {
			t.Fatalf("local lock or reference overclaim %+v", r)
		}
	}
}

func TestAzureDependencyLockIsOnlyCallerInventory(t *testing.T) {
	const pipeline = `resources:
  repositories:
  - repository: shared
    name: Cloud Team/Templates
    ref: refs/tags/v3
steps:
- template: init.yml@shared`
	for _, tc := range []struct {
		name, lock string
		exit       int
	}{
		{"target-only", "absent", 0},
		{"unrelated-directory", "tracked", 0},
		{"malformed", "tracked", 4},
		{"staged", "tracked", 4},
		{"partial", "unknown", 4},
		{"partial-with-lock", "unknown", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := model.Candidate{Repo: model.Repo{Platform: "ado", Org: "acme", Project: "Apps", Name: "Web", ID: "web"}}
			target := model.Candidate{Repo: model.Repo{Platform: "ado", Org: "acme", Project: "Cloud Team", Name: "Templates", ID: "templates"}}
			s := &repositorySet{rows: []model.Candidate{caller, target}}
			s.read = func(c model.Candidate, ref string) model.Snapshot {
				v := model.Snapshot{Repo: c.Repo, Commit: "abc", Files: map[string][]byte{}}
				if c.Repo == target.Repo {
					if ref != "refs/tags/v3" {
						t.Errorf("unexpected ref %q", ref)
					}
					v.Files[".terraform.lock.hcl"] = []byte("")
					v.Files["init.yml"] = []byte("steps: []")
					if tc.name == "staged" {
						v.Files["init.yml"] = []byte("steps:\n- task: CopyFiles@2\n- script: terraform init\n")
					}
					return v
				}
				v.Files["build.yml"] = []byte(pipeline)
				switch tc.name {
				case "unrelated-directory", "staged", "partial-with-lock":
					v.Files["test/.terraform.lock.hcl"] = []byte("")
				case "malformed":
					v.Files[".terraform.lock.hcl"] = []byte("provider {")
				}
				if strings.HasPrefix(tc.name, "partial") {
					v.Missing = []string{"src/other.tf"}
				}
				return v
			}
			run := Run{Plan: Plan{Targets: targets(t, "ado:acme/Apps/Web"), Remotes: map[Scope]Remote{Account("ado", "acme"): {Reader: s}}}}
			run.Policy.Options.FailOn = "high"
			r := run.Execute(t.Context())
			if len(r.Dependencies) != 1 || r.Dependencies[0].Lock != tc.lock || r.Dependencies[0].Status != "resolved" || r.Summary.ExitCode != tc.exit || s.reads.Load() != 2 {
				t.Fatalf("unexpected lock proof or extra reads %+v", r)
			}
		})
	}
}

func TestAzureDeclaredRefIsNotProofOfConsumption(t *testing.T) {
	sha := strings.Repeat("a", 40)
	const pipeline = `resources:
  repositories:
  - repository: unused
    name: Cloud Team/Never
    ref: refs/tags/v3
  - repository: current
    name: Cloud Team/Templates
    ref: refs/tags/v3
  - repository: missing
    name: Cloud Team/Templates
    ref: refs/tags/v30
  - repository: unsupported
    name: Cloud Team/Templates
    ref: `
	caller := model.Candidate{Repo: model.Repo{Platform: "ado", Org: "acme", Project: "Apps", Name: "Web", ID: "web"}}
	target := model.Candidate{Repo: model.Repo{Platform: "ado", Org: "acme", Project: "Cloud Team", Name: "Templates", ID: "templates"}}
	s := &repositorySet{rows: []model.Candidate{caller, target}}
	s.read = func(c model.Candidate, ref string) model.Snapshot {
		if c.Repo == caller.Repo {
			body := pipeline + sha + "\nsteps:\n- template: init.yml@current\n- template: init.yml@missing\n- template: init.yml@unsupported\n"
			return model.Snapshot{Repo: c.Repo, Commit: "caller", Files: map[string][]byte{"build.yml": []byte(body)}}
		}
		switch ref {
		case "refs/tags/v3", sha:
			return model.Snapshot{Repo: c.Repo, Commit: sha, Files: map[string][]byte{"init.yml": []byte("steps: []")}}
		case "refs/tags/v30":
			return model.Snapshot{Repo: c.Repo, Reason: "denied"}
		default:
			t.Errorf("unexpected read of ref %q", ref)
			return model.Snapshot{Repo: c.Repo, Reason: "unrequested"}
		}
	}
	run := Run{Plan: Plan{Targets: targets(t, "ado:acme/Apps/Web"), Remotes: map[Scope]Remote{Account("ado", "acme"): {Reader: s}}}}
	r := run.Execute(t.Context())
	if r.Summary.ExitCode != 4 || s.reads.Load() != 4 || len(r.Dependencies) != 3 {
		t.Fatalf("unproven consumers or wrong scope %+v", r)
	}
	for i, want := range []struct{ ref, commit, status string }{
		{"refs/tags/v3", sha, "resolved"},
		{"refs/tags/v30", "", "unresolved"},
		{sha, sha, "incomplete"},
	} {
		d := r.Dependencies[i]
		if d.Ref != want.ref || d.Commit != want.commit || d.Status != want.status || d.Source != "acme/Cloud Team/Templates" {
			t.Errorf("declared and consumed evidence conflated %+v", d)
		}
	}
}

func TestAzureExactRefChecksAllObservedConsumers(t *testing.T) {
	const pipeline = `resources:
  repositories:
  - repository: shared
    name: Cloud Team/Templates
    ref: refs/tags/v3
steps:
- template: init.yml@shared`
	caller := model.Candidate{Repo: model.Repo{Platform: "ado", Org: "acme", Project: "Apps", Name: "Web", ID: "web"}}
	target := model.Candidate{Repo: model.Repo{Platform: "ado", Org: "acme", Project: "Cloud Team", Name: "Templates", ID: "templates"}}
	for _, tc := range []struct {
		name, verdict string
		exit          int
	}{
		{"exact", "matched", 0},
		{"similar-tag", "mismatch", 1},
		{"missing-caller", "mismatch", 1},
		{"unused-alias", "unknown", 4},
		{"masked-path", "unknown", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &repositorySet{rows: []model.Candidate{caller, target}}
			s.read = func(c model.Candidate, _ string) model.Snapshot {
				v := model.Snapshot{Repo: c.Repo, Commit: "abc", Files: map[string][]byte{}}
				if c.Repo == target.Repo {
					v.Files["init.yml"] = []byte("steps: []")
					return v
				}
				v.Files["ci.yml"] = []byte(pipeline)
				other := []byte(strings.Replace(pipeline, "refs/tags/v3", "refs/tags/v30", 1))
				switch tc.name {
				case "similar-tag":
					v.Files["second.yml"] = other
				case "masked-path":
					v.Files["ci#2.yml"] = other
				case "unused-alias":
					v.Files["ci.yml"] = []byte(strings.Split(pipeline, "steps:")[0])
				}
				return v
			}
			run := Run{Plan: Plan{Targets: targets(t, "ado:acme/Apps/Web"), Remotes: map[Scope]Remote{Account("ado", "acme"): {Reader: s}}}}
			run.Policy.Options.FailOn = "high"
			r := run.Execute(t.Context())
			if tc.name == "masked-path" {
				masked := slices.IndexFunc(r.Dependencies, func(d model.Dependency) bool {
					return d.Path == "[redacted]" && d.Line == 3 && d.Status == "incomplete" && d.Ref == "refs/tags/v30"
				})
				if masked < 0 {
					t.Fatalf("unsafe row dropped or unmasked: %+v", r.Dependencies)
				}
			}
			q := report.ConsumerQuery{Source: "ado:acme/Cloud Team/Templates", ExpectRef: "refs/tags/v3", Limit: 1}
			if tc.name == "missing-caller" {
				q.ExpectRepos = []string{caller.Repo.Label(), "ado:acme/Apps/Unknown"}
			}
			b, exit, err := report.Consumers(r, q, true)
			if err != nil {
				t.Fatal(err)
			}
			var outcome struct {
				Verdict string `json:"verdict"`
			}
			if err := json.Unmarshal(b, &outcome); err != nil {
				t.Fatal(err)
			}
			if outcome.Verdict != tc.verdict || exit != tc.exit || r.Summary.ExitCode != 0 {
				t.Fatalf("full-scan exit %d, query exit %d: %s", r.Summary.ExitCode, exit, b)
			}
		})
	}
}
