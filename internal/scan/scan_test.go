package scan

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Excoriate/lockjaw/internal/extract"
	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/policy"
	"github.com/Excoriate/lockjaw/internal/registry"
	"github.com/Excoriate/lockjaw/internal/source"
	"github.com/Excoriate/lockjaw/internal/target"
)

type repositorySet struct {
	rows      []model.Candidate
	listError error
	reads     atomic.Int64
	read      func(model.Candidate, string) model.Snapshot
}

func (s *repositorySet) List(_ context.Context, _, _, name string) ([]model.Candidate, error) {
	if name == "" {
		return s.rows, s.listError
	}
	for _, r := range s.rows {
		if r.Repo.Name == name {
			return []model.Candidate{r}, s.listError
		}
	}
	return nil, errors.New("missing")
}
func (s *repositorySet) Read(_ context.Context, c model.Candidate, ref string) model.Snapshot {
	s.reads.Add(1)
	return s.read(c, ref)
}
func (s *repositorySet) Stats() model.Stats { return model.Stats{Calls: s.reads.Load()} }

func targets(t *testing.T, raw ...string) []target.Target {
	t.Helper()
	v, err := target.Expand(raw)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func candidate(name string) model.Candidate {
	return model.Candidate{Repo: model.Repo{ID: "id-" + name, Platform: "gh", Org: "team", Name: name}}
}
func remoteRun(t *testing.T, s *repositorySet, raw ...string) Run {
	return Run{Now: time.Unix(42, 0), Policy: policy.Policy{Options: model.Options{FailOn: "high"}}, Plan: Plan{
		Targets: targets(t, raw...), Remotes: map[Scope]Remote{Account("gh", "team"): {Reader: s}},
	}}
}
func loose(c model.Candidate, _ string) model.Snapshot {
	return model.Snapshot{Repo: c.Repo, Commit: "abc", Files: map[string][]byte{".terraform-version": []byte("latest")}}
}

func TestOverlappingTargetsReadOnceAndSettleEveryRow(t *testing.T) {
	s := &repositorySet{rows: []model.Candidate{candidate("a"), candidate("b")}, read: loose}
	run := remoteRun(t, s, "gh:team", "gh:team/a")
	var first string
	for _, n := range []int{1, 2, 8} {
		run.Plan.Concurrency = n
		r := run.Execute(t.Context())
		if r.Summary.ExitCode != 1 || !r.Summary.CoverageComplete || r.Summary.Gating != 2 || len(r.Coverage) != 3 || len(r.Findings) != 2 || s.reads.Swap(0) != 2 {
			t.Fatal(r)
		}
		r.Stats = model.Stats{}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if first != "" && string(b) != first {
			t.Fatal("worker order changed report")
		}
		first = string(b)
	}
}
func TestListingAndInventoryHoles(t *testing.T) {
	for _, test := range []struct {
		name      string
		err       error
		count     int
		inventory bool
		want      int
	}{
		{"empty", nil, 0, false, 0}, {"denial", source.ErrAuth, 0, false, 3}, {"no pages", errors.New("bad listing"), 0, false, 4}, {"missing page", source.ErrAuth, 1, false, 4}, {"missing expected", nil, 1, true, 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := &repositorySet{rows: []model.Candidate{candidate("a")}[:test.count], listError: test.err, read: loose}
			run := remoteRun(t, s, "gh:team")
			if test.inventory {
				run.Plan.Inventory = targets(t, "gh:team/b")
			}
			r := run.Execute(t.Context())
			if r.Summary.ExitCode != test.want || len(r.Findings) != test.count {
				t.Fatal(r)
			}
			if test.inventory && (len(r.Coverage) != 2 || r.Targets[0].InventoryBasis != "supplied" || r.Coverage[1].Read != "failed") {
				t.Fatal(r.Coverage)
			}
		})
	}
	s := &repositorySet{rows: []model.Candidate{candidate("a")}, read: loose}
	run := remoteRun(t, s, "gh:team", "ado:lab/shared/private")
	run.Plan.Remotes[Account("ado", "lab")] = Remote{Err: source.ErrAuth}
	r := run.Execute(t.Context())
	if r.Summary.ExitCode != 4 || r.Summary.Gating != 1 || len(r.Coverage) != 2 {
		t.Fatal(r)
	}
}
func TestSeparateReadAndAnalysis(t *testing.T) {
	skip := candidate("old")
	skip.Archived = true
	s := &repositorySet{rows: []model.Candidate{skip, candidate("partial"), candidate("broken"), candidate("bad")}}
	s.read = func(c model.Candidate, _ string) model.Snapshot {
		v := loose(c, "")
		switch c.Repo.Name {
		case "partial":
			v.Missing = []string{"a.tf"}
		case "broken":
			v.Files["a.tf"] = []byte("terraform {")
		case "bad":
			v.Files = nil
			v.Commit = ""
		default:
			t.Errorf("unexpected read %v", c)
		}
		return v
	}
	run := remoteRun(t, s, "gh:team")
	r := run.Execute(t.Context())
	if r.Summary.ExitCode != 4 || r.Summary.Gating != 2 || r.Targets[0].Repos != (model.Counts{Discovered: 4, Skipped: 1, Judged: 2}) {
		t.Fatal(r)
	}
	for _, c := range r.Coverage {
		want := map[string]string{"old": "skipped/not-applicable", "broken": "complete/incomplete", "partial": "partial/complete", "bad": "failed/not-applicable"}
		if c.Read+"/"+c.Analysis != want[c.Repo.Name] {
			t.Error(c)
		}
	}
	for _, f := range r.Findings {
		if f.Partial != (f.Repo.Name == "partial") {
			t.Fatal(f)
		}
	}
	run.Policy.Options.AllowPartial = true
	if r := run.Execute(t.Context()); r.Summary.ExitCode != 1 || r.Summary.CoverageComplete {
		t.Fatal(r)
	}
}
func TestInterruptedQueueRetainsFailedEntries(t *testing.T) {
	s := &repositorySet{rows: []model.Candidate{candidate("a"), candidate("b")}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.read = func(c model.Candidate, _ string) model.Snapshot {
		cancel()
		v := loose(c, "")
		v.Reason = "network interrupted"
		return v
	}
	run := remoteRun(t, s, "gh:team")
	run.Plan.Concurrency = 1
	r := run.Execute(ctx)
	if r.Summary.ExitCode != 130 || len(r.Findings) != 0 || len(r.Coverage) != 2 || s.reads.Load() != 1 {
		t.Fatal(r)
	}
	for _, c := range r.Coverage {
		if c.Read != "failed" || c.Reason != "cancelled" || c.Analysis != "not-applicable" {
			t.Fatal(c)
		}
	}
	deadline, stop := context.WithDeadline(t.Context(), time.Unix(0, 0))
	defer stop()
	if r := run.Execute(deadline); r.Summary.ExitCode != 4 || r.Targets[0].Discovery != "incomplete" || !strings.Contains(r.Targets[0].Reason, "timeout") {
		t.Fatal(r)
	}
}
func TestActionPinCoverage(t *testing.T) {
	const pin = "0123456789abcdef0123456789abcdef01234567"
	const workflow = ".github/workflows/test.yml"
	const action = "jobs:\n  test:\n    steps:\n      - uses: team/tools@" + pin + "\n"
	for _, tc := range []struct {
		name, body string
		exit       int
	}{
		{"step", action, 0},
		{"subdirectory", strings.Replace(action, "tools@", "tools/setup@", 1), 0},
		{"workflow", "jobs:\n  test:\n    uses: team/tools/.github/workflows/test.yml@" + pin, 4},
		{"missing local action", "jobs:\n  test:\n    steps:\n      - uses: ./missing", 4},
		{"unsupported path", strings.Replace(action, "tools@", "tools/../other@", 1), 4},
		{"caller input", strings.Replace(action, "team/tools", "hashicorp/setup-terraform", 1) + "        with:\n          terraform_version: latest\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, workflow)
			if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			run := Run{Plan: Plan{Targets: targets(t, dir)}, Policy: policy.Policy{Options: model.Options{FailOn: "high"}}}
			r := run.Execute(t.Context())
			if r.Stats.Calls != 0 || r.Summary.ExitCode != tc.exit || r.Summary.CoverageComplete != (tc.exit != 4) {
				t.Fatal(r.Summary, r.Coverage)
			}
			if tc.exit == 4 {
				if len(r.Coverage[0].Gaps) == 0 {
					t.Fatal("missing gap")
				}
				return
			}
			if len(r.Dependencies) != 1 || r.Dependencies[0].Status != "pin-only" || r.Dependencies[0].Commit != "" {
				t.Fatal(r.Dependencies)
			}
			if tc.exit == 1 {
				for _, f := range r.Findings {
					if f.Rule == "LJ-TMPL-004" && f.Path == workflow && f.Line == 4 && f.Severity == "HIGH" {
						return
					}
				}
				t.Fatal(r.Findings)
			}
		})
	}
	t.Run("remote read still required", func(t *testing.T) {
		s := &repositorySet{rows: []model.Candidate{candidate("caller")}}
		s.read = func(c model.Candidate, _ string) model.Snapshot {
			return model.Snapshot{Repo: c.Repo, Commit: "abc", Files: map[string][]byte{workflow: []byte(action)}}
		}
		r := remoteRun(t, s, "gh:team").Execute(t.Context())
		if r.Summary.ExitCode != 4 || r.Summary.CoverageComplete || len(r.Dependencies) != 1 || r.Dependencies[0].Status != "unresolved" {
			t.Fatal(r.Summary, r.Dependencies)
		}
	})
}

func TestReadWorkingTree(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"node_modules/a.tf", ".git/a.tf", ".terraform/a.tf", ".terragrunt-cache/a.tf", "sub/.terraform-version", "notes.txt"} {
		file := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("latest"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := Run{Plan: Plan{Targets: targets(t, dir)}, Policy: policy.Policy{Options: model.Options{FailOn: "high"}}}
	a := run.Execute(t.Context())
	if a.Summary.ExitCode != 1 || len(a.Findings) != 1 || a.Stats.Calls != 0 {
		t.Fatal(a)
	}
	if err := os.Symlink(filepath.Join(dir, "notes.txt"), filepath.Join(dir, "alias.tf")); err != nil {
		t.Skip(err)
	}
	b := run.Execute(t.Context())
	if b.Summary.ExitCode != 4 || b.Coverage[0].Read != "partial" || len(b.Findings) != 1 || !b.Findings[0].Partial || b.Coverage[0].Commit != a.Coverage[0].Commit {
		t.Fatal(b)
	}
	if r := localSnapshot(t.Context(), model.Repo{ID: filepath.Join(dir, "absent")}); r.Reason == "" {
		t.Fatal(r)
	}
}
func TestOnlyConsumedDependencyPathsAreTraversed(t *testing.T) {
	s := &repositorySet{rows: []model.Candidate{candidate("caller"), candidate("checks"), candidate("tool")}}
	s.read = func(c model.Candidate, ref string) model.Snapshot {
		v := model.Snapshot{Repo: c.Repo, Commit: "abc" + ref, Files: map[string][]byte{}}
		switch c.Repo.Name {
		case "caller":
			v.Files[".github/workflows/test.yml"] = []byte("jobs:\n  test:\n    steps:\n      - uses: team/checks@v3\n      - uses: team/checks@v3")
		case "checks":
			if ref != "v3" {
				t.Error(ref)
			}
			v.Files["action.yml"] = []byte("runs:\n  using: composite\n  steps:\n    - uses: ./sub\n")
			v.Files["sub/action.yaml"] = []byte("runs:\n  using: composite\n  steps:\n    - uses: team/tool@v1\n")
			v.Files[".github/workflows/private.yml"] = []byte("jobs:\n  test:\n    steps:\n      - uses: team/unrelated@v3")
		case "tool":
			if ref != "v1" {
				t.Error(ref)
			}
			v.Files["action.yml"] = []byte("runs:\n  using: node24\n  main: index.js")
		}
		return v
	}
	run := remoteRun(t, s, "gh:team/caller")
	r := run.Execute(t.Context())
	if s.reads.Load() != 3 || r.Summary.ExitCode != 0 {
		t.Fatal(s.reads.Load(), r)
	}
	f := extract.Facts{Dirs: map[string]*extract.Directory{"root": {Modules: []extract.Module{{Source: "../lib"}}}, "lib": {Modules: []extract.Module{{Source: "../root"}}}}, Refs: []extract.Ref{{Kind: "module", Path: "lib/main.tf"}, {Kind: "module", Path: "unrelated/main.tf"}}}
	got := consumedRefs(&f, extract.Ref{Kind: "module", File: "root"})
	if len(got) != 1 || got[0].Path != "lib/main.tf" {
		t.Fatal(got)
	}
}

func TestUnsupportedRegistryLeavesAnalysisIncomplete(t *testing.T) {
	dir := t.TempDir()
	lock := []byte(`provider "private.example/hashicorp/azurerm" { version = "1.1.0" }`)
	if err := os.WriteFile(filepath.Join(dir, ".terraform.lock.hcl"), lock, 0600); err != nil {
		t.Fatal(err)
	}
	run := Run{
		Plan:   Plan{Targets: targets(t, dir)},
		Policy: policy.Policy{Options: model.Options{FailOn: "high"}},
	}
	if r := run.Execute(t.Context()); !r.Summary.CoverageComplete || r.Summary.ExitCode != 0 {
		t.Fatalf("ordinary pin audit: %+v", r)
	}

	window, err := registry.Parse("hashicorp:2026-12-04..2026-12-08")
	if err != nil {
		t.Fatal(err)
	}
	run.Registry = registry.New(window, nil)
	r := run.Execute(t.Context())
	if r.Stats.Calls != 0 || r.Summary.CoverageComplete || r.Summary.Gating != 0 || r.Summary.ExitCode != 4 {
		t.Fatalf("publish date unavailable: %+v", r)
	}
	if len(r.Findings) != 1 || r.Findings[0].Rule != "LJ-WIN-003" || len(r.Coverage) != 1 {
		t.Fatalf("missing window evidence: %+v", r)
	}
	c := r.Coverage[0]
	if c.Read != "complete" || c.Analysis != "incomplete" || len(c.Gaps) != 1 || c.Gaps[0].Kind != "registry" {
		t.Fatalf("wrong coverage: %+v", c)
	}
}
