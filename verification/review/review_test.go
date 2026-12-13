// Package review checks the evidence a caller can use after scanning.
// Expected outcomes come from the input classes, never from the reported totals.
package review

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/policy"
	"github.com/Excoriate/lockjaw/internal/report"
	"github.com/Excoriate/lockjaw/internal/scan"
	"github.com/Excoriate/lockjaw/internal/target"
)

const full = "0123456789abcdef0123456789abcdef01234567"

func checkout(t *testing.T, workflow string, gated bool) model.Report {
	t.Helper()
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if workflow != "" {
		write(".github/workflows/test.yml", "jobs:\n  build:\n"+workflow+"\n")
	}
	if gated {
		write(".terraform-version", "latest\n")
	}
	dir, err := target.Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	run := scan.Run{
		Plan:   scan.Plan{Targets: []target.Target{dir}},
		Policy: policy.Policy{Options: model.Options{RequireInputs: true, FailOn: "high"}},
	}
	return run.Execute(t.Context())
}

func TestCheckoutBoundary(t *testing.T) {
	const step = "    steps:\n      - uses: team/build@"
	for _, tc := range []struct {
		body     string
		pin, gap bool
	}{
		{step + full, true, false},
		{step + strings.ToUpper(full), true, false},
		{step + full[:39], false, true},
		{step + full + "a", false, true},
		{step + "z" + full[1:], false, true},
		{step + "main", false, true},
		{step + "v1", false, true},
		{"    uses: team/build/.github/workflows/job.yml@" + full, false, true},
		{"    steps:\n      - uses: ./missing", false, true},
		{step + full + "\n      - uses: ./missing", true, true},
	} {
		for _, gated := range []bool{false, true} {
			r := checkout(t, tc.body, gated)
			want := 0
			if gated {
				want = 1
			}
			if tc.gap {
				want = 4
			}
			if r.Stats.Calls != 0 || r.Summary.ExitCode != want || r.Summary.CoverageComplete == tc.gap ||
				len(r.Coverage) != 1 || (len(r.Coverage[0].Gaps) > 0) != tc.gap {
				t.Fatalf("checkout scope lost evidence for %q: %+v", tc.body, r.Summary)
			}
			if (r.Summary.Gating == 1) != gated {
				t.Fatal("caller input decision changed")
			}
			for _, d := range r.Dependencies {
				if d.Commit != "" || d.Status == "resolved" || (d.Status == "pin-only") != tc.pin {
					t.Fatalf("invented revision evidence for %q: %+v", tc.body, d)
				}
			}
			if tc.pin && len(r.Dependencies) != 1 {
				t.Fatal("pinned declaration missing")
			}
		}
	}
	r := checkout(t, "", false)
	if r.Summary.ExitCode != 4 || r.Summary.CoverageComplete || !r.Coverage[0].NoInputs {
		t.Fatal("required empty checkout passed")
	}
}

func TestVisibleEvidence(t *testing.T) {
	r := checkout(t, "    steps:\n      - uses: team/build@"+full, true)
	for _, q := range []model.Filter{{Text: "no-such-match"}, {Rule: "LJ-CORE-003"}, {Severity: "MEDIUM"}, {GatingOnly: true}} {
		filtered := report.Filter(r, q)
		if !reflect.DeepEqual(filtered.Summary, r.Summary) || filtered.Summary.ExitCode != 1 || filtered.Summary.Gating != 1 ||
			!reflect.DeepEqual(filtered.Coverage, r.Coverage) || !slices.Equal(filtered.Dependencies, r.Dependencies) || !report.ValidSelection(filtered) {
			t.Fatal("a display filter rewrote source evidence")
		}
		if q.Text != "" && len(filtered.Findings) != 0 {
			t.Fatal("missing empty selection witness")
		}
		var sarif struct {
			Properties struct{ Lockjaw struct{ PinOnly int } }
		}
		data, err := report.Render(filtered, "sarif", "")
		if err != nil || json.Unmarshal(data, &sarif) != nil || sarif.Properties.Lockjaw.PinOnly != 1 {
			t.Fatal("SARIF lost the offline scope")
		}
		for _, format := range []string{"table", "compact", "md", "html"} {
			data, err := report.Render(filtered, format, "")
			if err != nil || !bytes.Contains(data, []byte("Code not fetched")) {
				t.Fatalf("hidden declaration-only scope in %s: %v", format, err)
			}
		}
	}
}

// A slot contributes zero or one caller reference. Wrong means the declared
// ref contradicts the request, even if the implementation is unavailable.
func callerReport(slots [2]string, gap, skipped bool, status int) model.Report {
	repo := model.Repo{ID: "one", Platform: "gh", Org: "team", Name: "app"}
	r := model.Report{
		Summary:      model.Summary{ExitCode: status, CoverageComplete: !gap},
		Coverage:     []model.Coverage{{Repo: repo, Read: "complete", Analysis: "complete"}},
		Dependencies: []model.Dependency{},
	}
	if skipped {
		r.Coverage = append(r.Coverage, model.Coverage{Read: "skipped", Reason: "fork"})
	}
	for i, kind := range slots {
		d := model.Dependency{Repo: repo, Platform: "gh", Kind: "action", Source: "team/build", Path: "build.yml", Line: i + 1, Ref: full, Status: "unresolved"}
		switch kind {
		case "absent":
			continue
		case "verified":
			d.Status, d.Commit = "resolved", full
		case "wrong":
			d.Ref = "main"
		case "redacted":
			d.Source = "[redacted]"
		case "pin-only":
			d.Status = kind
		}
		r.Dependencies = append(r.Dependencies, d)
	}
	return r
}

func TestCallerProduct(t *testing.T) {
	kinds := []string{"absent", "verified", "pin-only", "unresolved", "redacted", "wrong"}
	for _, first := range kinds {
		for _, second := range kinds {
			slots := [2]string{first, second}
			var lines []int
			pins := 0
			for i, kind := range slots {
				if kind != "absent" && kind != "redacted" {
					lines = append(lines, i+1)
				}
				if kind == "pin-only" {
					pins++
				}
			}
			for bits := range 8 {
				gap, skipped, extra := bits&1 != 0, bits&2 != 0, bits&4 != 0
				for _, code := range []int{0, 1, 3, 4, 130} {
					r := callerReport(slots, gap, skipped, code)
					q := report.ConsumerQuery{Source: "gh:team/build", ExpectRef: full, Limit: 1}
					if extra {
						q.ExpectRepos = []string{"gh:team/other"}
					}
					want, exit := "unknown", 4
					switch {
					case extra || slices.Contains(slots[:], "wrong"):
						want, exit = "mismatch", 1
					case !gap && !skipped && code != 3 && code != 130 &&
						(first == "verified" && (second == "verified" || second == "absent") || second == "verified" && first == "absent"):
						want, exit = "matched", code
					}
					if code == 3 || code == 130 {
						exit = code
					}
					for offset := range 3 {
						q.Offset = offset
						data, got, err := report.Consumers(r, q, true)
						var v struct {
							Verdict    string
							Summary    model.Summary
							Exit       int `json:"exit_code"`
							Rows       []model.Dependency
							References int
							Pins       int `json:"pin_only"`
							Next       int `json:"next_offset"`
						}
						if err != nil || json.Unmarshal(data, &v) != nil || v.Verdict != want || got != exit ||
							v.Exit != got || v.Summary.ExitCode != code {
							t.Fatalf("caller verdict differs from all rows: %v flags=%d status=%d page=%d want %s/%d got %s/%d err=%v", slots, bits, code, offset, want, exit, v.Verdict, got, err)
						}
						next := 0
						if offset+1 < len(lines) {
							next = offset + 1
						}
						if v.Next != next || v.References != len(lines) || v.Pins != pins ||
							offset < len(lines) && (len(v.Rows) != 1 || v.Rows[0].Line != lines[offset]) ||
							offset >= len(lines) && len(v.Rows) != 0 {
							t.Fatalf("caller page lost evidence: %v offset=%d got %+v", slots, offset, v)
						}
					}
				}
			}
		}
	}
}

func TestScopeAndDefaults(t *testing.T) {
	repo := model.Repo{Platform: "ado", Org: "team", Project: "apps", Name: "web", ID: "web"}
	for bits := range 8 {
		fork, include, exact := bits&1 != 0, bits&2 != 0, bits&4 != 0
		query := target.Target{Platform: "ado", Org: "team", Project: "apps"}
		if exact {
			query.Name = repo.Name
		}
		ok, reason := (target.Filters{Forks: include}).Select(query, model.Candidate{Repo: repo, Fork: fork})
		if !ok || (reason == "fork") != (fork && !include && !exact) {
			t.Fatal("fork scope disappeared", bits, reason)
		}
	}
	for _, tc := range []struct {
		raw, want string
		exit      int
	}{
		{"", "refs/heads/main", 0}, {"main", "refs/heads/main", 0}, {"refs/heads/main", "main", 0},
		{"refs/tags/main", "refs/heads/main", 1}, {"main", "refs/tags/main", 1},
		{"main", "heads/main", 2}, {"main", "refs/heads/", 2}, {"main", "main ", 2},
	} {
		d := model.Dependency{Repo: repo, Platform: "ado", Kind: "template", Source: "team/tools/build", Ref: tc.raw, Status: "resolved", Commit: full, Line: 1, Path: "pipeline.yml"}
		r := model.Report{Coverage: []model.Coverage{{Repo: repo, Read: "complete", Analysis: "complete"}}, Summary: model.Summary{CoverageComplete: true}, Dependencies: []model.Dependency{d}}
		q := report.ConsumerQuery{Source: "tools/build", ExpectRef: tc.want, ExpectRepos: []string{"ado:TEAM/apps/web"}, Limit: 1}
		_, exit, err := report.Consumers(r, q, true)
		if exit != tc.exit || (err != nil) != (exit == 2) {
			t.Fatalf("ref identity changed: %+v got %d err=%v", tc, exit, err)
		}
	}
}

func TestFixNeedsPositiveEvidence(t *testing.T) {
	before := checkout(t, "", true)
	for bits := range 64 {
		after := before
		after.Findings = []model.Finding{}
		after.Summary = model.Summary{CoverageComplete: true, BySeverity: map[string]int{}}
		after.Coverage = slices.Clone(before.Coverage)
		after.Targets = slices.Clone(before.Targets)
		c := &after.Coverage[0]
		if bits&1 != 0 {
			c.NoInputs = true
		}
		if bits&2 != 0 {
			c.Read = "skipped"
		}
		if bits&4 != 0 {
			c.Analysis = "incomplete"
		}
		if bits&8 != 0 {
			c.Gaps = []model.Gap{{Kind: "parse"}}
		}
		if bits&16 != 0 {
			c.Missing = []string{"inputs.tf"}
		}
		if bits&32 != 0 {
			after.Targets[0].Discovery = "incomplete"
		}
		data, exit, err := report.Diff(before, after, true)
		var delta struct{ Counts map[string]int }
		if err != nil || json.Unmarshal(data, &delta) != nil || bits == 0 && (delta.Counts["fixed"] != 1 || exit != 0) ||
			bits != 0 && (delta.Counts["unverified"] != 1 || delta.Counts["fixed"] != 0 || exit != 4) {
			t.Fatalf("fix classification without evidence: flags=%d counts=%v exit=%d err=%v", bits, delta.Counts, exit, err)
		}
	}
	for i := range 6 {
		after := before
		switch i {
		case 0:
			after.RulesVersion = "other"
		case 1:
			after.ExtractorVersion = "other"
		case 2:
			after.Options.AcceptanceDigest = "other"
		case 3:
			after.Options.GateScope = "terraform"
		case 4:
			after.Options.FailOn = "medium"
		case 5:
			after = report.Filter(after, model.Filter{GatingOnly: true})
		}
		if _, exit, err := report.Diff(before, after, true); exit != 2 || err == nil {
			t.Fatal("incomparable scans accepted", i)
		}
	}
}
