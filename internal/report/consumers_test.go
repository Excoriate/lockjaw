package report

import (
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

func TestOfflineActionDoesNotProveResolvedConsumer(t *testing.T) {
	repo := model.Repo{Platform: "local", Name: "caller", ID: "01"}
	d := model.Dependency{Repo: repo, Source: "team/shared", Platform: "gh", Kind: "action", Status: "pin-only", Ref: strings.Repeat("a", 40), Path: "build.yml", Line: 3}
	r := model.Report{
		Coverage:     []model.Coverage{{Repo: repo, Read: "complete", Analysis: "complete"}},
		Summary:      model.Summary{CoverageComplete: true},
		Dependencies: []model.Dependency{d},
	}
	v, err := inventoryFor(r, ConsumerQuery{Source: "gh:team/shared", ExpectRef: d.Ref, Limit: 1})
	if err != nil || v.Verdict != "unknown" || v.ExitCode != 4 || v.Unresolved != 1 || v.Mismatches != 0 {
		t.Fatal(v, err)
	}
}

func TestCallerProofBoundaries(t *testing.T) {
	repo := model.Repo{Platform: "ado", Org: "org", Project: "apps", Name: "first", ID: "01"}
	d := model.Dependency{Repo: repo, Source: "org/team/shared", Platform: "ado", Kind: "template", Status: "resolved", Commit: "abc", Ref: "refs/tags/v3", Path: "build.yml", Line: 3, Lock: "absent"}
	q := ConsumerQuery{Source: "TEAM/shared", ExpectRef: d.Ref, Limit: 1}
	r := model.Report{Coverage: []model.Coverage{{Repo: repo, Read: "complete", Analysis: "complete"}}, Summary: model.Summary{CoverageComplete: true, ExitCode: 1}}
	other := d
	other.Ref = "refs/tags/v30"
	r.Dependencies = []model.Dependency{d, other}
	v, err := inventoryFor(r, q)
	if err != nil || v.References != 2 || v.Repositories != 1 || v.Verdict != "mismatch" || v.Mismatches != 1 || v.Next != 1 || v.ExitCode != 1 {
		t.Fatal(v, err)
	}
	for _, tc := range []struct {
		source, verdict string
		exit            int
	}{
		{"org/team/shared2", "matched", 1}, {"[redacted]", "unknown", 4}, {"foreign/team/shared", "", 2},
	} {
		r.Dependencies[1].Source = tc.source
		got, err := inventoryFor(r, q)
		if tc.exit == 2 && err == nil || tc.exit != 2 && (err != nil || got.Verdict != tc.verdict || got.ExitCode != tc.exit) {
			t.Fatal(tc, got, err)
		}
	}
	r.Dependencies = []model.Dependency{d}
	q.ExpectRepos = []string{"ado:org/apps/missing"}
	out, code, err := Consumers(r, q, false)
	if err != nil || code != 1 || !strings.Contains(string(out), "Unexpected") || !strings.Contains(string(out), "Missing") {
		t.Fatal(string(out), err)
	}
	r.Dependencies[0].Repo.ID = "wrong"
	if _, _, err := Consumers(r, q, true); err == nil {
		t.Fatal("unobserved caller accepted")
	}
}

func TestPairedImageChecks(t *testing.T) {
	r := fixture()
	tool, img := &r.Findings[0], &r.Findings[1]
	tool.Rule = "LJ-CORE-004"
	tool.Exposure = map[string]string{"job_image": img.Subject, "image_site": location(img.Path, img.Line)}
	img.Rule = "LJ-IMG-001"
	img.Severity = "MEDIUM"
	groups := summarize(r, "change", 0, 10)
	if groups.GroupCount != 1 || groups.Groups[0].Count != 2 || groups.Groups[0].Gating != 1 || !strings.Contains(groups.Groups[0].Key, "LJ-CORE-004 + LJ-IMG-001") {
		t.Fatal(groups)
	}
	if s := table(r, "all"); strings.Count(s, "Same fix") != 1 || !strings.Contains(s, "MEDIUM") {
		t.Fatal(s)
	}
	if len(pairedChecks(append(r.Findings, *img))) != 0 {
		t.Fatal("ambiguous pairing")
	}
	img.Exposure["observations"] = "multiple"
	if len(pairedChecks(r.Findings)) != 0 {
		t.Fatal("merged a second context")
	}
}

func TestDryRunOnlyUsesLiteralRoots(t *testing.T) {
	r := fixture()
	f := &r.Findings[0]
	f.Rule = "LJ-PROV-002"
	for _, dir := range []string{"../other", "/tmp", "bad\nname", "x\\y"} {
		f.Subject = dir
		got, err := Plan(r, nil)
		if err != nil || strings.Contains(string(got), "providers lock") {
			t.Fatal(dir, string(got), err)
		}
	}
	f.Subject = "test's $(echo hello)"
	got, err := Plan(r, []string{"linux_amd64", "darwin_arm64"})
	if err != nil || !strings.Contains(string(got), `-chdir='test'\''s $(echo hello)' providers lock -platform=linux_amd64 -platform=darwin_arm64`) {
		t.Fatal(string(got), err)
	}
}

func TestCallerRefKinds(t *testing.T) {
	for _, tc := range []struct {
		want, observed string
		matches        bool
	}{
		{"main", "refs/heads/main", true},
		{"refs/heads/main", "main", true},
		{"v1.2.0", "refs/tags/v1.2.0", true},
		{"refs/tags/v1.2.0", "v1.2.0", false},
		{"refs/tags/main", "refs/heads/main", false},
		{"refs/heads/main", "refs/tags/main", false},
		{"v1.2.0", "refs/tags/v1.2.01", false},
		{"main", "Main", false},
		{"main", "", false},
	} {
		if sameRef(tc.want, tc.observed) != tc.matches {
			t.Error(tc)
		}
	}
}

func TestCallerAssertionsAcrossIncompleteScans(t *testing.T) {
	repo := model.Repo{Platform: "ado", Org: "Acme", Project: "Apps", Name: "API"}
	d := model.Dependency{Repo: repo, Platform: "ado", Source: "Acme/tools/build", Path: "ci.yml", Line: 1, Kind: "template", Status: "resolved", Commit: "abc"}
	q := ConsumerQuery{Source: "tools/build", ExpectRef: "refs/heads/main", ExpectRepos: []string{"acme/apps/api", "ADO:ACME/apps/API"}, Limit: 1}
	r := model.Report{Summary: model.Summary{ExitCode: 4}, Coverage: []model.Coverage{{Repo: repo, Read: "complete", Analysis: "complete"}}}
	for _, raw := range []string{"main", "refs/heads/main", ""} {
		d.Ref = raw
		r.Dependencies = append(r.Dependencies, d)
	}
	for _, name := range []string{"", "git:org/apps/api", "ado:acme/api", "acme//api", "a/b/..", " acme/apps/api", "acme/apps/*"} {
		if _, err := CallerName(name); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	check := func(exit int, verdict, ref, roster string, mismatches int) {
		t.Helper()
		v, err := inventoryFor(r, q)
		if err != nil || v.ExitCode != exit || v.Verdict != verdict || v.RefVerdict != ref || v.RosterVerdict != roster || v.Mismatches != mismatches || v.Summary.ExitCode != r.Summary.ExitCode {
			t.Fatalf("%+v %v", v, err)
		}
	}
	check(4, "unknown", "matched", "matched", 0)
	for _, bad := range []ConsumerQuery{
		{Source: q.Source, ExpectRef: "heads/main"},
		{Source: q.Source, ExpectRef: "tags/v3"},
		{Source: q.Source, ExpectRepos: []string{"apps/api"}},
	} {
		if _, code, err := Consumers(r, bad, true); code != 2 || err == nil {
			t.Errorf("accepted ambiguous expectation: %+v", bad)
		}
	}
	q.ExpectRef = "main"
	check(4, "unknown", "matched", "matched", 0)
	q.ExpectRepos = append(q.ExpectRepos, "acme/apps/missing")
	check(1, "mismatch", "matched", "mismatch", 0)
	q.ExpectRepos = q.ExpectRepos[:1]
	q.ExpectRef = "refs/tags/v3"
	check(1, "mismatch", "mismatch", "matched", 3)
	r.Dependencies = []model.Dependency{d}
	r.Dependencies[0].Status = "unresolved"
	check(1, "mismatch", "mismatch", "matched", 1)
	for _, status := range []int{3, 130} {
		r.Summary.ExitCode = status
		check(status, "mismatch", "mismatch", "matched", 1)
	}
	r.Summary = model.Summary{CoverageComplete: true}
	r.Dependencies[0].Kind = "module"
	r.Dependencies[0].Status = "resolved"
	check(4, "unknown", "unknown", "matched", 1)
	r.Dependencies[0].DefaultRef = "refs/tags/v3"
	if _, err := inventoryFor(r, q); err == nil {
		t.Fatal("invented a module default")
	}
}

func TestExpectedRefSyntax(t *testing.T) {
	for _, bad := range []string{"main ", " main", "refs/heads/", "refs/tags/", "refs/tags/a..b", "n\\t", "refs/tags/v1/", "refs/heads/.", "refs/pull/42"} {
		if validExpectedRef(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, good := range []string{"main", "refs/heads/team/main", "refs/tags/v1.2.0", "release/2026", "v1+build"} {
		if !validExpectedRef(good) {
			t.Errorf("rejected %q", good)
		}
	}
}
