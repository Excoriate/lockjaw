package report

import (
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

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
	if err != nil || code != 4 || !strings.Contains(string(out), "Unexpected") || !strings.Contains(string(out), "Missing") {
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
