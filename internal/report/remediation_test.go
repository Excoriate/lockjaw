package report

import (
	"bytes"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

// Tickets exports every selected change.
func Tickets(r model.Report, owner string) ([]byte, error) {
	return TicketPage(r, Owners{Default: owner}, "change", 0, 0)
}

func remediation() model.Report {
	r := fixture()
	loose, missing := r.Findings[0], r.Findings[1]
	loose.Rule, loose.Path, loose.Subject = "LJ-PROV-001", "live/a/providers.tf", "aws"
	loose.Exposure = map[string]string{"directory": "live/a"}
	loose.Name, loose.Evidence = "root-constraint-loose", "loose provider"
	missing.Rule, missing.Path, missing.Subject = "LJ-PROV-002", "live/a/main.tf", "live/a"
	missing.Exposure = map[string]string{"directory": "live/a"}
	missing.Name, missing.Evidence = "root-no-lock", "missing lock"
	missing.Fix, loose.Fix = "Old command -platform=linux_amd64 -platform=darwin_arm64", "Old command -platform=linux_amd64 -platform=darwin_arm64"
	r.Findings = []model.Finding{loose, missing}
	return r
}

func TestRemediationByRootPreservesEvidence(t *testing.T) {
	r := remediation()
	other := r.Findings[0]
	other.Subject = "random"
	r.Findings = append(r.Findings, other)
	b := summarize(r, "change", 0, 10)
	if b.GroupCount != 1 || b.Groups[0].Count != 3 || b.Groups[0].Gating != 2 || !strings.Contains(b.Groups[0].Key, "LJ-PROV-001 + LJ-PROV-002 · live/a") {
		t.Fatal(b)
	}
	doc := ticketDocument(t, r, "")
	if strings.Count(doc, "\n## ") != 1 || !strings.Contains(doc, b.Groups[0].Key) {
		t.Fatal(doc)
	}
	for _, part := range []string{"3 findings", "2 gating", "Unassigned", "**Project** `Platform`", "providers.tf:9", "main.tf:8", "`aws`", "`random`", "missing lock", "loose provider", "expired", "reported", "Coverage incomplete", "exit 4"} {
		if !strings.Contains(doc, part) {
			t.Fatalf("missing %q in %s", part, doc)
		}
	}
	for name, edit := range map[string]func(*model.Finding){
		"directory":        func(f *model.Finding) { f.Path = "live/b/providers.tf"; f.Exposure["directory"] = "live/b" },
		"project":          func(f *model.Finding) { f.Repo.Project = "another" },
		"repository id":    func(f *model.Finding) { f.Repo.ID = "different" },
		"conflicting root": func(f *model.Finding) { f.Exposure["directory"] = "live/b" },
		"invalid root":     func(f *model.Finding) { f.Path = "bad/../live/a/file.tf" },
	} {
		t.Run(name, func(t *testing.T) {
			r := remediation()
			edit(&r.Findings[0])
			if g := summarize(r, "change", 0, 5); g.GroupCount != 2 {
				t.Fatal(g)
			}
		})
	}
}

func TestPlanUsesOnlyChosenPlatformsAndObservedRoots(t *testing.T) {
	r := remediation()
	for _, rule := range []string{"LJ-PROV-007", "LJ-TMPL-002", "LJ-PROV-003", "LJ-UNKNOWN"} {
		f := r.Findings[0]
		f.Rule = rule
		f.Fix = "malicious recommendation -platform=darwin_arm64"
		r.Findings = append(r.Findings, f)
	}
	doc, err := Plan(r, []string{"linux_arm64"})
	if err != nil || bytes.Contains(doc, []byte("malicious recommendation")) || bytes.Contains(doc, []byte("Old command")) || bytes.Count(doc, []byte("-platform=")) != 1 || !bytes.Contains(doc, []byte("terraform -chdir='live/a' providers lock -platform=linux_arm64")) {
		t.Fatalf("%v %s", err, doc)
	}
	noRoot := Filter(r, model.Filter{Rule: "LJ-PROV-007"})
	doc, err = Plan(noRoot, []string{"linux_arm64"})
	if err != nil || bytes.Contains(doc, []byte("-chdir=")) {
		t.Fatalf("invented a provider root: %v %s", err, doc)
	}
	if data, err := Plan(r, []string{"x_;bad"}); err == nil || data != nil {
		t.Fatal("accepted invalid platform")
	}
	doc, err = Plan(r, nil)
	if err != nil || bytes.Contains(doc, []byte("-platform=")) {
		t.Fatalf("invented a platform: %v %s", err, doc)
	}
}

func TestTicketPagingUsesBriefOrder(t *testing.T) {
	r := remediation()
	for _, dir := range []string{"live/b", "live/c"} {
		for _, f := range r.Findings[:2] {
			f.Exposure = map[string]string{"directory": dir}
			f.Path = dir + "/main.tf"
			if f.Rule == "LJ-PROV-002" {
				f.Subject = dir
			}
			r.Findings = append(r.Findings, f)
		}
	}
	b := summarize(r, "change", 0, 10)
	if b.GroupCount != 3 {
		t.Fatal(b)
	}
	doc := ticketDocument(t, r, "A")
	if strings.Count(doc, "\n## ") != 3 || strings.Count(doc, "Inventory  ") != 1 || strings.Count(doc, "2 findings") != 3 {
		t.Fatal(doc)
	}
	for i, g := range b.Groups {
		page, err := TicketPage(r, Owners{Default: "A"}, "change", i, 1)
		if err != nil || bytes.Count(page, []byte("\n## ")) != 1 || !bytes.Contains(page, []byte(g.Key)) {
			t.Fatalf("%v %s", err, page)
		}
		slices.Reverse(r.Findings)
		rev, err := TicketPage(r, Owners{Default: "A"}, "change", i, 1)
		if err != nil || !bytes.Equal(page, rev) {
			t.Fatal("order depends on source")
		}
	}
	all, err := TicketPage(r, Owners{Default: "A"}, "repo", 0, 0)
	if err != nil || bytes.Count(all, []byte("\n## ")) != 1 || !bytes.Contains(all, []byte("6 findings")) {
		t.Fatalf("%v %s", err, all)
	}
	empty, err := TicketPage(r, Owners{Default: "A"}, "change", math.MaxInt, math.MaxInt)
	if err != nil || bytes.Contains(empty, []byte("\n## ")) || !bytes.Contains(empty, []byte("exit 4")) {
		t.Fatalf("%v %s", err, empty)
	}
	for _, tc := range []struct {
		by            string
		offset, limit int
	}{{"change", -1, 1}, {"repo", 0, -1}, {"source", 0, 1}} {
		if data, err := TicketPage(r, Owners{Default: "A"}, tc.by, tc.offset, tc.limit); err == nil || data != nil {
			t.Fatal(tc)
		}
	}
}

func TestPlanRejectsUnresolvedRootsAndRepeatsOnlyLocations(t *testing.T) {
	r := remediation()
	for _, dir := range []string{"live/$(root)", "live/${{ parameters.root }}", "C:/tmp", "../live", "live/$VAR", "other/root"} {
		r.Findings[1].Subject = dir
		if data, err := Plan(r, nil); err != nil || bytes.Contains(data, []byte("-chdir=")) {
			t.Fatalf("%q %v %s", dir, err, data)
		}
	}
	r = remediation()
	first := r.Findings[0]
	first.Path = "live/a/other.tf"
	r.Findings = append(r.Findings, first)
	doc, err := Plan(Filter(r, model.Filter{Rule: "LJ-PROV-001"}), nil)
	if err != nil || bytes.Count(doc, []byte("LJ-PROV-001")) != 2 || bytes.Count(doc, []byte("-lockfile=readonly")) != 1 {
		t.Fatalf("%v %s", err, doc)
	}
}
