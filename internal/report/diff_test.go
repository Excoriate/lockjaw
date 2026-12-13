package report

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

func wave() model.Report {
	r := fixture()
	r.Targets = r.Targets[:1]
	r.Coverage = r.Coverage[:1]
	c := &r.Coverage[0]
	c.Read, c.Analysis, c.Missing, c.Gaps = "complete", "complete", nil, nil
	for i := range r.Findings {
		r.Findings[i].Partial = false
	}
	r.Summary.CoverageComplete = true
	r.Summary.ExitCode = 1
	return r
}

func compareWave(t *testing.T, before, after model.Report) diffResult {
	t.Helper()
	data, status, err := Diff(before, after, true)
	if err != nil {
		t.Fatal(err)
	}
	var d diffResult
	if err = json.Unmarshal(data, &d); err != nil {
		t.Fatal(err)
	}
	if d.ExitCode != status || d.Schema != "lockjaw/diff/v1" || !reflect.DeepEqual(d.Before, before.Summary) || !reflect.DeepEqual(d.After, after.Summary) || d.Rows == nil {
		t.Fatalf("lost scan decision or rows: %s", data)
	}
	return d
}

func TestDiffMatchesEvidenceWithoutUsingLineNumbers(t *testing.T) {
	before, after := wave(), wave()
	after.Findings[0].Line += 12
	after.Findings[1].Severity = "MEDIUM"
	after.Summary.BySeverity["MEDIUM"] = 1
	after.Summary.BySeverity["LOW"] = 0
	d := compareWave(t, before, after)
	if len(d.Rows) != 2 || d.Counts["changed"] != 1 || d.Counts["unchanged"] != 1 || d.Counts["fixed"] != 0 || d.Counts["new"] != 0 {
		t.Fatal(d)
	}
	changed := d.Rows[0]
	if changed.Status != "changed" || changed.Repository != "ado:acme/Platform/network" || changed.Before.Severity != "LOW" || changed.After.Severity != "MEDIUM" || changed.Subject != "deployer" {
		t.Fatalf("missing severity transition: %+v", changed)
	}
	if d.Rows[1].Before.Line != 9 || d.Rows[1].After.Line != 21 {
		t.Fatal("lost moved location")
	}
	after = wave()
	after.Findings[0].Disposition = "accepted"
	after.Summary.Gating = 0
	after.Summary.ExitCode = 0
	if d = compareWave(t, before, after); d.Counts["changed"] != 1 || d.Counts["fixed"] != 0 {
		t.Fatal("acceptance is not remediation")
	}
}

func TestDiffSeparatesPathsAndProjectsAndProtectsTerminal(t *testing.T) {
	before, after := wave(), wave()
	after.Findings[0].Path = "other.tf"
	after.Findings[0].Fingerprint = strings.Repeat("c", 64)
	after.Findings[1].Subject = "evil\n\x1b[2J\u202e"
	after.Findings[1].Fingerprint = strings.Repeat("d", 64)
	d := compareWave(t, before, after)
	if len(d.Rows) != 4 || d.Counts["new"] != 2 || d.Counts["fixed"] != 2 {
		t.Fatal(d)
	}
	text, _, err := Diff(before, after, false)
	if err != nil || bytes.ContainsAny(text, "\x1b\u202e") || bytes.Contains(text, []byte("evil\n")) || !bytes.Contains(text, []byte("ado:acme/Platform/network")) {
		t.Fatalf("%v %q", err, text)
	}
	first, _, _ := Diff(before, after, true)
	slices.Reverse(after.Findings)
	slices.Reverse(before.Findings)
	second, _, _ := Diff(before, after, true)
	if !bytes.Equal(first, second) {
		t.Fatal("order depends on source rows")
	}
	after = wave()
	after.Coverage[0].Repo.Project = "Retail"
	for i := range after.Findings {
		after.Findings[i].Repo = after.Coverage[0].Repo
	}
	d = compareWave(t, wave(), after)
	if d.ExitCode != 4 || d.Counts["unverified"] != 4 || d.Counts["fixed"] != 0 || d.Counts["new"] != 0 {
		t.Fatal(d)
	}
}

func TestDiffRequiresCompleteEvidenceInBothDirections(t *testing.T) {
	for name, change := range map[string]func(*model.Report){
		"absent":    func(r *model.Report) { r.Coverage = nil },
		"skipped":   func(r *model.Report) { r.Coverage[0].Read = "skipped" },
		"failed":    func(r *model.Report) { r.Coverage[0].Read = "failed" },
		"partial":   func(r *model.Report) { r.Coverage[0].Read = "partial" },
		"analysis":  func(r *model.Report) { r.Coverage[0].Analysis = "incomplete" },
		"gap":       func(r *model.Report) { r.Coverage[0].Gaps = []model.Gap{{Kind: "lineage"}} },
		"missing":   func(r *model.Report) { r.Coverage[0].Missing = []string{"file"} },
		"inventory": func(r *model.Report) { r.Targets[0].Discovery = "incomplete" },
		"new target": func(r *model.Report) {
			r.Targets[0].Target = "ado:acme/Platform"
			r.Coverage[0].Target = "ado:acme/Platform"
		},
		"unbound": func(r *model.Report) { r.Targets = nil },
	} {
		t.Run(name, func(t *testing.T) {
			missing := wave()
			missing.Findings = nil
			missing.Summary = model.Summary{Gate: "high", BySeverity: map[string]int{}, ExitCode: 4}
			change(&missing)
			for _, d := range []diffResult{compareWave(t, missing, wave()), compareWave(t, wave(), missing)} {
				if len(d.Rows) != 2 || d.Counts["unverified"] != 2 || d.Rows[0].Reason == "" {
					t.Fatal(d)
				}
			}
		})
	}
	incomplete := wave()
	incomplete.Coverage[0].Analysis = "incomplete"
	incomplete.Summary.CoverageComplete = false
	incomplete.Summary.ExitCode = 4
	if d := compareWave(t, wave(), incomplete); d.Counts["unverified"] != 2 || d.After.ExitCode != 4 {
		t.Fatal(d)
	}
}

func TestDiffRefusesToInferFromPartialExportsOrOtherDetectors(t *testing.T) {
	for name, change := range map[string]func(*model.Report){
		"selector":  func(r *model.Report) { *r = Filter(*r, model.Filter{Text: "network"}) },
		"legacy":    func(r *model.Report) { r.Findings = r.Findings[:1] },
		"rules":     func(r *model.Report) { r.RulesVersion = "2.0.0" },
		"extractor": func(r *model.Report) { r.ExtractorVersion = "2.0.0" },
		"missing":   func(r *model.Report) { r.RulesVersion = "" },
		"window":    func(r *model.Report) { r.Options.CompromiseWindow = "example" },
	} {
		t.Run(name, func(t *testing.T) {
			a := wave()
			change(&a)
			if data, status, err := Diff(a, wave(), true); status != 2 || err == nil || data != nil {
				t.Fatalf("left accepted: %s", data)
			}
			if data, status, err := Diff(wave(), a, false); status != 2 || err == nil || data != nil {
				t.Fatalf("right accepted: %s", data)
			}
		})
	}
}

func TestDiffAmbiguousIdentityIsNotARepair(t *testing.T) {
	before, after := wave(), wave()
	duplicate := before.Findings[0]
	duplicate.Line++
	before.Findings = append(before.Findings, duplicate)
	before.Summary.BySeverity["HIGH"]++
	before.Summary.Gating++
	after.Findings = after.Findings[1:]
	after.Summary.BySeverity["HIGH"] = 0
	after.Summary.Gating = 0
	d := compareWave(t, before, after)
	if d.ExitCode != 4 || d.Counts["unverified"] == 0 || d.Counts["fixed"] != 0 || d.Counts["unchanged"] != 1 {
		t.Fatal(d)
	}
}

func TestDiffUsesOnlySharedCompleteRepositories(t *testing.T) {
	before, after := wave(), wave()
	for _, r := range []*model.Report{&before, &after} {
		other := r.Coverage[0]
		other.Repo.Project = "Elsewhere"
		other.Repo.ID = "two"
		r.Coverage = append(r.Coverage, other)
		r.Targets[0].Repos.Discovered++
		r.Targets[0].Repos.Judged++
		r.Findings[1].Repo = other.Repo
	}
	after.Coverage[1].Analysis = "incomplete"
	after.Summary.CoverageComplete = false
	after.Summary.ExitCode = 4
	after.Findings = nil
	after.Summary.BySeverity = map[string]int{}
	after.Summary.Gating = 0
	d := compareWave(t, before, after)
	if d.ExitCode != 4 || d.Compared != 1 || d.Counts["fixed"] != 1 || d.Counts["unverified"] != 1 || d.Rows[0].Repository != "ado:acme/Platform/network" || d.Rows[1].Repository != "ado:acme/Elsewhere/network" {
		t.Fatalf("incomplete analysis incorrectly attributed across repositories: %+v", d)
	}
}

func TestDiffRenamesAndAssessmentChanges(t *testing.T) {
	before, after := wave(), wave()
	after.Coverage[0].Repo.Name = "new-name"
	for i := range after.Findings {
		after.Findings[i].Repo = after.Coverage[0].Repo
	}
	d := compareWave(t, before, after)
	if d.Counts["unchanged"] != 2 || d.Rows[0].Repository != "ado:acme/Platform/new-name" {
		t.Fatal(d)
	}
	after.Findings[0].Exposure["ref"] = "release"
	after.Findings[1].Exposure["assumed"] = "true"
	d = compareWave(t, before, after)
	if d.Counts["changed"] != 2 || d.Rows[0].Reason != "assurance" || d.Rows[1].Reason != "reference" {
		t.Fatal(d)
	}
	after.Findings[0].Fingerprint = strings.Repeat("c", 64)
	after.Findings[1].Partial = true
	if d = compareWave(t, before, after); d.Counts["unverified"] != 2 {
		t.Fatal(d)
	}
}

func TestDiffEmptyAndBoundedHumanOutput(t *testing.T) {
	empty := wave()
	empty.Findings = nil
	empty.Summary = model.Summary{BySeverity: map[string]int{}, CoverageComplete: true}
	if d := compareWave(t, empty, empty); len(d.Rows) != 0 {
		t.Fatal(d)
	}
	many := wave()
	f := many.Findings[0]
	for i := 0; i < 20; i++ {
		f.Subject += "x"
		f.Fingerprint = string(rune('A'+i)) + f.Fingerprint[1:]
		many.Findings = append(many.Findings, f)
		many.Summary.BySeverity["HIGH"]++
	}
	text, _, err := Diff(empty, many, false)
	if err != nil || bytes.Count(text, []byte("ado:acme/")) != 20 || !bytes.Contains(text, []byte("22 new")) || !bytes.Contains(text, []byte("-f json")) {
		t.Fatalf("%v %q", err, text)
	}
	if d := compareWave(t, empty, many); len(d.Rows) != 22 || d.Counts["new"] != 22 {
		t.Fatal(d)
	}
}

func TestDiffCannotPassOnVacuousComparison(t *testing.T) {
	clean := func() model.Report {
		r := wave()
		r.Findings = nil
		r.Summary = model.Summary{BySeverity: map[string]int{}, CoverageComplete: true}
		return r
	}
	for name, change := range map[string]func(*model.Report){
		"empty":    func(r *model.Report) { r.Coverage = nil; r.Targets[0].Repos = model.Counts{} },
		"disjoint": func(r *model.Report) { r.Coverage[0].Repo.ID = "other" },
		"empty extra target": func(r *model.Report) {
			r.Targets = append(r.Targets, model.Target{Target: "gh:second", Discovery: "complete"})
		},
		"additional": func(r *model.Report) {
			c := r.Coverage[0]
			c.Repo.ID = "other"
			r.Coverage = append(r.Coverage, c)
			r.Targets[0].Repos.Judged++
			r.Targets[0].Repos.Discovered++
		},
		"skipped": func(r *model.Report) {
			r.Coverage[0].Read = "skipped"
			r.Coverage[0].Analysis = "not-applicable"
			r.Targets[0].Repos.Judged--
			r.Targets[0].Repos.Skipped++
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := clean()
			change(&r)
			for _, d := range []diffResult{compareWave(t, r, clean()), compareWave(t, clean(), r)} {
				if d.ExitCode != 4 || d.Reason == "" || len(d.Rows) != 0 {
					t.Fatal(d)
				}
			}
		})
	}
	for _, n := range []int{0, 1, 3, 4, 130} {
		a, b := clean(), clean()
		b.Summary.ExitCode = n
		if n == 4 {
			b.Summary.CoverageComplete = false
		}
		if d := compareWave(t, a, b); d.ExitCode != n {
			t.Fatal(d)
		}
	}
	a, b := clean(), clean()
	a.Summary.ExitCode = 130
	if d := compareWave(t, a, b); d.ExitCode != 130 {
		t.Fatal(d)
	}
	b.Summary.ExitCode = 3
	if d := compareWave(t, a, b); d.ExitCode != 3 {
		t.Fatal(d)
	}
	empty := clean()
	empty.Coverage = nil
	empty.Targets[0].Repos = model.Counts{}
	if d := compareWave(t, empty, empty); d.ExitCode != 4 {
		t.Fatal(d)
	}
}

func TestDiffCannotProveSharedTemplateRepairWithMissingConsumers(t *testing.T) {
	before, after := wave(), wave()
	before.Findings[0].Rule = "LJ-PROV-009"
	consumer := before.Coverage[0]
	consumer.Repo.ID = "caller"
	consumer.Repo.Name = "caller"
	before.Coverage = append(before.Coverage, consumer)
	before.Targets[0].Repos.Discovered++
	before.Targets[0].Repos.Judged++
	after.Findings = after.Findings[1:]
	after.Summary.BySeverity["HIGH"] = 0
	after.Summary.Gating = 0
	after.Summary.ExitCode = 0
	d := compareWave(t, before, after)
	if d.ExitCode != 4 || d.Counts["unverified"] != 1 || d.Counts["fixed"] != 0 || !strings.Contains(d.Rows[0].Reason, "consumer") {
		t.Fatal(d)
	}
	after.Coverage = before.Coverage
	after.Targets = before.Targets
	d = compareWave(t, before, after)
	if d.ExitCode != 0 || d.Counts["fixed"] != 1 {
		t.Fatal(d)
	}
}

func TestDiffHumanChangesAreSpecific(t *testing.T) {
	before, after := wave(), wave()
	after.Findings[0].Disposition = "accepted"
	after.Findings[1].Severity = "MEDIUM"
	after.Summary.BySeverity["MEDIUM"] = 1
	after.Summary.BySeverity["LOW"] = 0
	after.Summary.Gating = 0
	after.Summary.ExitCode = 0
	text, status, err := Diff(before, after, false)
	if err != nil || status != 0 || !bytes.Contains(text, []byte("expired → accepted")) || !bytes.Contains(text, []byte("LOW → MEDIUM")) {
		t.Fatalf("status %d %v %q", status, err, text)
	}
	after.Findings[0].Disposition = before.Findings[0].Disposition
	after.Findings[0].Exposure["ref"] = "release"
	after.Findings[1].Partial = true
	text, status, err = Diff(before, after, false)
	if err != nil || status != 4 || !bytes.Contains(text, []byte("reference changed")) || !bytes.Contains(text, []byte("partial read")) {
		t.Fatalf("status %d %v %q", status, err, text)
	}
}
