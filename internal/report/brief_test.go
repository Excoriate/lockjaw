package report

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

func TestGroupingIsIndependentOfArrivalOrder(t *testing.T) {
	r := fixture()
	a := r.Findings[0]
	a.Rule = "LJ-TMPL-002"
	a.Exposure = map[string]string{"consumed": "org/shared/init.yml@main:9", "assumed": "true", "lock": "undetermined after staging"}
	b := a
	b.Repo.Project = "Payments"
	b.Repo.ID = "02"
	b.Exposure = map[string]string{"consumed": "org/shared/init.yml@main:9", "contingent": "true"}
	r.Findings = append(r.Findings, a, b)
	r.Summary.Gating += 2
	r.Summary.BySeverity["HIGH"] += 2
	callers := Filter(r, model.Filter{ConsumerOf: "ORG/Shared"})
	if len(callers.Findings) != 2 || callers.Selection.Gating != 2 || !ValidSelection(callers) {
		t.Fatalf("wrong callers: %+v", callers)
	}
	for mode, n := range map[string]int{"source": 1, "repo": 2, "rule": 1, "change": 2} {
		x := summarize(callers, mode, 0, 5)
		slices.Reverse(callers.Findings)
		y := summarize(callers, mode, 0, 5)
		if !reflect.DeepEqual(x, y) || len(x.Groups) != n || x.Repositories != 2 || x.Summary.Gating != 3 || x.Selection.Selected != 2 {
			t.Fatalf("grouping by %s: %+v, %+v", mode, x, y)
		}
		g := x.Groups[0]
		if mode == "source" && (g.Count != 2 || g.Assumed != 1 || g.Contingent != 1 || g.Repositories != 2 || g.Key != a.Exposure["consumed"]) {
			t.Fatal(g)
		}
	}
	if n := len(summarize(r, "repo", math.MaxInt, 100).Groups); n != 0 {
		t.Fatal(n)
	}
	text := compact(Filter(callers, model.Filter{Text: "Payments"}), true)
	if !strings.Contains(text, "ado:acme/Payments/network") || !strings.Contains(text, "via org/shared/init.yml@main:9") || !strings.Contains(text, "missing template input") {
		t.Fatal(text)
	}
}

func TestBriefOmitsLedgerAndRawEvidence(t *testing.T) {
	r := fixture()
	r.Findings[0].Subject = strings.Repeat("x", 239) + "🦀" + strings.Repeat("x", 100000)
	r.Findings[0].Evidence = "do not include"
	r.Findings[0].Path = "path\x1b\nunsafe"
	r.Coverage = slices.Repeat(r.Coverage, 1000)
	doc, err := Brief(r, "source", 0, 1, true)
	if err != nil || len(doc) > 2000 || bytes.Contains(doc, []byte("do not include")) || bytes.Contains(doc, []byte("versions.tf")) {
		t.Fatal(err, len(doc))
	}
	var v brief
	if err = json.Unmarshal(doc, &v); err != nil || v.Coverage.Partial != 1000 || v.Coverage.DiscoveryIncomplete != 1 || v.Coverage.AnalysisIncomplete != 1000 || len(v.Groups) != 1 || !v.Groups[0].Truncated || !strings.HasSuffix(v.Groups[0].Sample.Subject, "…") || strings.ContainsAny(v.Groups[0].Sample.File, "\x1b\n") {
		t.Fatal(err, v)
	}
}

func TestSelectionsPartitionWithoutEditingTheScan(t *testing.T) {
	r := fixture()
	r.Findings[0].Exposure = map[string]string{"reference": "tag", "ref": "v2.3.4"}
	r.Findings = append(r.Findings, []model.Finding{
		{Rule: "LJ-IMG-001", Exposure: map[string]string{"category": "pipeline"}},
		{Rule: "LJ-TMPL-001", Exposure: map[string]string{"reference": "tag"}},
		{Rule: "LJ-TMPL-001", Exposure: map[string]string{"reference": "tag", "execution": "Terraform"}},
	}...)
	for scope, want := range map[string]int{"hygiene": 3, "terraform": 2} {
		selected := Filter(r, model.Filter{Scope: scope})
		if len(selected.Findings) != want || !reflect.DeepEqual(selected.Summary, r.Summary) || r.Selection != nil {
			t.Fatal(selected)
		}
	}
	match := Filter(r, model.Filter{Text: "?ref=v2.3.4"})
	if len(match.Findings) != 1 || match.Findings[0].Subject != "vpc" {
		t.Fatal(match)
	}
	for _, format := range []string{"compact", "md", "table"} {
		out := render(t, match, format, "all")
		if !strings.Contains(out, "vpc?ref=v2.3.4") || !strings.Contains(out, "movable module tag") {
			t.Fatal(out)
		}
	}
}
