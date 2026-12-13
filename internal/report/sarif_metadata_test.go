package report

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

type sarifRun struct {
	Tool struct {
		Driver struct {
			Rules []struct {
				ID, Name               string
				ShortDescription, Help struct{ Text string }
			}
		}
	}
	Results []struct {
		RuleID    string
		RuleIndex *int
		Message   struct{ Text string }
	}
}

func decodeSARIF(t *testing.T, r model.Report) []sarifRun {
	t.Helper()
	var doc struct{ Runs []sarifRun }
	if err := json.Unmarshal([]byte(render(t, r, "sarif", "all")), &doc); err != nil {
		t.Fatal(err)
	}
	for i, run := range doc.Runs {
		rules := run.Tool.Driver.Rules
		if rules == nil {
			t.Fatalf("run %d has no rule list", i)
		}
		for _, result := range run.Results {
			idx := result.RuleIndex
			if idx == nil || *idx < 0 || *idx >= len(rules) || rules[*idx].ID != result.RuleID {
				t.Fatalf("run %d has no matching descriptor for %s", i, result.RuleID)
			}
		}
	}
	return doc.Runs
}

func TestSARIFRuleIndicesAreLocalToEachRun(t *testing.T) {
	r := fixture()
	r.Findings[0].Name = "git-module-floating"
	copyOfFirst := r.Findings[0]
	copyOfFirst.Line++
	secondRepo := r.Findings[0]
	secondRepo.Repo = r.Coverage[1].Repo
	r.Findings = append(r.Findings, copyOfFirst, secondRepo)
	runs := decodeSARIF(t, r)
	if len(runs) != 2 || len(runs[0].Results) != 3 || len(runs[1].Results) != 1 {
		t.Fatalf("lost runs or results: %+v", runs)
	}
	first, second := runs[0].Tool.Driver.Rules, runs[1].Tool.Driver.Rules
	if len(first) != 2 || len(second) != 1 || first[0].ID != "LJ-IMG-003" || first[1].ID != "LJ-MOD-001" || first[1] != second[0] {
		t.Fatalf("incorrect rules by repository: %+v %+v", first, second)
	}
	def := first[1]
	if def.Name != "git-module-floating" || def.ShortDescription.Text != "Mutable Git module" || def.Help.Text != r.Findings[0].Fix {
		t.Fatalf("lost readable metadata or original guidance: %+v", def)
	}
	slices.Reverse(r.Findings)
	reversed := decodeSARIF(t, r)
	if !reflect.DeepEqual(reversed[0].Tool, runs[0].Tool) {
		t.Fatal("result order changed the driver")
	}
	filtered := decodeSARIF(t, Filter(r, model.Filter{Rule: "LJ-IMG-003"}))
	if len(filtered[0].Tool.Driver.Rules) != 1 || len(filtered[1].Tool.Driver.Rules) != 0 {
		t.Fatal("hidden rules remained in a filtered run")
	}
}

func TestSARIFSharedImageRuleKeepsContextInMessage(t *testing.T) {
	r := fixture()
	for i := range r.Findings {
		r.Findings[i].Rule = "LJ-IMG-001"
		r.Findings[i].Name = "tf-image-floating"
		r.Findings[i].Fix = "Pin a digest."
	}
	r.Findings[0].Exposure["category"] = "pipeline"
	run := decodeSARIF(t, r)[0]
	rules := run.Tool.Driver.Rules
	if len(rules) != 1 || !strings.Contains(rules[0].ShortDescription.Text, "pipeline") || !strings.Contains(rules[0].ShortDescription.Text, "Terraform") {
		t.Fatalf("descriptor covers only one context: %+v", rules)
	}
	for i, title := range []string{"Floating pipeline image", "Mutable Terraform image"} {
		if !strings.HasPrefix(run.Results[i].Message.Text, title) {
			t.Errorf("wrong result title: %q", run.Results[i].Message.Text)
		}
	}
}
