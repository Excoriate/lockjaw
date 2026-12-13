package rules_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/extract"
	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/rules"
)

func snapshot(t *testing.T, name string, files map[string]string) extract.Facts {
	t.Helper()
	s := model.Snapshot{Repo: model.Repo{Platform: "ado", Org: "acme", Project: "infra", ID: "id-" + name, Name: name}, Commit: "commit-" + name, Files: map[string][]byte{}}
	for p, b := range files {
		if !extract.Input(p) {
			t.Fatalf("fixture file %s would be skipped by the reader", p)
		}
		s.Files[p] = []byte(b)
	}
	return extract.Extract(s)
}

func check(t *testing.T, f extract.Facts, idx rules.Index, want []string, numGaps int) {
	t.Helper()
	findings, gaps, _ := rules.Assess(f, idx)
	if len(gaps) != numGaps {
		t.Errorf("want %d gaps, got %+v", numGaps, gaps)
	}
	var got []string
	for _, v := range findings {
		if v.Repo.Key() != f.Repo.Key() || v.Evidence == "" || v.Fix == "" || v.Name == "" || v.Exposure == nil || v.Line < 1 {
			t.Errorf("incomplete evidence %+v", v)
		}
		got = append(got, strings.Join([]string{v.Path, strings.TrimPrefix(v.Rule, "LJ-"), v.Subject, v.Severity}, " "))
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("multiset disagrees\ngot\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	again, missing, _ := rules.Assess(f, idx)
	if !reflect.DeepEqual(again, findings) || !reflect.DeepEqual(missing, gaps) {
		t.Error("non-reproducible judgment")
	}
}

// These independent synthetic snapshots keep private repository content
// outside the corpus. A digest covers both inputs and expected observations.
// Registry date grading has its own frozen HTTP fixtures in internal/registry.
func TestSyntheticParity(t *testing.T) {
	for name, digest := range map[string]string{
		"legacy":   "8af706e446f002c104e853e918f60ff189ae01d25f1660669e5412775b533b06",
		"reviewed": "cd46ddf565bd947c7feaf4a7a9b73966563748e87005aeb744d5a95b1d1bad46",
		"new":      "ba26440b202350444990c47657a007c9d15d266597453f8a2bd29e01cdcaee58",
		"manual":   "dc4c7cc016518049c6bb736b260e149658f4d3e1fc242580ea5fdf46782d22cb",
	} {
		t.Run(name, func(t *testing.T) {
			b, err := os.ReadFile("testdata/" + name + ".json")
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprintf("%x", sha256.Sum256(b)) != digest {
				t.Fatal("fixture changed, review before updating digest")
			}
			var tc struct {
				Files, Target     map[string]string
				Expected, Reverse []string
				Gaps              int
			}
			if err := json.Unmarshal(b, &tc); err != nil {
				t.Fatal(err)
			}
			f := snapshot(t, "caller", tc.Files)
			target := snapshot(t, "templates", tc.Target)
			idx := rules.Index{}
			for _, r := range f.Refs {
				if tc.Target != nil {
					idx[r] = rules.Resolution{Caller: f.Repo, Facts: &target}
				}
			}
			check(t, f, idx, tc.Expected, tc.Gaps)
			if tc.Reverse != nil {
				check(t, target, idx, tc.Reverse, 0)
			}
		})
	}
}
