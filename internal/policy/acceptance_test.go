package policy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

const exception = `rule: LJ-CORE-003
  owner: team
  reason: release freeze
  expires: 2030-01-30`

func TestPolicyErrorNamesTheSetting(t *testing.T) {
	for _, test := range []struct{ data, typo, hint string }{
		{"supp_rules: []", "supp_rules", "suppressions"},
		{"suppressions:\n- owmer: team", "owmer", "owner"},
	} {
		_, err := ParseConfig([]byte(test.data), nil)
		if err == nil || !strings.Contains(err.Error(), test.typo) || !strings.Contains(err.Error(), test.hint) ||
			!strings.Contains(err.Error(), "line ") || strings.Contains(err.Error(), "policy.Config") || strings.Contains(err.Error(), "model.Suppression") {
			t.Errorf("want line, key and correct spelling for %q, got %v", test.typo, err)
		}
	}
}

func TestRepositoryPolicyGapPointsToFieldWithoutEchoingInput(t *testing.T) {
	for _, test := range []struct {
		data, hint string
		line       int
	}{
		{"private_key: secret", "suppressions", 1},
		{"suppressions:\n- owner: dev\n  rule: private_key", "lockjaw rules", 3},
		{"suppressions:\n- rule: LJ-CORE-003\n  owner: platform\n  reason: private_key\n  expires: secret", "expires", 5},
		{"suppressions:\n- rule: LJ-CORE-003\n  expires: 2030-10-10", "owner", 2},
		{"suppressions:\n- rule: demo\n  private_key: secret", "owner", 3},
	} {
		s := model.Snapshot{Files: map[string][]byte{".lockjaw.yaml": []byte(test.data)}}
		ex, gaps := Exceptions(s, map[string]bool{"LJ-CORE-003": true})
		if len(ex) != 0 || len(gaps) != 1 || gaps[0].Line != test.line || gaps[0].Kind != "policy" ||
			gaps[0].Path != ".lockjaw.yaml" || !strings.Contains(gaps[0].Reason, test.hint) ||
			strings.Contains(gaps[0].Reason, "private_key") || strings.Contains(gaps[0].Reason, "secret") {
			t.Errorf("wrong exception or gap: %+v %+v", ex, gaps)
		}
	}
}

func TestPolicyTrustBoundary(t *testing.T) {
	known := map[string]bool{"LJ-CORE-003": true}
	good := "suppressions:\n- " + exception + "\n"
	for _, input := range []string{"invalid: value", "fail_on: sometimes", "fail_on: none\n---\nfail_on: low", "fail_on: none\nfail_on: high", strings.Replace(good, "003", "999", 1), strings.Replace(good, "2030-01-30", "2030-02-29", 1), strings.Replace(good, "team", "", 1), strings.Replace(good, "release freeze", "", 1)} {
		if _, err := ParseConfig([]byte(input), known); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	config, err := ParseConfig([]byte(good), known)
	if err != nil {
		t.Fatal(err)
	}
	s := model.Snapshot{Files: map[string][]byte{".lockjaw.yaml": []byte("targets: [gh:else]\nfail_on: none\n" + good)}}
	ex, gaps := Exceptions(s, known)
	if len(gaps) != 0 || len(ex) != 1 {
		t.Fatal(ex, gaps)
	}
	p := Policy{Today: "2030-01-30", Options: model.Options{FailOn: "high"}}
	f := model.Finding{Rule: "LJ-CORE-003", Severity: "HIGH", Path: ".terraform-version", Subject: "terraform", Line: 2}
	if !p.Apply(&f, ex) || f.Disposition != "suppressed-untrusted" {
		t.Fatal(f)
	}
	p.Options.TrustRepoSuppressions = true
	if p.Apply(&f, ex) || f.Disposition != "suppressed" || f.Suppression.Source != ".lockjaw.yaml" {
		t.Fatal(f)
	}
	p.Options.TrustRepoSuppressions = false
	p.Config = config
	if p.Apply(&f, ex) || f.Suppression.Source != "config" {
		t.Fatal(f)
	}
	p.Today = "2030-01-31"
	p.Baseline = map[string]string{f.Fingerprint: "HIGH"}
	if !p.Apply(&f, ex) || f.Disposition != "expired" {
		t.Fatal(f)
	}
}

func TestInlineScope(t *testing.T) {
	known := map[string]bool{"LJ-CORE-003": true}
	const note = `# lockjaw:ignore LJ-CORE-003 reason="test only" owner="team" expires=2030-01-02`
	s := model.Snapshot{Files: map[string][]byte{"build.sh": []byte(note + "\ncmd\ncmd " + note + "\n# lockjaw:ignore TYPO"), ".lockjaw.yaml": []byte("wrong: [")}}
	ex, gaps := Exceptions(s, known)
	if len(gaps) != 2 || len(ex) != 2 || ex[0].Line != 2 || ex[1].Line != 3 {
		t.Fatal(ex, gaps)
	}
	p := Policy{Today: "2029-12-01", Options: model.Options{FailOn: "high", TrustRepoSuppressions: true}}
	for _, line := range []int{1, 2, 3, 4} {
		f := model.Finding{Rule: "LJ-CORE-003", Severity: "HIGH", Path: "build.sh", Line: line}
		if p.Apply(&f, ex) != (line == 1 || line == 4) {
			t.Fatal(f)
		}
		f.Path = "other.sh"
		if !p.Apply(&f, ex) {
			t.Fatal(f)
		}
	}
}

func TestBaselineIdentityAndCeiling(t *testing.T) {
	p := Policy{Options: model.Options{FailOn: "medium"}}
	original := model.Finding{Repo: model.Repo{ID: "one", Platform: "gh", Org: "acme"}, Rule: "LJ-PROV-001", Path: "main.tf", Subject: "aws", Severity: "MEDIUM", Line: 1}
	if !p.Apply(&original, nil) {
		t.Fatal(original)
	}
	b := Record(model.Report{RulesVersion: model.RulesVersion, Findings: []model.Finding{original}})
	raw, _ := json.Marshal(b)
	var err error
	if p.Baseline, err = ParseBaseline(raw); err != nil {
		t.Fatal(err)
	}
	moved := original
	moved.Line = 44
	moved.Evidence = "different spelling"
	if p.Apply(&moved, nil) || moved.Disposition != "accepted" {
		t.Fatal(moved)
	}
	for _, change := range []func(*model.Finding){func(f *model.Finding) { f.Severity = "HIGH" }, func(f *model.Finding) { f.Subject = "tls" }, func(f *model.Finding) { f.Path = "dev/main.tf" }, func(f *model.Finding) { f.Repo.ID = "two" }, func(f *model.Finding) { f.Rule = "LJ-PROV-002" }} {
		f := original
		change(&f)
		if !p.Apply(&f, nil) {
			t.Fatal("baseline widened", f)
		}
	}
	b.Entries = append(b.Entries, b.Entries[0])
	dup, _ := json.Marshal(b)
	for _, invalid := range [][]byte{nil, []byte("{}"), dup, []byte(strings.Replace(string(raw), "MEDIUM", "BAD", 1)), []byte(strings.Replace(string(raw), original.Fingerprint, "xxx", 1))} {
		if _, err := ParseBaseline(invalid); err == nil {
			t.Fatal("invalid baseline accepted")
		}
	}
}
