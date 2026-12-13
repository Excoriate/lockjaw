package verification

import (
	"encoding/json"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/policy"
)

func sample() model.Finding {
	return model.Finding{
		Repo: model.Repo{Platform: "gh", Org: "org", ID: "77", Name: "demo"},
		Rule: "LJ-PROV-001", Path: "main.tf", Subject: "example/provider",
		Line: 3, Severity: "HIGH",
	}
}

func TestTrustAndExpiry(t *testing.T) {
	f := sample()
	known := map[string]bool{f.Rule: true}
	doc := []byte(`fail_on: none
suppressions:
  - rule: LJ-PROV-001
    reason: waiting for review
    owner: build
    expires: "2026-03-01"
`)
	config, err := policy.ParseConfig(doc, known)
	if err != nil {
		t.Fatal(err)
	}
	fromRepo, gaps := policy.Exceptions(model.Snapshot{Files: map[string][]byte{".lockjaw.yaml": doc}}, known)
	if len(fromRepo) != 1 || len(gaps) != 0 {
		t.Fatalf("repository exception parse: %v, gaps %v", fromRepo, gaps)
	}
	comment := []byte("\n" + `# lockjaw:ignore LJ-PROV-001 reason="maintenance" owner="build" expires=2026-03-01`)
	inline, gaps := policy.Exceptions(model.Snapshot{Files: map[string][]byte{"main.tf": comment}}, known)
	if len(inline) != 1 || len(gaps) != 0 || inline[0].Line != f.Line {
		t.Fatalf("inline exception scope: %v, gaps %v", inline, gaps)
	}

	for _, date := range []struct {
		day  string
		want decision
	}{
		{"2026-02-28", suppressed},
		{"2026-03-01", suppressed},
		{"2026-03-02", expired},
	} {
		for _, tc := range []struct {
			source string
			cfg    policy.Config
			repo   []policy.Exception
			trust  bool
			want   decision
		}{
			{"config", config, nil, false, date.want},
			{"repository", policy.Config{}, fromRepo, false, untrusted},
			{"trusted repository", policy.Config{}, fromRepo, true, date.want},
			{"inline", policy.Config{}, inline, false, untrusted},
			{"trusted inline", policy.Config{}, inline, true, date.want},
		} {
			p := policy.Policy{Config: tc.cfg, Today: date.day, Options: model.Options{FailOn: "high", TrustRepoSuppressions: tc.trust}}
			got := f
			gate := p.Apply(&got, tc.repo)
			if (decision{got.Disposition, gate}) != tc.want {
				t.Fatalf("trust boundary mismatch (%s on %s): got %s/%t, want %+v", tc.source, date.day, got.Disposition, gate, tc.want)
			}
		}
	}
	other := f
	other.Line++
	p := policy.Policy{Today: "2026-03-01", Options: model.Options{FailOn: "high", TrustRepoSuppressions: true}}
	if !p.Apply(&other, inline) || other.Disposition != "gating" {
		t.Fatal("inline exception escaped its line")
	}
}

func TestPreviewBaselineAndDeadline(t *testing.T) {
	p := policy.Policy{Today: "2026-03-01", Options: model.Options{FailOn: "low"}}
	preview := sample()
	preview.Preview, preview.Severity = true, "MEDIUM"
	if p.Apply(&preview, nil) || preview.Disposition != "reported" {
		t.Fatal("preview was gated without opt-in")
	}
	b := policy.Record(model.Report{RulesVersion: "1.0.0", Findings: []model.Finding{preview}})
	if len(b.Entries) != 1 || b.Entries[0].RulesVersion != "1.0.0" {
		t.Fatalf("preview missing from baseline: %+v", b)
	}
	data, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	p.Baseline, err = policy.ParseBaseline(data)
	if err != nil {
		t.Fatal(err)
	}
	moved := sample()
	moved.Severity, moved.Line = "MEDIUM", 100
	if p.Apply(&moved, nil) || moved.Disposition != "accepted" || moved.Fingerprint != preview.Fingerprint {
		t.Fatal("graduated preview at a different line lost equal-severity acceptance")
	}
	higher := sample()
	if !p.Apply(&higher, nil) || higher.Disposition != "gating" || higher.Fingerprint != preview.Fingerprint {
		t.Fatal("severity escalation hid behind the baseline")
	}
	for _, change := range []func(*model.Finding){
		func(f *model.Finding) { f.Repo.ID = "78" },
		func(f *model.Finding) { f.Path = "other.tf" },
		func(f *model.Finding) { f.Rule = "LJ-PROV-002" },
		func(f *model.Finding) { f.Subject = "other/provider" },
	} {
		f := moved
		change(&f)
		if !p.Apply(&f, nil) || f.Fingerprint == preview.Fingerprint {
			t.Fatalf("baseline escaped its identity: %+v", f)
		}
	}
	active := model.Suppression{Rule: moved.Rule, Source: "config", Expires: "2026-03-01"}
	past := model.Suppression{Rule: moved.Rule, Source: "config", Expires: "2026-02-28"}
	for _, order := range [][]model.Suppression{{past, active}, {active, past}} {
		p.Config.Suppressions = order
		f := moved
		if !p.Apply(&f, nil) || f.Disposition != "expired" || f.Suppression == nil || f.Suppression.Expires != past.Expires {
			t.Fatal("trusted deadline masked by baseline or active exception")
		}
	}
}
