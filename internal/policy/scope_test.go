package policy

import (
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
)

// For every gate, trust combination, baseline and preview flag, restricting the
// scope may only demote the unselected class. An invented display scope cannot waive risk.
func TestGateScopeProduct(t *testing.T) {
	cases := []struct {
		rule, category, execution string
		hygiene                   bool
	}{
		{"LJ-IMG-003", "", "", true}, {"LJ-IMG-002", "", "", true}, {"LJ-IMG-001", "pipeline", "", true},
		{"LJ-IMG-001", "terraform", "", false}, {"LJ-CORE-004", "", "", false}, {"LJ-TMPL-001", "", "", true},
		{"LJ-TMPL-005", "", "", true}, {"LJ-TMPL-001", "", "Terraform", false}, {"LJ-TMPL-005", "", "Terraform", false},
		{"LJ-PROV-006", "", "", false}, {"future-rule", "", "", false},
	}
	for _, c := range cases {
		f := model.Finding{Rule: c.rule, Scope: "hygiene", Exposure: map[string]string{"category": c.category, "execution": c.execution}}
		if c.hygiene {
			f.Scope = "terraform"
		}
		for _, scope := range []string{"", "all", "terraform", "hygiene"} {
			for _, threshold := range []string{"high", "medium", "low", "none"} {
				for _, severity := range []string{"HIGH", "MEDIUM", "LOW", "INFO"} {
					for _, baseline := range []string{"", "HIGH", "MEDIUM", "LOW", "INFO"} {
						for bits := range 32 {
							o := model.Options{GateScope: scope, FailOn: threshold, Preview: bits&1 != 0}
							decide := func(opts model.Options) (string, bool) {
								return Decide(severity, bits&2 != 0, opts, baseline, bits&4 != 0, bits&8 != 0, bits&16 != 0)
							}
							want, gate := decide(o)
							if scope == "terraform" && c.hygiene || scope == "hygiene" && !c.hygiene {
								want, gate = "reported", false
							}
							got, gating := decide(ForFinding(o, f))
							if want != got || gate != gating {
								t.Fatalf("%v %v %v %s %d => %q %v, want %q %v", c, o, severity, baseline, bits, got, gating, want, gate)
							}
						}
					}
				}
			}
		}
	}
}
