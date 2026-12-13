// Package verification exercises the real decision functions against independent
// tables derived from the v1 outcome contract.
package verification

import (
	"slices"
	"testing"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/policy"
)

func TestExitPrecedence(t *testing.T) {
	// Each row constrains a disjoint region of the seven-bit input space.
	// In particular, delivery is a process failure and cancellation wins.
	for bits := range 128 {
		usage, auth := bits&1 != 0, bits&2 != 0
		cancel, write := bits&4 != 0, bits&8 != 0
		complete, allow, gate := bits&16 != 0, bits&32 != 0, bits&64 != 0
		scan := !usage && !auth
		delivered := scan && !cancel && !write
		decisive := delivered && (complete || allow)
		want := map[int]bool{
			2:   usage,
			3:   !usage && auth,
			130: scan && cancel,
			5:   scan && !cancel && write,
			4:   delivered && !complete && !allow,
			1:   decisive && gate,
			0:   decisive && !gate,
		}
		got := policy.Exit(usage, auth, cancel, write, complete, allow, gate)
		if !want[got] {
			t.Fatalf("exit partition mismatch for %07b: got %d, allowed %v", bits, got, want)
		}
	}
}

func target(name, discovery string, count int) model.Target {
	return model.Target{Target: name, Discovery: discovery, Repos: model.Counts{Discovered: count}}
}

func read(name, id string) model.Coverage {
	return model.Coverage{Target: name, Repo: model.Repo{ID: id}, Read: "complete", Analysis: "complete"}
}

func TestEmptyInventoryAndLostRows(t *testing.T) {
	empty := target("A", "complete", 0)
	a, b := target("A", "complete", 1), target("B", "complete", 1)
	first, second := read("A", "one"), read("A", "two")
	overlap := read("B", "one")
	check := func(label string, targets []model.Target, rows []model.Coverage, want bool) {
		t.Helper()
		if got := policy.Complete(targets, rows); got != want {
			t.Errorf("%s: coverage = %t, want %t", label, got, want)
		}
	}
	check("terminal empty page", []model.Target{empty}, nil, true)
	check("lost terminal page", []model.Target{target("A", "incomplete", 0)}, nil, false)
	check("no target", nil, nil, false)
	check("negative inventory", []model.Target{target("A", "complete", -1)}, nil, false)
	check("duplicate target", []model.Target{empty, empty}, nil, false)
	check("lost row", []model.Target{a}, nil, false)
	check("unexpected row", []model.Target{empty}, []model.Coverage{first}, false)
	check("wrong target", []model.Target{a}, []model.Coverage{overlap}, false)
	both := []model.Target{a, b}
	check("overlapping targets", both, []model.Coverage{first, overlap}, true)
	check("wrong denominator", both, []model.Coverage{first, second}, false)
	two := []model.Target{target("A", "complete", 2)}
	check("distinct rows", two, []model.Coverage{second, first}, true)
	check("duplicate substitution", two, []model.Coverage{first, first}, false)
}

func TestCoverageProduct(t *testing.T) {
	type observation struct {
		discovery string
		row       model.Coverage
		complete  bool
	}
	var cases []observation
	for _, discovery := range []string{"complete", "incomplete", "failed", ""} {
		for _, state := range []string{"complete", "partial", "failed", "skipped", ""} {
			for _, analysis := range []string{"complete", "incomplete", "not-applicable", ""} {
				for faults := range 4 {
					row := model.Coverage{Read: state, Analysis: analysis}
					if faults&1 != 0 {
						row.Missing = []string{"main.tf"}
					}
					if faults&2 != 0 {
						row.Gaps = []model.Gap{{Kind: "parse"}}
					}
					good := state == "complete" && analysis == "complete"
					skip := state == "skipped" && analysis == "not-applicable"
					cases = append(cases, observation{discovery, row, discovery == "complete" && faults == 0 && (good || skip)})
				}
			}
		}
	}
	if len(cases) != 320 {
		t.Fatalf("coverage domain has %d cases, want 320", len(cases))
	}
	for _, a := range cases {
		for _, b := range cases {
			targets := []model.Target{target("A", a.discovery, 1), target("B", b.discovery, 1)}
			rows := []model.Coverage{a.row, b.row}
			rows[0].Target, rows[1].Target = "A", "B"
			rows[0].Repo.ID, rows[1].Repo.ID = "one", "two"
			want := a.complete && b.complete
			for range 2 {
				if got := policy.Complete(targets, rows); got != want {
					t.Fatalf("coverage product mismatch: got %t, want %t, targets %+v, rows %+v", got, want, targets, rows)
				}
				slices.Reverse(rows)
			}
		}
	}
}

type decision struct {
	disposition string
	gate        bool
}

var (
	reported   = decision{"reported", false}
	expired    = decision{"expired", true}
	suppressed = decision{"suppressed", false}
	accepted   = decision{"accepted", false}
	untrusted  = decision{"suppressed-untrusted", true}
	gating     = decision{"gating", true}
)

func TestDecisionProduct(t *testing.T) {
	// Columns are trusted matches (neither, active, expired, both).
	// Rows represent an untrusted match and/or a sufficient baseline.
	outcomes := [4][4]decision{
		{gating, suppressed, expired, expired},
		{untrusted, suppressed, expired, expired},
		{accepted, suppressed, expired, expired},
		{accepted, suppressed, expired, expired},
	}
	levels := []string{"", "INFO", "LOW", "MEDIUM", "HIGH"}
	thresholds := map[string]int{"low": 2, "medium": 3, "high": 4, "none": 5}
	count := 0
	for rank, severity := range levels {
		if rank == 0 {
			continue
		}
		for threshold, minimum := range thresholds {
			for previous, baseline := range levels {
				for bits := range 32 {
					count++
					preview := bits&8 != 0
					options := model.Options{FailOn: threshold, Preview: bits&16 != 0}
					want := reported
					if rank >= minimum && (!preview || options.Preview) {
						row := (bits & 4) >> 2
						if previous >= rank {
							row += 2
						}
						want = outcomes[row][bits&3]
					}
					d, gate := policy.Decide(severity, preview, options, baseline, bits&1 != 0, bits&2 != 0, bits&4 != 0)
					if (decision{d, gate}) != want {
						t.Fatalf("decision matrix mismatch for %s threshold=%s baseline=%q bits=%05b: got %s/%t, want %+v", severity, threshold, baseline, bits, d, gate, want)
					}
				}
			}
		}
	}
	if count != 2560 {
		t.Fatalf("decision domain has %d cases, want 2560", count)
	}
}

// A partial read still produces actionable findings. Allowing partial coverage
// never erases those findings and never changes the coverage bit.
func TestPartialDeadlineAndCancellation(t *testing.T) {
	row := read("A", "one")
	row.Read, row.Missing = "partial", []string{"missing.tf"}
	complete := policy.Complete([]model.Target{target("A", "complete", 1)}, []model.Coverage{row})
	d, gate := policy.Decide("HIGH", false, model.Options{FailOn: "high"}, "HIGH", true, true, true)
	if complete || d != "expired" || !gate {
		t.Fatalf("partial deadline: complete=%t, disposition=%s, gate=%t", complete, d, gate)
	}
	for _, tc := range []struct {
		allow, cancelled, failed bool
		code                     int
	}{
		{false, false, false, 4},
		{true, false, false, 1},
		{true, false, true, 5},
		{false, true, false, 130},
		{true, true, true, 130},
	} {
		if got := policy.Exit(false, false, tc.cancelled, tc.failed, complete, tc.allow, gate); got != tc.code {
			t.Fatalf("partial cancellation %+v: got %d", tc, got)
		}
	}
	if got := policy.Exit(false, false, false, false, complete, true, false); got != 0 {
		t.Fatalf("allowed partial without a gate: got %d, want 0", got)
	}
}
