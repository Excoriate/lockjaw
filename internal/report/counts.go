package report

import (
	"fmt"

	"github.com/Excoriate/lockjaw/internal/model"
)

type CoverageCounts struct {
	PinOnly             int `json:"pin_only,omitempty"`
	NoInputs            int `json:"no_inputs,omitempty"`
	Targets             int `json:"targets"`
	DiscoveryIncomplete int `json:"discovery_incomplete"`
	Complete            int `json:"read_complete"`
	Partial             int `json:"read_partial"`
	Skipped             int `json:"skipped"`
	Failed              int `json:"failed"`
	AnalysisIncomplete  int `json:"analysis_incomplete"`
}

func Coverage(r model.Report) CoverageCounts {
	n := CoverageCounts{Targets: len(r.Targets)}
	for _, d := range r.Dependencies {
		if d.Status == "pin-only" {
			n.PinOnly++
		}
	}
	for _, t := range r.Targets {
		if t.Discovery != "complete" {
			n.DiscoveryIncomplete++
		}
	}
	for _, c := range r.Coverage {
		if c.NoInputs {
			n.NoInputs++
		}
		switch c.Read {
		case "complete":
			n.Complete++
		case "partial":
			n.Partial++
		case "skipped":
			n.Skipped++
		case "failed":
			n.Failed++
		}
		if c.Analysis == "incomplete" {
			n.AnalysisIncomplete++
		}
	}
	return n
}

func (n CoverageCounts) PinNotice() string {
	if n.PinOnly == 0 {
		return ""
	}
	return fmt.Sprintf("Action steps checked by pin only · %d · Code not fetched", n.PinOnly)
}
