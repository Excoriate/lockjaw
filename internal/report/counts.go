package report

import "github.com/Excoriate/lockjaw/internal/model"

type CoverageCounts struct {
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
