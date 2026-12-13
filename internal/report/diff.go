package report

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
)

type diffResult struct {
	ExitCode int            `json:"exit_code"`
	Compared int            `json:"compared_repositories"`
	Reason   string         `json:"reason,omitempty"`
	Schema   string         `json:"schema"`
	Before   model.Summary  `json:"before"`
	After    model.Summary  `json:"after"`
	Counts   map[string]int `json:"counts"`
	Rows     []diffRow      `json:"rows"`
}

type diffRow struct {
	Status      string       `json:"status"`
	Reason      string       `json:"reason,omitempty"`
	Repository  string       `json:"repository"`
	Rule        string       `json:"rule"`
	Path        string       `json:"path"`
	Subject     string       `json:"subject"`
	Fingerprint string       `json:"fingerprint"`
	Before      *observation `json:"before,omitempty"`
	After       *observation `json:"after,omitempty"`
}

type observation struct {
	Count       int    `json:"count"`
	Line        int    `json:"line,omitempty"`
	Severity    string `json:"severity,omitempty"`
	Disposition string `json:"disposition,omitempty"`
	Ref         string `json:"ref,omitempty"`
	Assumed     bool   `json:"assumed,omitempty"`
	Contingent  bool   `json:"contingent,omitempty"`
}

type readAt struct{ repo, target string }

// Complete evidence in another project or a different target cannot establish
// absence. A gap in one repository does not invalidate its readable neighbours.
func observed(r model.Report) (map[readAt]bool, map[string]bool) {
	complete := make(map[string]bool)
	for _, t := range r.Targets {
		complete[t.Target] = t.Discovery == "complete"
	}
	reads := make(map[readAt]bool)
	for _, c := range r.Coverage {
		if c.Target == "" || !complete[c.Target] || c.Repo.ID == "" {
			continue
		}
		if c.NoInputs || c.Read != "complete" || c.Analysis != "complete" || len(c.Gaps) > 0 || len(c.Missing) > 0 {
			continue
		}
		reads[readAt{c.Repo.Key(), c.Target}] = true
	}
	return reads, complete
}

func (d *diffResult) checkCoverage(before, after model.Report) map[string]bool {
	left, oldTargets := observed(before)
	right, newTargets := observed(after)
	shared := map[string]bool{}
	for point := range left {
		if right[point] {
			shared[point.repo] = true
		}
	}
	d.Compared = len(shared)
	switch {
	case d.Before.ExitCode == 3 || d.After.ExitCode == 3:
		d.ExitCode, d.Reason = 3, "authentication failed"
	case d.Before.ExitCode == 130 || d.After.ExitCode == 130:
		d.ExitCode, d.Reason = 130, "scan interrupted"
	case !d.Before.CoverageComplete || !d.After.CoverageComplete:
		d.ExitCode, d.Reason = 4, "incomplete scan coverage"
	case len(shared) == 0:
		d.ExitCode, d.Reason = 4, "no fully analyzed repository under a shared target"
	case !maps.Equal(left, right) || !maps.Equal(oldTargets, newTargets):
		d.ExitCode, d.Reason = 4, "different repositories or targets were analyzed"
	default:
		d.ExitCode = d.After.ExitCode
	}
	return shared
}

func observe(previous *observation, f model.Finding) *observation {
	if previous != nil {
		return &observation{Count: previous.Count + 1}
	}
	return &observation{Count: 1, Line: f.Line, Severity: f.Severity, Disposition: f.Disposition,
		Ref: f.Exposure["ref"], Assumed: f.Exposure["assumed"] == "true", Contingent: f.Exposure["contingent"] == "true"}
}

func (row *diffRow) classify(observedBoth bool) {
	a, b := row.Before, row.After
	switch {
	case a != nil && a.Count > 1 || b != nil && b.Count > 1:
		row.Status, row.Reason = "unverified", "duplicate finding identity"
	case !observedBoth || row.Reason != "":
		row.Status = "unverified"
		row.Reason = cmp.Or(row.Reason, "no shared target with complete coverage for this repository")
	case a == nil:
		row.Status = "new"
	case b == nil:
		row.Status = "fixed"
	case a.Severity != b.Severity:
		row.Status, row.Reason = "changed", "severity"
	case a.Disposition != b.Disposition:
		row.Status, row.Reason = "changed", "disposition"
	case a.Ref != b.Ref:
		row.Status, row.Reason = "changed", "reference"
	case a.Assumed != b.Assumed || a.Contingent != b.Contingent:
		row.Status, row.Reason = "changed", "assurance"
	default:
		row.Status = "unchanged"
	}
}

// Match the fields used for the baseline fingerprint. Neither a line move nor
// a gate change resolves a finding. Do not silently overwrite repeated rows.
func (d *diffResult) compareFindings(before, after model.Report) {
	shared := d.checkCoverage(before, after)
	type identity struct{ repo, rule, path, subject string }
	pairs := make(map[identity]*diffRow)
	for side, r := range []model.Report{before, after} {
		for _, f := range r.Findings {
			id := identity{f.Repo.Key(), f.Rule, f.Path, f.Subject}
			row := pairs[id]
			if row == nil {
				row = &diffRow{Rule: f.Rule, Path: f.Path, Subject: f.Subject, Fingerprint: f.Fingerprint}
				pairs[id] = row
			}
			row.Repository = f.Repo.Label()
			if f.Partial {
				row.Reason = "partial read"
			}
			if row.Fingerprint != f.Fingerprint {
				row.Reason = "inconsistent fingerprint"
			}
			if side == 0 {
				row.Before = observe(row.Before, f)
			} else {
				row.After = observe(row.After, f)
			}
		}
	}
	d.Rows = make([]diffRow, 0, len(pairs))
	for id, row := range pairs {
		// Consumer-driven findings depend on which other repositories were read.
		if id.rule == "LJ-PROV-009" && d.Reason != "" {
			row.Reason = "incomplete comparison of consumer repositories"
		}
		row.classify(shared[id.repo])
		d.Rows = append(d.Rows, *row)
		d.Counts[row.Status]++
	}
	if d.Counts["unverified"] > 0 && d.Reason == "" {
		d.ExitCode, d.Reason = 4, "some finding identities could not be verified"
	}
	order := map[string]int{"new": 0, "changed": 1, "fixed": 2, "unverified": 3, "unchanged": 4}
	slices.SortFunc(d.Rows, func(a, b diffRow) int {
		return cmp.Or(
			cmp.Compare(order[a.Status], order[b.Status]),
			cmp.Compare(a.Repository, b.Repository),
			cmp.Compare(a.Path, b.Path),
			cmp.Compare(a.Rule, b.Rule),
			cmp.Compare(a.Subject, b.Subject),
			cmp.Compare(a.Fingerprint, b.Fingerprint),
		)
	})
}

// Diff compares two full reports offline. The original scan decisions remain
// visible even when only some repositories were comparable.
func Diff(before, after model.Report, jsonOutput bool) ([]byte, int, error) {
	for _, r := range []model.Report{before, after} {
		if r.Selection != nil || len(r.Findings) != total(r.Summary) {
			return nil, 2, errors.New("diff requires two complete JSON exports. Save each scan with -f json -o FILE without display filters")
		}
	}
	if before.RulesVersion == "" || before.ExtractorVersion == "" || before.RulesVersion != after.RulesVersion || before.ExtractorVersion != after.ExtractorVersion {
		return nil, 2, errors.New("diff requires matching rule and extractor versions. Rescan both revisions with the same Lockjaw build")
	}
	if before.Options.CompromiseWindow != after.Options.CompromiseWindow {
		return nil, 2, errors.New("diff requires the same --compromise-window in both scans")
	}
	// A threshold or scope change can make unchanged code pass. Compare
	// effective settings so older reports with an implicit all scope work.
	a, b := before.Options, after.Options
	a.GateScope, b.GateScope = cmp.Or(a.GateScope, "all"), cmp.Or(b.GateScope, "all")
	if a.AcceptanceDigest != b.AcceptanceDigest {
		return nil, 2, errors.New("diff requires matching gates. Rescan both revisions with the same baseline and trusted suppressions")
	}
	if a != b {
		return nil, 2, fmt.Errorf("diff requires matching gates. Rescan with the same settings. Before %s. After %s", gateSettings(a), gateSettings(b))
	}
	d := diffResult{Schema: "lockjaw/diff/v1", Before: before.Summary, After: after.Summary,
		Counts: map[string]int{"new": 0, "changed": 0, "fixed": 0, "unchanged": 0, "unverified": 0}}
	d.compareFindings(before, after)
	if jsonOutput {
		data, err := json.Marshal(d)
		return append(data, '\n'), d.ExitCode, err
	}
	return []byte(d.text()), d.ExitCode, nil
}

func gateSettings(o model.Options) string {
	return fmt.Sprintf("--fail-on %s --gate-scope %s --preview=%t --allow-partial=%t --trust-repo-suppressions=%t --require-inputs=%t",
		Text(o.FailOn), Text(o.GateScope), o.Preview, o.AllowPartial, o.TrustRepoSuppressions, o.RequireInputs)
}

func (d diffResult) text() string {
	var b strings.Builder
	c := d.Counts
	fmt.Fprintf(&b, "%d new  ·  %d changed  ·  %d fixed  ·  %d unchanged  ·  %d unverified\n", c["new"], c["changed"], c["fixed"], c["unchanged"], c["unverified"])
	scan := func(label string, s model.Summary) {
		state := "complete"
		if !s.CoverageComplete {
			state = "incomplete"
		}
		fmt.Fprintf(&b, "%-6s  %d findings  ·  %d gating  ·  coverage %s  ·  exit %d\n", label, total(s), s.Gating, state, s.ExitCode)
	}
	scan("Before", d.Before)
	scan("After", d.After)
	fmt.Fprintf(&b, "Diff    Repositories compared %d  ·  exit %d", d.Compared, d.ExitCode)
	if d.Reason != "" {
		fmt.Fprintf(&b, "  ·  %s", d.Reason)
	}
	b.WriteByte('\n')
	const limit = 20
	for i, r := range d.Rows {
		if r.Status == "unchanged" {
			break
		}
		if i == limit {
			fmt.Fprintf(&b, "Showing %d changes or gaps. Use -f json for every row.\n", limit)
			break
		}
		state := cmp.Or(r.After, r.Before)
		detail := state.Severity
		switch r.Status {
		case "unverified":
			detail = r.Reason
		case "changed":
			switch r.Reason {
			case "severity":
				detail = r.Before.Severity + " → " + r.After.Severity
			case "disposition":
				detail = r.Before.Disposition + " → " + r.After.Disposition
			default:
				detail = r.Reason + " changed"
			}
		}
		fmt.Fprintf(&b, "%-10s  %s  %s  %s  %s  ·  %s\n", r.Status, Text(r.Rule), Text(r.Repository), location(r.Path, state.Line), Text(r.Subject), Text(detail))
	}
	return b.String()
}
