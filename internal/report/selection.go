package report

import (
	"maps"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
)

// Filter restricts rows, never the scan decision. The result can be reordered
// independently of the input, including while a TUI search is in progress.
func Filter(r model.Report, q model.Filter) model.Report {
	if q == (model.Filter{}) {
		r.Findings = slices.Clone(r.Findings)
		return r
	}
	consumer := strings.ToLower(q.ConsumerOf)
	query := strings.ToLower(q.Text)
	rows := make([]model.Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if q.GatingOnly && !f.Gating() || q.Rule != "" && !strings.EqualFold(q.Rule, f.Rule) || q.Severity != "" && !strings.EqualFold(q.Severity, f.Severity) {
			continue
		}
		if q.Scope != "" && q.Scope != f.ReviewScope() {
			continue
		}
		if consumer != "" && !strings.Contains(strings.ToLower(dependency(f)), consumer) {
			continue
		}
		if query != "" {
			terms := []string{f.Repo.Label(), f.Path, f.Rule, f.Name, Subject(f), Title(f), f.Exposure["consumed"]}
			matchID := len(query) >= 8 && strings.HasPrefix(f.Fingerprint, query)
			if !matchID && !strings.Contains(strings.ToLower(strings.Join(terms, "\n")), query) {
				continue
			}
		}
		rows = append(rows, f)
	}
	r.Findings = rows
	next := selection(r)
	if r.Selection != nil {
		next.Filters = slices.Clone(r.Selection.Filters)
	}
	next.Filters = append(next.Filters, q)
	r.Selection = &next
	return r
}

func selection(r model.Report) model.Selection {
	s := model.Selection{Original: total(r.Summary), Selected: len(r.Findings), BySeverity: map[string]int{"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}}
	for _, f := range r.Findings {
		s.BySeverity[f.Severity]++
		if f.Gating() {
			s.Gating++
		}
	}
	return s
}

// ValidSelection checks the visible counts. Filters are a history for readers,
// never an instruction to rerun a query or to infer excluded findings.
func ValidSelection(r model.Report) bool {
	s := r.Selection
	if s == nil {
		return len(r.Findings) == total(r.Summary)
	}
	if len(s.Filters) == 0 || slices.Contains(s.Filters, model.Filter{}) {
		return false
	}
	expected := selection(r)
	return s.Original == expected.Original && s.Selected == expected.Selected && s.Gating == expected.Gating && maps.Equal(s.BySeverity, expected.BySeverity)
}
