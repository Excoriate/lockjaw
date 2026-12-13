package report

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/links"
	"github.com/Excoriate/lockjaw/internal/model"
)

// Tickets renders drafts only. Each draft can leave the document on its own,
// so it carries the scan decision and the limits of the selected evidence.
func Tickets(r model.Report, owner string) ([]byte, error) {
	if strings.TrimSpace(owner) == "" {
		owner = "Unassigned"
	}
	var out strings.Builder
	groups := map[string][]model.Finding{}
	var keys []string
	pairs := pairedChecks(r.Findings)
	for i, f := range r.Findings {
		k := changeKey(r.Findings, pairs, i)
		if len(groups[k]) == 0 {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], f)
	}
	fmt.Fprintf(&out, "# Remediation tickets\n\nChanges %d · Selected findings %d\n\n", len(keys), len(r.Findings))
	if len(keys) == 0 {
		writeDecision(&out, r)
	}
	slices.Sort(keys)
	index := links.New(r)
	for _, key := range keys {
		rows := groups[key]
		slices.SortStableFunc(rows, model.Compare)
		fmt.Fprintf(&out, "## %s\n\n**Owner** %s\n\n", span(key), span(owner))
		writeDecision(&out, r)
		out.WriteString("\n### Evidence\n\n")
		fixes := []string{}
		for _, f := range rows {
			loc := span(location(f.Path, f.Line))
			if url := index.File(f); url != "" {
				loc += " [Open source](<" + url + ">)"
			}
			fmt.Fprintf(&out, "- %s %s %s · %s · %s · %s\n", span(f.Rule), span(f.Severity), span(Title(f)), loc, span(Subject(f)), span(labels(f)))
			if reason := Reason(f); reason != "" {
				fmt.Fprintf(&out, "  - Grade %s\n", span(reason))
			}
			if f.Evidence != "" {
				fmt.Fprintf(&out, "  - Evidence %s\n", span(f.Evidence))
			}
			if !slices.Contains(fixes, f.Fix) {
				fixes = append(fixes, f.Fix)
			}
		}
		out.WriteString("\n### Fix\n\n")
		for _, fix := range fixes {
			fmt.Fprintf(&out, "- [ ] %s\n", span(fix))
		}
		out.WriteString("\n### Verify\n\n- [ ] Review the change and run the same scan against the updated revision.\n- [ ] Compare both full reports with `lockjaw diff before.json after.json`. Resolve any coverage gaps before closing.\n\n")
	}
	return []byte(out.String()), nil
}

func writeDecision(out *strings.Builder, r model.Report) {
	for line := range strings.Lines(Summary(r)) {
		fmt.Fprintf(out, "- %s\n", span(strings.TrimSpace(line)))
	}
}
