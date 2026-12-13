package report

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/links"
	"github.com/Excoriate/lockjaw/internal/model"
)

// Owners maps normalized repository labels to the team reviewing a change.
type Owners struct {
	Default string
	ByRepo  map[string]string
}

// TicketPage uses the same group order as a brief. A page never splits a
// change. A zero limit exports every group from the requested offset.
func TicketPage(r model.Report, owners Owners, by string, offset, limit int) ([]byte, error) {
	if (by != "change" && by != "repo") || offset < 0 || limit < 0 {
		return nil, errors.New("use --group-by change or repo and nonnegative offsets and limits")
	}
	var out strings.Builder
	groups, _ := rankedGroups(r.Findings, by)
	start := min(offset, len(groups))
	stop := len(groups)
	if limit > 0 {
		stop = start + min(limit, len(groups)-start)
	}
	fmt.Fprintf(&out, "# Remediation tickets\n\nShowing %d of %d tickets · offset %d · Selected findings %d\n\n", stop-start, len(groups), offset, len(r.Findings))
	if stop < len(groups) {
		fmt.Fprintf(&out, "Next page `--group-by %s --offset %d --limit %d`\n\n", by, stop, limit)
	}
	out.WriteString("**Full scan**\n\n")
	writeDecision(&out, r)
	out.WriteByte('\n')
	state := "complete"
	if !r.Summary.CoverageComplete {
		state = "incomplete"
	}
	index := links.New(r)
	for _, g := range groups[start:stop] {
		slices.SortStableFunc(g.indices, func(a, b int) int { return model.Compare(r.Findings[a], r.Findings[b]) })
		severity := map[string]int{}
		for _, i := range g.indices {
			severity[r.Findings[i].Severity]++
		}
		owner := cmp.Or(owners.ByRepo[callerKey(g.first.Repo.Label())], strings.TrimSpace(owners.Default), "Unassigned")
		fmt.Fprintf(&out, "## %s\n\n**Owner** %s", span(g.Key), span(owner))
		if repo := g.first.Repo; repo.Project != "" {
			fmt.Fprintf(&out, " · **Project** %s", span(repo.Project))
		} else if repo.Org != "" {
			fmt.Fprintf(&out, " · **Organization** %s", span(repo.Org))
		}
		noun := "findings"
		if g.Count == 1 {
			noun = "finding"
		}
		fmt.Fprintf(&out, "\n\n**Ticket** %d %s · %d gating · %d HIGH · %d MEDIUM · %d LOW · %d INFO  \n", g.Count, noun, g.Gating, severity["HIGH"], severity["MEDIUM"], severity["LOW"], severity["INFO"])
		fmt.Fprintf(&out, "**Scan** Coverage %s · exit %d\n", state, r.Summary.ExitCode)
		out.WriteString("\n### Evidence\n\n")
		fixes := []string{}
		for _, i := range g.indices {
			f := r.Findings[i]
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
			if via := f.Exposure["consumed"]; via != "" {
				fmt.Fprintf(&out, "  - Source %s\n", span(via))
			}
			if f.Suppression != nil {
				fmt.Fprintf(&out, "  - Policy %s\n", span(acceptance(f.Suppression)))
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
