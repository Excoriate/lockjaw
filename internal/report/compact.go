package report

import (
	"fmt"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/charmbracelet/x/ansi"
)

// Copyable rows retain their identity even when a filter hides a second
// project with the same repository name. Padding is bounded, data is not.
func compact(r model.Report, rowsOnly bool) string {
	var b strings.Builder
	width, fileWidth := len("REPOSITORY"), len("FILE:LINE")
	for _, f := range r.Findings {
		width = max(width, min(48, ansi.StringWidth(Text(f.Repo.Label()))))
		fileWidth = max(fileWidth, min(48, ansi.StringWidth(location(f.Path, f.Line))))
	}
	pad := func(s string, n int) string {
		return s + strings.Repeat(" ", max(0, n-ansi.StringWidth(s)))
	}
	row := func(level, rule, repo, file, subject string) {
		fmt.Fprintf(&b, "%-6s  %-12s  %s  %s  %s\n", Text(level), Text(rule), pad(Text(repo), width), pad(file, fileWidth), Text(subject))
	}
	if !rowsOnly {
		row("LEVEL", "RULE", "REPOSITORY", "FILE:LINE", "SUBJECT")
	}
	for _, f := range r.Findings {
		subject := Subject(f)
		if reason := Reason(f); reason != "" {
			subject += "  ·  " + reason
		}
		if via := f.Exposure["consumed"]; via != "" {
			subject += "  via " + via
		}
		if f.Exposure["assumed"] == "true" {
			subject += "  [assumed]"
		}
		row(f.Severity, f.Rule, f.Repo.Label(), location(f.Path, f.Line), subject)
	}
	if rowsOnly {
		return b.String()
	}
	fmt.Fprintf(&b, "\nShowing %d of %d findings.\n", len(r.Findings), total(r.Summary))
	b.WriteString(Summary(r))
	return b.String()
}

// Keep the raw dependency identity stable for baselines and suppressions.
func Subject(f model.Finding) string {
	if ref := f.Exposure["ref"]; f.Rule == "LJ-MOD-001" && ref != "" {
		return f.Subject + "?ref=" + ref
	}
	return f.Subject
}
