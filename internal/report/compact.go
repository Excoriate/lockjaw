package report

import (
	"fmt"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/charmbracelet/x/ansi"
)

// Keep a finding on a single line. Never truncate a path that someone may
// paste into a ticket or an editor.
func compact(r model.Report) string {
	var b strings.Builder
	// Use a short name only when it identifies a single repository.
	names := make(map[string]string)
	for _, f := range r.Findings {
		name := f.Repo.Name
		key := f.Repo.Key()
		if previous, ok := names[name]; ok && previous != key {
			key = ""
		}
		names[name] = key
	}
	label := func(repo model.Repo) string {
		if repo.Name == "" || names[repo.Name] == "" {
			return repo.Label()
		}
		return repo.Name
	}
	width := len("REPOSITORY")
	for _, f := range r.Findings {
		width = max(width, min(48, ansi.StringWidth(Text(label(f.Repo)))))
	}
	row := func(level, rule, repo, path string) {
		clean := Text(repo)
		fmt.Fprintf(&b, "%-6s  %-12s  %s%s  %s\n", Text(level), Text(rule), clean, strings.Repeat(" ", max(0, width-ansi.StringWidth(clean))), Text(path))
	}
	row("LEVEL", "RULE", "REPOSITORY", "FILE:LINE")
	for _, f := range r.Findings {
		row(f.Severity, f.Rule, label(f.Repo), location(f.Path, f.Line))
	}
	fmt.Fprintf(&b, "\nShowing %d of %d findings.\n", len(r.Findings), total(r.Summary))
	b.WriteString(Summary(r))
	return b.String()
}
