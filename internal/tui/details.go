package tui

import (
	"cmp"
	"fmt"
	"image/color"
	"maps"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/report"
	"github.com/Excoriate/lockjaw/internal/rules"
	"github.com/charmbracelet/x/ansi"
)

func where(path string, line int) string {
	if line > 0 {
		return fmt.Sprintf("%s:%d", path, line)
	}
	return path
}

func (m *screen) heading() string {
	i, n := m.position()
	switch {
	case n == 0:
		return m.label("Scan overview", white)
	case !m.ledger:
		f := m.rows[i]
		return m.label(report.Text(f.Rule), shade(f.Severity)) + m.text("   "+report.Text(f.Disposition))
	case i < len(m.result.Targets):
		t := m.result.Targets[i]
		return m.label("Discovery", white) + m.label("  "+report.Text(t.Discovery), shade(t.Discovery))
	default:
		c := m.coverage[i-len(m.result.Targets)]
		return m.label("Read", white) + m.label("  "+report.Text(c.Read), shade(c.Read))
	}
}

func (m *screen) details(w int) []string {
	var rows []string
	line := func(s string, fg color.Color, bold bool) {
		for part := range strings.SplitSeq(report.Wrap(report.Text(s), w), "\n") {
			rows = append(rows, m.paint(part, fg, ink, bold))
		}
	}
	section := func(s string) {
		rows = append(rows, "", m.label(s, teal))
	}
	field := func(k, v string) {
		if v == "" {
			return
		}
		key := report.Text(k)
		label := m.text(pad(key, max(12, ansi.StringWidth(key)+2)))
		inset := ansi.StringWidth(label)
		if inset > w/2 {
			line(key, muted, false)
			label = m.text("  ")
			inset = 2
		}
		for part := range strings.SplitSeq(report.Wrap(report.Text(v), w-inset), "\n") {
			rows = append(rows, label+m.paint(part, white, ink, false))
			label = m.text(strings.Repeat(" ", inset))
		}
	}
	i, n := m.position()
	switch {
	case n == 0:
		if !m.ready {
			line("Fetching evidence from the selected repositories.", white, false)
			section("LIVE COVERAGE")
			line("Press c to inspect reads as they finish.", muted, false)
		} else if len(m.result.Findings) > 0 {
			line("Press esc to clear filters.", white, false)
		} else {
			line("This report contains no finding rows.", white, false)
			section("COVERAGE")
			line("Press c to check discovery, skipped repositories and analysis gaps.", muted, false)
		}
	case !m.ledger:
		f := m.rows[i]
		line(report.Title(f), white, true)
		line(where(f.Path, f.Line), muted, false)
		if m.detail {
			field("Repository", f.Repo.Label())
			field("Severity", f.Severity)
		}
		if f.Preview {
			line("Preview rule", amber, true)
		}
		if f.Partial {
			line("Partial read", amber, true)
		}
		section("FIX")
		line(f.Fix, white, false)
		section("EXPOSURE")
		field("Subject", report.Subject(f))
		field("Scope", f.ReviewScope())
		if reason := report.Reason(f); reason != "" {
			field("Grade", reason)
		}
		fields := report.Exposure(f)
		for _, k := range slices.Sorted(maps.Keys(fields)) {
			field(k, fields[k])
		}
		if f.Evidence != "" {
			section("EVIDENCE")
			line(f.Evidence, white, false)
		}
		if s := f.Suppression; s != nil {
			section("POLICY")
			field("Owner", s.Owner)
			field("Expires", s.Expires)
			field("Source", s.Source)
			field("Reason", s.Reason)
		}
		if why := rationale(f.Rule, m.result.RulesVersion); why != "" {
			section("WHY")
			line(why, white, false)
		}
		if m.detail {
			section("IDENTITY")
			field("Fingerprint", f.Fingerprint)
		}
	case i < len(m.result.Targets):
		t := m.result.Targets[i]
		line(t.Target, white, true)
		if t.Reason != "" {
			line(t.Reason, coral, false)
		}
		section("INVENTORY")
		field("Basis", t.InventoryBasis)
		field("Credential", t.Credential)
		field("Discovered", fmt.Sprint(t.Repos.Discovered))
		field("Skipped", fmt.Sprint(t.Repos.Skipped))
		field("Judged", fmt.Sprint(t.Repos.Judged))
	default:
		c := m.coverage[i-len(m.result.Targets)]
		line(c.Repo.Label(), white, true)
		if c.Reason != "" {
			line(c.Reason, shade(c.Read), false)
		}
		section("ANALYSIS")
		field("State", cmp.Or(c.Analysis, "pending"))
		field("Recovered", c.Recovered)
		for _, g := range c.Gaps {
			line(g.Kind, amber, true)
			if g.Path != "" {
				line(where(g.Path, g.Line), muted, false)
			}
			line(g.Reason, white, false)
		}
		if len(c.Missing) > 0 {
			section("MISSING")
			for _, p := range c.Missing {
				line(p, white, false)
			}
		}
		section("SOURCE")
		field("Target", c.Target)
		field("Branch", c.Repo.Branch)
		field("Commit", c.Commit)
		field("Repository ID", c.Repo.ID)
	}
	if m.detail {
		if file, repo, _ := m.destinations(); repo != "" {
			section("WEB")
			field("File", file)
			field("Repository", repo)
		}
	}
	return rows
}

// A saved report can outlive the grading rule that produced it.
func rationale(id, version string) string {
	if version != "" && version != model.RulesVersion {
		return ""
	}
	for _, r := range rules.Catalog() {
		if r.ID == id {
			return r.Why
		}
	}
	return ""
}

func (m *screen) expanded(w int) []string {
	lines := m.details(w)
	h := m.bodyHeight()
	start := min(m.scroll, max(0, len(lines)-h))
	count := fmt.Sprintf("%d–%d / %d", start+1, min(start+h, len(lines)), len(lines))
	rows := []string{"", m.ends(m.heading(), m.text(count), w)}
	for y := range h {
		s := ""
		if y+start < len(lines) {
			s = lines[y+start]
		}
		rows = append(rows, s)
	}
	return rows
}

func (m *screen) guide(w int) []string {
	type shortcut [3]string
	hints := []shortcut{
		{"Navigate", "↑ ↓   j k", "Move between rows or scroll full details"},
		{"", "pgup/down", "Move a page · home / end jump to first / last"},
		{"", "enter", "Expand details or return to the list"},
		{"", "c", "Switch between findings and coverage"},
		{"Layout", "[   ]", "Narrow or widen the list in split view"},
		{"", "tab", "Switch between full list and split view"},
		{"Filter", "/", "Search repo, path, rule, subject or fingerprint"},
		{"", "s", "Cycle severity · all, high, medium, low, info"},
		{"", "r   g", "Group by repository or rule · repeat to reset"},
		{"", "esc", "Go back or clear filters and grouping"},
	}
	if m.ready {
		hints = append(hints,
			shortcut{"", "f", "Toggle gating findings in this selection"},
			shortcut{"Results", "e", "Export filtered rows and coverage to a new file"})
	}
	file, repo, unavailable := m.destinations()
	if file != "" {
		hints = append(hints, shortcut{"", "o", "Open the file at the scanned revision online"})
	}
	if repo != "" {
		hints = append(hints, shortcut{"", "O", "Open the repository online · Shift + o"})
	} else {
		hints = append(hints, shortcut{"Web", "", unavailable})
	}
	rows := []string{m.label("Keyboard shortcuts", white)}
	for y := range m.bodyHeight() + 1 {
		s := ""
		if y < len(hints) {
			s = m.label(pad(hints[y][0], 13), white) + m.label(pad(hints[y][1], 13), teal) + m.text(hints[y][2])
		}
		rows = append(rows, m.fit(s, w))
	}
	return rows
}
