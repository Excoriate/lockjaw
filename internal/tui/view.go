package tui

import (
	"cmp"
	"fmt"
	"image/color"
	"path/filepath"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/Excoriate/lockjaw/internal/report"
	"github.com/charmbracelet/x/ansi"
)

var (
	ink      = lipgloss.Color("#101C26")
	selected = lipgloss.Color("#203A46")
	white    = lipgloss.Color("#F1F6F5")
	muted    = lipgloss.Color("#A3B8C6")
	line     = lipgloss.Color("#395465")
	amber    = lipgloss.Color("#FFC56D")
	coral    = lipgloss.Color("#FF9284")
	teal     = lipgloss.Color("#6CE4CA")
	blue     = lipgloss.Color("#AFC4EF")
)

func shade(severity string) color.Color {
	switch severity {
	case "HIGH", "failed", "incomplete":
		return coral
	case "MEDIUM", "partial", "skipped":
		return amber
	case "LOW", "complete":
		return teal
	default:
		return blue
	}
}

func (m *screen) paint(s string, fg, bg color.Color, bold bool) string {
	if m.noColor || s == "" {
		return s
	}
	return lipgloss.NewStyle().Foreground(fg).Background(bg).Bold(bold).Render(s)
}

func (m *screen) label(s string, fg color.Color) string { return m.paint(s, fg, ink, true) }
func (m *screen) text(s string) string                  { return m.paint(s, muted, ink, false) }

// Fit in terminal cells, keeping escape sequences intact for the renderer.
func (m *screen) fit(s string, width int) string {
	s = ansi.Truncate(s, max(0, width), "…")
	return s + m.text(strings.Repeat(" ", max(0, width-ansi.StringWidth(s))))
}

func (m *screen) ends(left, right string, width int) string {
	if w := width - ansi.StringWidth(right); w > 1 {
		return m.fit(left, w) + right
	}
	return m.fit(right, width)
}

func (m *screen) bodyHeight() int { return m.height - 10 }

func (m *screen) View() tea.View {
	if m.width < minWidth || m.height < minHeight {
		return tea.NewView("")
	}
	w := m.width - 4
	rows := m.header(w)
	switch {
	case m.help:
		rows = append(rows, m.guide(w)...)
	case m.detail:
		rows = append(rows, m.expanded(w)...)
	default:
		rows = append(rows, m.split(w)...)
	}
	rows = append(rows, m.footer(w)...)
	margin := m.text("  ")
	for i, row := range rows {
		rows[i] = margin + m.fit(row, w) + margin
	}
	v := tea.NewView(strings.Join(rows, "\n"))
	v.AltScreen = true
	return v
}

func (m *screen) header(w int) []string {
	s := m.result.Summary
	brand := m.paint(" lockjaw ", ink, amber, true) + m.text("   ")
	var title, status, meta string
	if m.ready {
		var names []string
		for _, t := range m.result.Targets {
			name := report.Text(t.Target)
			if t.InventoryBasis == "working-tree" {
				name = "local · " + filepath.Base(name)
			}
			names = append(names, name)
		}
		title = m.label(strings.Join(names, "  ·  "), white)
		exitColor := teal
		if s.ExitCode != 0 {
			exitColor = coral
		}
		status = m.text("  GATE ") + m.label(strings.ToUpper(report.Text(s.Gate)), white) + m.text("   ") + m.paint(fmt.Sprintf(" EXIT %d ", s.ExitCode), ink, exitColor, true)
		meta = m.label("Coverage complete", teal)
		if !s.CoverageComplete {
			meta = m.label("Coverage incomplete", coral)
		}
		if w >= 76 {
			meta = m.text(fmt.Sprintf("%d gating  ·  ", s.Gating)) + meta
		}
	} else {
		p := m.latest
		title = m.label(cmp.Or(report.Text(p.Stage), "Starting"), white) + m.text("  "+strings.ToUpper(report.Text(p.Platform))+"  "+report.Text(p.Name))
		status = m.text(fmt.Sprintf("  %d calls", p.Calls))
		if m.stopping {
			status = m.label("  Cancelling…", amber)
		}
		meta = m.label(fmt.Sprint(p.Done), white)
		if p.Total > 0 {
			meta += m.text(fmt.Sprintf(" / %d", p.Total))
		}
	}

	var numbers []string
	for _, severity := range severities[1:] {
		numbers = append(numbers, m.label(fmt.Sprint(s.BySeverity[severity])+" "+severity, shade(severity)))
	}
	grades := strings.Join(numbers, m.text("   "))
	counts := map[string]int{}
	platforms := map[string]int{}
	for _, c := range m.result.Coverage {
		counts[c.Read]++
		platforms[c.Repo.Platform]++
	}
	if !m.ready && len(platforms) > 1 {
		var seen []string
		for _, id := range []string{"ado", "gh", "local"} {
			if n := platforms[id]; n > 0 {
				seen = append(seen, fmt.Sprintf("%s %d", strings.ToUpper(id), n))
			}
		}
		meta = m.text(strings.Join(seen, "  ")+"  ·  ") + meta
	}
	scope := fmt.Sprintf("%d read · %d skipped · %d failed", counts["complete"]+counts["partial"], counts["skipped"], counts["failed"])
	if counts["partial"] > 0 {
		scope = fmt.Sprintf("%d read · %d partial · %d skipped · %d failed", counts["complete"], counts["partial"], counts["skipped"], counts["failed"])
	}
	scopeText := m.text(scope)
	if counts["failed"] > 0 || counts["partial"] > 0 {
		scopeText = m.label(scope, coral)
	}
	barWidth := max(1, min(ansi.StringWidth(grades), w-ansi.StringWidth(scope)-3))
	return []string{
		"",
		m.ends(brand+title, status, w),
		"",
		m.ends(grades, meta, w),
		m.ends(m.meter(barWidth), scopeText, w),
	}
}

func (m *screen) meter(w int) string {
	if !m.ready {
		n := 0
		if p := m.latest; p.Total > 0 {
			n = max(0, min(w, p.Done*w/p.Total))
		}
		return m.label(strings.Repeat("━", n), teal) + m.label(strings.Repeat("─", w-n), line)
	}
	by := m.result.Summary.BySeverity
	n := 0
	for _, s := range severities[1:] {
		n += by[s]
	}
	if n == 0 {
		return m.label(strings.Repeat("─", w), line)
	}
	filled, sum := 0, 0
	var b strings.Builder
	for _, s := range severities[1:] {
		sum += by[s]
		end := max(filled, min(w, (sum*w+n/2)/n))
		glyph := "━"
		if m.noColor {
			glyph = map[string]string{"HIGH": "█", "MEDIUM": "▓", "LOW": "▒", "INFO": "░"}[s]
		}
		b.WriteString(m.label(strings.Repeat(glyph, end-filled), shade(s)))
		filled = end
	}
	return b.String()
}

func (m *screen) split(w int) []string {
	left := min(66, (w-5)*45/100)
	right := w - left - 5
	i, n := m.position()
	name := "Findings"
	group := "by " + cmp.Or(m.group, "severity")
	if m.severity != 0 {
		group = severities[m.severity]
	}
	if m.ledger {
		name, group = "Coverage", ""
	}
	count := fmt.Sprintf("  %d/%d", min(i+1, n), n)
	leftHead := m.ends(m.label(name, white)+m.text(count), m.text(group), left)
	body := m.bodyHeight()
	sep := m.text("  ") + m.label("│", line) + m.text("  ")
	rows := []string{"", leftHead + sep + m.fit(m.heading(), right)}
	capacity := body / 2
	first := min(max(0, i-capacity+1), max(0, n-capacity))
	details := m.details(right)
	for y := range body {
		var a, b string
		if n == 0 && y == 1 {
			a = m.text("No matches")
			if !m.ready {
				a = m.text("Waiting for results…")
			}
		}
		if j := first + y/2; j < n && y < capacity*2 {
			a = m.listRow(j, y%2, left, j == i)
		}
		if y < len(details) {
			b = details[y]
		}
		if y == body-1 && len(details) > body {
			b = m.label("↵  Open to read more", teal)
		}
		rows = append(rows, m.fit(a, left)+sep+m.fit(b, right))
	}
	return rows
}

func (m *screen) listRow(index, part, width int, active bool) string {
	var tag, title, sub string
	switch {
	case !m.ledger:
		f := m.rows[index]
		tag, title, sub = f.Severity, f.Repo.Display(), where(f.Path, f.Line)
		if len(m.result.Coverage) == 1 {
			title = report.Title(f)
			if width >= 42 || m.group == "rule" {
				title = f.Rule + "  " + title
			}
		} else if m.group == "rule" {
			title, sub = f.Rule, f.Repo.Display()+" · "+sub
		} else if width >= 42 {
			room := width - 2 - 7 - 2 - ansi.StringWidth(report.Text(f.Rule))
			if room > 6 {
				title = pad(report.Text(title), room) + "  " + f.Rule
			}
		}
	case index < len(m.result.Targets):
		t := m.result.Targets[index]
		tag, title, sub = t.Discovery, t.Target, cmp.Or(t.Reason, "Inventory · "+t.InventoryBasis)
	default:
		c := m.coverage[index-len(m.result.Targets)]
		tag, title, sub = c.Read, c.Repo.Display(), cmp.Or(c.Reason, "Analysis · "+cmp.Or(c.Analysis, "pending"))
		if c.Analysis == "incomplete" && c.Read == "complete" {
			tag = "incomplete"
		}
	}
	tagWidth := 7
	if m.ledger {
		tagWidth = 11
	}
	bg, fg, cursor := ink, muted, "  "
	if active {
		bg, fg, cursor = selected, white, "▸ "
	}
	if part == 1 {
		sub = report.Text(sub)
		size := width - 2
		if ansi.StringWidth(sub) > size {
			sub = ansi.TruncateLeft(sub, ansi.StringWidth(sub)-size+1, "…")
		}
		return m.paint("  "+pad(sub, size), muted, bg, false)
	}
	return m.paint(cursor, teal, bg, true) +
		m.paint(pad(strings.ToUpper(report.Text(tag)), tagWidth), shade(tag), bg, true) +
		m.paint(pad(report.Text(title), width-tagWidth-2), fg, bg, active)
}

func pad(s string, w int) string {
	s = ansi.Truncate(s, w, "…")
	return s + strings.Repeat(" ", max(0, w-ansi.StringWidth(s)))
}

func (m *screen) footer(w int) []string {
	rule := m.label(strings.Repeat("─", w), line)
	var a, b string
	switch {
	case m.prompt != "":
		title, hint := " "+m.prompt+" ", "repo, path or rule"
		if m.prompt == "Export" {
			hint = "new file · .json  .md  .html  .yaml  .csv  .sarif"
		}
		a = m.paint(title, ink, teal, true) + m.text(" ")
		if m.input == "" {
			a += m.label("▏", white) + m.text(hint)
		} else {
			extra := ansi.StringWidth(a) + ansi.StringWidth(m.input) - w + 2
			input := m.input
			if extra > 0 {
				input = ansi.TruncateLeft(input, extra, "…")
			}
			a += m.label(input+"▏", white)
		}
		b = m.text("enter  confirm     esc  cancel     ctrl+u  clear")
	case m.help:
		a = m.label("?  close help", teal) + m.text("     esc  back     q  quit")
	case m.detail:
		a = m.label("↑↓  scroll", teal) + m.text("     pgup/down  page     enter  back     c  coverage     q  quit")
	default:
		a = m.keys("↑↓", "move", "↵", "open", "/", "filter", "s", "severity", "r", "repo", "g", "rule", "c", "coverage")
		b = m.keys("e", "export", "?", "help", "q", "quit")
		if m.query != "" {
			b = m.ends(b, m.label("Filter  "+m.query, teal), w)
		} else if m.ready {
			stats := m.result.Stats
			b = m.ends(b, m.text(fmt.Sprintf("%d calls  ·  %d cache hits  ·  %s", stats.Calls, stats.CacheHits, time.Duration(stats.DurationMS)*time.Millisecond)), w)
		}
		if !m.ready {
			b = m.ends(b, m.text("ctrl+c  cancel scan"), w)
		}
	}
	if m.stopping && !m.ready {
		b = m.label("Cancelling  ·  ctrl+c again to quit", amber)
	}
	if m.notice != "" {
		b = m.label(m.notice, amber)
	}
	return []string{rule, a, b}
}

func (m *screen) keys(pairs ...string) string {
	var items []string
	for i := 0; i < len(pairs); i += 2 {
		items = append(items, m.label(pairs[i], teal)+m.text(" "+pairs[i+1]))
	}
	return strings.Join(items, m.text("   "))
}
