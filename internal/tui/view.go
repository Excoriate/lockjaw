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

func (m *screen) bodyHeight() int { return m.height - 11 }

func (m *screen) View() tea.View {
	if !Fits(m.width, m.height) {
		// During a resize keep the selection, filters and pending export.
		// A terminal that starts small is handled by the CLI preview.
		message := "Resize to 80×24 to resume · q quit"
		if m.width < 35 {
			message = "80×24 · q quit"
		}
		rows := []string{message}
		if m.ready && m.height > 1 {
			rows = append(rows, strings.Split(strings.TrimSpace(report.Summary(m.result)), "\n")...)
		}
		rows = rows[:min(max(0, m.height), len(rows))]
		for i, row := range rows {
			rows[i] = ansi.Truncate(row, max(0, m.width), "…")
		}
		v := tea.NewView(strings.Join(rows, "\n"))
		v.AltScreen = true
		return v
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
		original := 0
		for _, count := range s.BySeverity {
			original += count
		}
		if original > len(m.result.Findings) {
			title = m.label(fmt.Sprintf("Subset %d of %d  ·  ", len(m.result.Findings), original), amber)
		}
		title += m.label(strings.Join(names, "  ·  "), white)
		exitColor := teal
		if s.ExitCode != 0 {
			exitColor = coral
		}
		gate := s.Gate
		if scope := m.result.Options.GateScope; scope == "terraform" || scope == "hygiene" {
			gate = scope + " " + gate
		}
		status = m.text("  GATE ") + m.label(strings.ToUpper(report.Text(gate)), white) + m.text("   ") + m.paint(fmt.Sprintf(" EXIT %d ", s.ExitCode), ink, exitColor, true)
		meta = m.label("Coverage complete", teal)
		if !s.CoverageComplete {
			meta = m.label("Coverage incomplete", coral)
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
	n := report.Coverage(m.result)
	if !m.ready {
		platforms := map[string]int{}
		for _, c := range m.result.Coverage {
			platforms[c.Repo.Platform]++
		}
		if len(platforms) > 1 {
			var seen []string
			for _, id := range []string{"ado", "gh", "local"} {
				if count := platforms[id]; count > 0 {
					seen = append(seen, fmt.Sprintf("%s %d", strings.ToUpper(id), count))
				}
			}
			meta = m.text(strings.Join(seen, "  ")+"  ·  ") + meta
		}
	}
	grades := strings.Join(numbers, m.text("   "))
	if m.ready {
		gating := m.text(fmt.Sprintf("%d gating  ·  ", s.Gating))
		space := w - ansi.StringWidth(gating) - ansi.StringWidth(meta) - 2
		if ansi.StringWidth(grades) > space {
			grades = strings.Join(numbers, m.text(" "))
		}
		if ansi.StringWidth(grades) > space {
			status = gating + status
		} else {
			meta = gating + meta
		}
	}
	scope := fmt.Sprintf("%d read · %d skipped · %d failed", n.Complete, n.Skipped, n.Failed)
	if n.Partial > 0 {
		scope = fmt.Sprintf("%d read · %d partial · %d skipped · %d failed", n.Complete, n.Partial, n.Skipped, n.Failed)
	}
	scopeText := m.text(scope)
	if n.Failed > 0 || n.Partial > 0 {
		scopeText = m.label(scope, coral)
	}
	barWidth := max(1, min(ansi.StringWidth(grades), w-ansi.StringWidth(scope)-3))
	return []string{
		"",
		m.ends(brand+title, status, w),
		m.contextLine(n, w),
		m.ends(grades, meta, w),
		m.ends(m.meter(barWidth), scopeText, w),
	}
}

// Read failures have their own counters. Explain the other two ways that a
// scan can be incomplete, even with zero failed or partial reads.
func (m *screen) contextLine(n report.CoverageCounts, w int) string {
	if !m.ready {
		return ""
	}
	var causes []string
	if n.DiscoveryIncomplete > 0 {
		causes = append(causes, fmt.Sprintf("Discovery gaps %d/%d", n.DiscoveryIncomplete, n.Targets))
	}
	if n.AnalysisIncomplete > 0 {
		causes = append(causes, fmt.Sprintf("Analysis gaps %d/%d", n.AnalysisIncomplete, n.Complete+n.Partial))
		for _, c := range m.result.Coverage {
			if len(c.Gaps) > 0 && c.Gaps[0].Kind != "" {
				causes = append(causes, report.Text(c.Gaps[0].Kind))
				break
			}
		}
	}
	if len(causes) == 0 && (n.Failed > 0 || n.Partial > 0) {
		c := m.coverage[0].repo
		if c.Reason != "" {
			causes = append(causes, "Read "+c.Read, report.Text(c.Reason))
		}
	}
	var hidden string
	if m.hiddenGates > 0 {
		hidden = fmt.Sprintf("%d gating hidden", m.hiddenGates)
		switch {
		case m.result.Selection != nil && m.result.Summary.Gating-m.result.Selection.Gating == m.hiddenGates,
			m.severity == 0 && m.query == "" && m.prompt != "Filter":
			hidden = fmt.Sprintf("%d gating outside subset", m.hiddenGates)
		case !m.ledger && !m.detail && !m.help && m.prompt == "":
			hidden += " · esc reset"
		}
		hidden = "  " + hidden
	}
	if n.PinOnly > 0 {
		if len(causes) == 0 {
			return m.ends(m.label(n.PinNotice(), amber), m.label(hidden, amber), w)
		}
		causes = append(causes, fmt.Sprintf("%d pin-only", n.PinOnly))
	}
	return m.ends(m.label(strings.Join(causes, " · "), coral), m.label(hidden, amber), w)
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

func (m *screen) listWidth() int {
	const minPane = 23
	available := m.width - 9
	return max(minPane, min(available-minPane, available*(45+m.splitOffset)/100))
}

func (m *screen) split(w int) []string {
	available := w - 5
	left := m.listWidth()
	right := available - left
	if m.listOnly {
		left = w
	}
	i, n := m.position()
	name := "Findings"
	group := "by " + cmp.Or(m.group, "severity")
	if m.severity != 0 {
		group = severities[m.severity]
	}
	if m.ledger {
		name, group = "Coverage", ""
	} else if m.gating {
		name = "Gating"
	}
	count := fmt.Sprintf("  %d/%d", min(i+1, n), n)
	if m.ledger && n > 0 {
		item := m.coverage[i]
		count = fmt.Sprintf(" · repo %d/%d", item.number, len(m.result.Coverage))
		if item.target != nil {
			count = fmt.Sprintf(" · target %d/%d", item.number, len(m.result.Targets))
		}
	}
	leftHead := m.label(name, white) + m.text(count)
	if ansi.StringWidth(leftHead)+len(group) < left {
		leftHead = m.ends(leftHead, m.text(group), left)
	}
	body := m.bodyHeight()
	sep := m.text("  ") + m.label("│", line) + m.text("  ")
	var details []string
	head := leftHead
	if !m.listOnly {
		head = m.fit(leftHead, left) + sep + m.fit(m.heading(), right)
		details = m.details(right)
	}
	rows := []string{"", head}
	capacity := body / 2
	first := min(max(0, i-capacity+1), max(0, n-capacity))
	for y := range body {
		var a, b string
		if n == 0 && y == 1 {
			a = m.text("No matches")
			if !m.ready {
				a = m.text("Waiting for results…")
			} else if len(m.result.Coverage) == 1 && m.result.Coverage[0].NoInputs {
				a = m.text("No supported files")
			} else if m.listOnly {
				a = m.text("No matches · esc clear filters · c check coverage")
			}
		}
		if j := first + y/2; j < n && y < capacity*2 {
			a = m.listRow(j, y%2, left, j == i)
		}
		if m.listOnly {
			rows = append(rows, a)
			continue
		}
		if y < len(details) {
			b = details[y]
		}
		if y == body-1 && len(details) > body {
			b = m.label("↵  Full details", teal)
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
		tag, title, sub = f.Severity, cmp.Or(f.Repo.Name, f.Repo.Display()), where(f.Path, f.Line)
		if len(m.result.Coverage) == 1 {
			title = report.Title(f)
			if width >= 42 || m.group == "rule" {
				title = f.Rule + "  " + title
			}
		} else if m.group == "rule" {
			title = f.Rule + "  " + shortName(title, width-11-ansi.StringWidth(report.Text(f.Rule)))
		} else if width >= 42 {
			room := width - 2 - 7 - 2 - ansi.StringWidth(report.Text(f.Rule))
			if room > 6 {
				if scope := cmp.Or(f.Repo.Project, f.Repo.Org); scope != "" && room > ansi.StringWidth(title)+5 {
					title += " · " + scope
				}
				title = shortName(title, room) + "  " + f.Rule
			}
		} else {
			title = shortName(title, width-9)
		}
	case m.coverage[index].target != nil:
		t := m.coverage[index].target
		tag, title, sub = t.Discovery, t.Target, cmp.Or(t.Reason, "Inventory · "+t.InventoryBasis)
	default:
		c := m.coverage[index].repo
		tag, title, sub = c.Read, cmp.Or(c.Repo.Name, c.Repo.Display()), cmp.Or(c.Reason, "Analysis · "+cmp.Or(c.Analysis, "pending"))
		title = shortName(title, width-13)
		if c.NoInputs {
			sub = "No supported files"
		}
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
		// In a narrow split the first line belongs to the repository.
		// Keep the rule on line two alongside the end of the source path.
		if !m.ledger && width < 42 && m.group != "rule" {
			rule := report.Text(m.rows[index].Rule)
			room := size - ansi.StringWidth(rule) - 1
			if room > 3 {
				sub = pad(pathSuffix(sub, room), room) + " " + rule
			}
		}
		return m.paint("  "+pad(pathSuffix(sub, size), size), muted, bg, false)
	}
	return m.paint(cursor, teal, bg, true) +
		m.paint(pad(strings.ToUpper(report.Text(tag)), tagWidth), shade(tag), bg, true) +
		m.paint(pad(report.Text(title), width-tagWidth-2), fg, bg, active)
}

func pathSuffix(sub string, size int) string {
	if ansi.StringWidth(sub) > size {
		sub = ansi.TruncateLeft(sub, ansi.StringWidth(sub)-size+1, "…")
	}
	return sub
}

func pad(s string, w int) string {
	s = ansi.Truncate(s, w, "…")
	return s + strings.Repeat(" ", max(0, w-ansi.StringWidth(s)))
}

func (m *screen) footer(w int) []string {
	rule := m.label(strings.Repeat("─", w), line)
	var a, b, status string
	switch {
	case m.prompt != "":
		title, hint := " "+m.prompt+" ", "repo, path, rule, subject or fingerprint prefix (8+)"
		if m.prompt == "Export" {
			hint = "new file · .json .md .html .yaml .csv .tsv .txt .sarif"
			info := fmt.Sprintf("Rows %d · full coverage", len(m.rows))
			folder := shortName(m.exportFolder(), w-ansi.StringWidth(info)-10)
			status = m.ends(m.text("Folder  ")+m.label(folder, white), m.text(info), w)
		}
		a = m.paint(title, ink, teal, true) + m.text(" ")
		if m.input == "" {
			if m.prompt == "Export" && m.notice != "" {
				a += m.label(m.notice, coral)
			} else {
				a += m.label("▏", white) + m.text(hint)
			}
		} else {
			extra := ansi.StringWidth(a) + ansi.StringWidth(m.input) - w + 2
			input := m.input
			if extra > 0 {
				input = ansi.TruncateLeft(input, extra, "…")
			}
			a += m.label(input+"▏", white)
		}
		b = m.text("enter  confirm     esc  cancel     ctrl+u  clear")
		if m.prompt == "Export" {
			b = m.text("enter  save new file     esc  cancel     ctrl+u  clear")
		}
	case m.help:
		a = m.label("?  close help", teal) + m.text("     esc  back     q  quit")
		b = m.text("ctrl+c  cancel scan and inspect partial results · press again to quit")
		if m.ready {
			b = m.text("ctrl+c  quit     Relative exports start in the current folder.")
		}
		status = m.text("Filters change the view and export. The scan exit status stays the same.")
	default:
		move, enter, tab, other := "move", "details", "list", "coverage"
		if m.ledger {
			other = "findings"
		}
		if m.listOnly || m.detail {
			tab = "split"
		}
		if m.detail {
			move, enter = "scroll", "back"
		}
		a = m.keys("tab", tab, "[ ]", "resize", "c", other, "?", "help", "q", "quit")
		if _, n := m.position(); n > 0 {
			a = m.keys("↑↓", move, "↵", enter) + m.text("   ") + a
		}
		if m.ready {
			gate := "gating only"
			if m.gating {
				gate = "show all"
			}
			b = m.keys("/", "filter", "s", "severity", "f", gate, "r", "by repo", "g", "by rule", "e", "export")
		} else {
			b = m.keys("/", "filter", "s", "severity", "r", "by repo", "g", "by rule")
		}
		file, repo, _ := m.destinations()
		if file != "" {
			status = m.keys("o", "open file", "O", "open repo")
		} else if repo != "" {
			status = m.keys("O", "open repo")
		}
		var meta string
		if m.query != "" {
			meta = m.label("Filter  "+m.query, teal)
		} else if m.ready {
			stats := m.result.Stats
			meta = m.text(fmt.Sprintf("%d calls  ·  %d cache hits  ·  %s", stats.Calls, stats.CacheHits, time.Duration(stats.DurationMS)*time.Millisecond))
		}
		if !m.ready {
			meta = m.text("ctrl+c  cancel scan")
		}
		status = m.ends(status, ansi.Truncate(meta, w-ansi.StringWidth(status)-2, "…"), w)
	}
	if m.stopping && !m.ready {
		status = m.label("Cancelling  ·  ctrl+c again to quit", amber)
	}
	if m.notice != "" {
		status = m.label(shortName(m.notice, w), amber)
	}
	return []string{rule, a, b, status}
}

func (m *screen) keys(pairs ...string) string {
	var items []string
	for i := 0; i < len(pairs); i += 2 {
		items = append(items, m.label(pairs[i], teal)+m.text(" "+pairs[i+1]))
	}
	return strings.Join(items, m.text("   "))
}

// Keep both the service prefix and the environment suffix visible.
func shortName(name string, width int) string {
	name = report.Text(name)
	n := ansi.StringWidth(name)
	if n <= width || width < 5 {
		return name
	}
	head := (width - 1) / 2
	return ansi.Truncate(name, head, "") + "…" + ansi.TruncateLeft(name, n-(width-1-head), "")
}
