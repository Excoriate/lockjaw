package report

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/charmbracelet/x/ansi"
)

// Summary is the scrollback record after closing the interactive view.
func Summary(r model.Report) string {
	by := r.Summary.BySeverity
	state := "complete"
	if !r.Summary.CoverageComplete {
		state = "incomplete"
	}
	reads := map[string]int{}
	gaps, discovery := 0, 0
	var bases []string
	for _, t := range r.Targets {
		if t.Discovery != "complete" {
			discovery++
		}
		if t.InventoryBasis != "" && !slices.Contains(bases, t.InventoryBasis) {
			bases = append(bases, t.InventoryBasis)
		}
	}
	for _, c := range r.Coverage {
		reads[c.Read]++
		if c.Analysis == "incomplete" {
			gaps++
		}
	}
	var out strings.Builder
	fmt.Fprintf(&out, "%d HIGH  ·  %d MEDIUM  ·  %d LOW  ·  %d INFO\n", by["HIGH"], by["MEDIUM"], by["LOW"], by["INFO"])
	fmt.Fprintf(&out, "Coverage %s  ·  %d judged  ·  %d partial  ·  %d skipped  ·  %d failed\n", state, reads["complete"]+reads["partial"], reads["partial"], reads["skipped"], reads["failed"])
	if discovery > 0 {
		fmt.Fprintf(&out, "Incomplete discovery  ·  %d of %d targets\n", discovery, len(r.Targets))
	}
	if gaps > 0 {
		fmt.Fprintf(&out, "Incomplete analysis   ·  %d of %d repositories\n", gaps, reads["complete"]+reads["partial"])
	}
	if len(bases) > 0 {
		fmt.Fprintf(&out, "Inventory  %s\n", Text(strings.Join(bases, ", ")))
	}
	fmt.Fprintf(&out, "Gate %s  ·  %d gating  ·  exit %d\n", Text(r.Summary.Gate), r.Summary.Gating, r.Summary.ExitCode)
	return out.String()
}

// Wrap keeps command flags such as -lockfile=readonly intact. A hyphen
// inside a flag is not an available line break.
func Wrap(text string, width int) string {
	if width <= 0 || ansi.StringWidth(text) <= width {
		return text
	}
	var lines []string
	var line string
	for _, word := range strings.Fields(text) {
		if line != "" && ansi.StringWidth(line)+1+ansi.StringWidth(word) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		if ansi.StringWidth(word) > width {
			parts := strings.Split(ansi.Hardwrap(word, width, true), "\n")
			lines = append(lines, parts[:len(parts)-1]...)
			word = parts[len(parts)-1]
		}
		line += word
	}
	return strings.Join(append(lines, line), "\n")
}

// Use a hanging indent for wrapped lines. Break long paths only when a
// complete token cannot fit on a line of its own.
func table(r model.Report, show string) string {
	var b strings.Builder
	row := func(label, value string) {
		if value == "" {
			return
		}
		indent := ansi.StringWidth(label)
		wrapped := Wrap(value, 96-indent)
		b.WriteString(label)
		b.WriteString(strings.ReplaceAll(wrapped, "\n", "\n"+strings.Repeat(" ", indent)))
		b.WriteByte('\n')
	}
	threshold := model.Rank("medium")
	switch show {
	case "all":
		threshold = 0
	case "high":
		threshold = model.Rank("high")
	}
	shown := 0
	for _, f := range r.Findings {
		if model.Rank(f.Severity) < threshold {
			continue
		}
		repo := f.Repo.Label()
		if f.Repo.Platform == "local" {
			repo = f.Repo.Display()
		}
		tag := Text(f.Severity)
		if ansi.StringWidth(tag) > 6 {
			tag = ansi.Truncate(tag, 6, "…")
		}
		row(fmt.Sprintf("%-6s  ", tag), Text(repo)+"  ·  "+location(f.Path, f.Line))
		row("        ", Text(f.Rule)+"  "+Title(f)+"  ["+labels(f)+"]")
		row("        Subject    ", Text(f.Subject))
		row("        Evidence   ", Text(f.Evidence))
		if exposure := factPairs(f); len(exposure) > 0 {
			prefix := "        Exposure   "
			chunk := ""
			for _, item := range exposure {
				if chunk != "" && ansi.StringWidth(chunk+"  ·  "+item) > 96-len(prefix) {
					row(prefix, chunk)
					prefix = strings.Repeat(" ", len(prefix))
					chunk = ""
				}
				if chunk != "" {
					chunk += "  ·  "
				}
				chunk += item
			}
			row(prefix, chunk)
		}
		if f.Suppression != nil {
			row("        Policy     ", acceptance(f.Suppression))
		}
		row("        Fix        ", Text(f.Fix))
		b.WriteByte('\n')
		shown++
	}
	if shown < total(r.Summary) {
		hint := fmt.Sprintf("Showing %d of %d findings.", shown, total(r.Summary))
		if shown < len(r.Findings) {
			hint += " Use --show all for lower severities."
		}
		if len(r.Findings) < total(r.Summary) {
			hint += " Filters are active."
		}
		row("", hint)
		b.WriteByte('\n')
	}
	b.WriteString("Coverage\n")
	for _, line := range ledger(r) {
		trimmed := strings.TrimLeft(line, " ")
		row(strings.Repeat(" ", 2+len(line)-len(trimmed)), trimmed)
	}
	b.WriteByte('\n')
	b.WriteString(Summary(r))
	return b.String()
}

// ledger keeps the same target, read and analysis detail in both text formats.
func ledger(r model.Report) []string {
	rows := make([]string, 0, len(r.Targets)+len(r.Coverage))
	for _, t := range r.Targets {
		line := fmt.Sprintf("%s  ·  discovery %s  ·  %s  ·  %d discovered, %d skipped, %d judged", t.Target, t.Discovery, t.InventoryBasis, t.Repos.Discovered, t.Repos.Skipped, t.Repos.Judged)
		if t.Reason != "" {
			line += "  ·  " + t.Reason
		}
		rows = append(rows, Text(line))
	}
	for _, c := range r.Coverage {
		line := fmt.Sprintf("  %s  ·  read %s  ·  analysis %s", c.Repo.Label(), c.Read, c.Analysis)
		if c.Commit != "" {
			line += "  ·  " + c.Commit
		}
		if c.Reason != "" {
			line += "  ·  " + c.Reason
		}
		if c.Recovered != "" {
			line += "  ·  recovered via " + c.Recovered
		}
		rows = append(rows, Text(line))
		for _, path := range c.Missing {
			rows = append(rows, "    Missing  "+Text(path))
		}
		for _, g := range c.Gaps {
			rows = append(rows, "    "+Text(g.Kind)+"  "+location(g.Path, g.Line)+"  "+Text(g.Reason))
		}
	}
	return rows
}

// A delimiter longer than any run in the evidence keeps embedded Markdown,
// links and HTML inert even if the input itself contains backticks.
func span(s string) string {
	s = Text(s)
	longest, n := 0, 0
	for _, c := range s {
		if c == '`' {
			n++
			longest = max(longest, n)
		} else {
			n = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		s = " " + s + " "
	}
	return fence + s + fence
}

func markdown(r model.Report) string {
	var out strings.Builder
	fmt.Fprintln(&out, "# Terraform pinning audit")
	fmt.Fprintln(&out, "\n"+span("lockjaw "+r.LockjawVersion+" · "+r.GeneratedAt)+"\n")
	for line := range strings.Lines(Summary(r)) {
		fmt.Fprintf(&out, "- %s\n", span(strings.TrimSpace(line)))
	}
	if len(r.Findings) != total(r.Summary) {
		fmt.Fprintf(&out, "\nShowing %d of %d findings. The summary and coverage describe the full scan.\n", len(r.Findings), total(r.Summary))
	}
	var keys []string
	groups := make(map[string][]model.Finding)
	for _, f := range r.Findings {
		key := f.Repo.Key()
		if _, ok := groups[key]; !ok {
			keys = append(keys, key)
		}
		groups[key] = append(groups[key], f)
	}
	for _, key := range keys {
		fmt.Fprintf(&out, "\n## %s\n", span(groups[key][0].Repo.Label()))
		for _, f := range groups[key] {
			fmt.Fprintf(&out, "\n### %s · %s · %s\n\n", span(f.Severity), span(f.Rule), span(f.Name))
			fmt.Fprintf(&out, "- **Location** %s\n- **Subject** %s\n- **Status** %s\n", span(location(f.Path, f.Line)), span(f.Subject), span(labels(f)))
			if f.Suppression != nil {
				fmt.Fprintf(&out, "- **Policy** %s\n", span(acceptance(f.Suppression)))
			}
			if exposure := strings.Join(factPairs(f), "  ·  "); exposure != "" {
				fmt.Fprintf(&out, "- **Exposure** %s\n", span(exposure))
			}
			if f.Evidence != "" {
				fmt.Fprintf(&out, "- **Evidence** %s\n", span(f.Evidence))
			}
			fmt.Fprintf(&out, "- **Fix** %s\n", span(f.Fix))
		}
	}
	out.WriteString("\n## Coverage\n\n")
	for _, row := range ledger(r) {
		fmt.Fprintf(&out, "- %s\n", span(strings.TrimSpace(row)))
	}
	return out.String()
}
