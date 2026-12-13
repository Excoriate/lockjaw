package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/report"
	"github.com/charmbracelet/x/ansi"
)

func TestPinOnlyAlongsideCoverageGaps(t *testing.T) {
	r := sample()
	r.Dependencies = []model.Dependency{{Status: "pin-only"}, {Status: "resolved"}, {Status: "pin-only"}}
	m := replay(r)
	m.Update(tea.WindowSizeMsg{Width: 135, Height: 30})
	checkView(t, m, "Coverage incomplete", "Discovery gaps", "Analysis gaps", "2 pin-only", "EXIT 4")
	key(m, 'c')
	checkView(t, m, "2 pin-only", "access denied")
}

func TestCoverageReasonsAndHiddenGatesSurviveLayoutChanges(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {111, 31}, {192, 52}} {
		for _, plain := range []bool{false, true} {
			r := sample()
			r.Options.GateScope = "terraform"
			r.Summary.BySeverity = map[string]int{"HIGH": 420, "MEDIUM": 2401, "LOW": 854, "INFO": 276}
			m := replay(r)
			m.noColor = plain
			m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
			checkView(t, m, "420 HIGH", "2401 MEDIUM", "854 LOW", "276 INFO", "GATE TERRAFORM HIGH", "EXIT 4", "Coverage incomplete", "Discovery gaps 1/1", "Analysis gaps 1/2", "unparsed-file", "1 failed", "1 partial")
			key(m, '/')
			m.Update(tea.PasteMsg{Content: "deployer"})
			key(m, tea.KeyEnter)
			checkView(t, m, "1 gating hidden", "esc reset", "1 gating", "Discovery gaps 1/1", "Analysis gaps 1/2", "EXIT 4")
			key(m, 'c')
			checkView(t, m, "1 gating hidden", "timeout", "access denied")
			key(m, tea.KeyEsc)
			key(m, tea.KeyEsc)
			if strings.Contains(m.View().Content, "gating hidden") {
				t.Fatal("warning survived clearing filters")
			}
		}
	}
}

func TestCoverageDoesNotInventGapKindsOrRecoverOmittedRows(t *testing.T) {
	r := sample()
	r.Coverage[0].Gaps[0].Kind = "reference\x1b[2J\u200b\ufeff\u2060"
	r = report.Filter(r, model.Filter{Severity: "LOW"})
	m := replay(r)
	checkView(t, m, "1 gating outside subset", "reference")
	if strings.ContainsAny(m.View().Content, "\x1b\u200b\ufeff\u2060") {
		t.Fatal("unsafe gap label")
	}
	key(m, '/')
	m.Update(tea.PasteMsg{Content: "deployer"})
	key(m, tea.KeyEnter)
	checkView(t, m, "1 gating outside subset")
	if strings.Contains(m.View().Content, "esc reset") {
		t.Fatal("cannot restore rows omitted before the interactive view")
	}
	key(m, tea.KeyEsc)
	checkView(t, m, "1 gating outside subset")
	r.Targets[0].Discovery = "complete"
	r.Coverage[0].Gaps = nil
	r.Coverage[0].Analysis = "complete"
	m = replay(r)
	checkView(t, m, "1 partial", "1 failed", "Coverage incomplete", "Read failed · access denied")
	if strings.Contains(m.View().Content, "gaps") {
		t.Fatal("invented a discovery or analysis gap")
	}
}

func TestLargeCountsKeepLabelsAtMinimumWidth(t *testing.T) {
	r := sample()
	r.Summary.BySeverity = map[string]int{"HIGH": 43002, "MEDIUM": 262000, "LOW": 32000, "INFO": 30002}
	r.Summary.Gating = 41790
	m := replay(r)
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	checkView(t, m, "43002 HIGH", "262000 MEDIUM", "32000 LOW", "30002 INFO", "41790 gating", "Coverage incomplete", "EXIT 4")
}

func TestContextualShortcutsAndExportDestination(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for _, width := range []int{80, 114, 200} {
		r := sample()
		r.Coverage[0].Repo = model.Repo{ID: "/work/project", Platform: "local"}
		r.Findings[0].Repo = r.Coverage[0].Repo
		m := replay(r)
		m.Update(tea.WindowSizeMsg{Width: width, Height: 24})
		key(m, '?')
		checkView(t, m, "No web link for a local working tree", "Export filtered", "ctrl+c")
		if strings.Contains(m.View().Content, "Shift + o") || strings.Contains(m.View().Content, "online") {
			t.Fatal("local row advertised a browser action")
		}
		key(m, '?')
		for _, k := range "oO" {
			if key(m, k) != nil {
				t.Fatalf("browser command for %c on local snapshot", k)
			}
			checkView(t, m, "No web link for a local working tree")
		}
		key(m, 'e')
		checkView(t, m, "new file", "Folder", filepath.Base(wd), "full coverage", "ctrl+u")
		m.Update(tea.PasteMsg{Content: "review.json"})
		checkView(t, m, "review.json", filepath.Base(wd))
		m.export = func(_ model.Report, path string) error {
			if path != "review.json" {
				t.Fatal(path)
			}
			return nil
		}
		key(m, tea.KeyEnter)
		checkView(t, m, "Saved review.json", filepath.Base(wd))
		key(m, 'e')
		folder := t.TempDir()
		m.Update(tea.PasteMsg{Content: filepath.Join(folder, "notes.md")})
		checkView(t, m, "notes.md", filepath.Base(folder))
		key(m, tea.KeyEsc)
		key(m, 'j')
		key(m, '?')
		checkView(t, m, "Shift + o")
		if strings.Contains(ansi.Strip(m.View().Content), "Open the file") {
			t.Fatal("file shortcut without a revision")
		}
		key(m, '?')
		key(m, 'c')
		key(m, '?')
		checkView(t, m, "Select a repository")
		if strings.Contains(m.View().Content, "Shift + o") {
			t.Fatal("browser shortcut on a discovery target")
		}
	}
}

func TestNoEmptyOrUnsettledActions(t *testing.T) {
	m := &screen{width: 80, height: 24, noColor: true}
	for _, k := range []rune{'?', '?'} {
		key(m, k)
		view := ansi.Strip(m.View().Content)
		for _, wrong := range []string{"e export", "f gating", "Export filtered", "Shift + o"} {
			if strings.Contains(view, wrong) {
				t.Errorf("offered %q before scan settled", wrong)
			}
		}
	}
	m = replay(sample())
	key(m, '/')
	m.Update(tea.PasteMsg{Content: "no match"})
	key(m, tea.KeyEnter)
	if key(m, 'o') != nil {
		t.Fatal("browser opened for empty selection")
	}
	checkView(t, m, "No web link", "No finding selected")
	if strings.Contains(m.View().Content, "↵ details") {
		t.Fatal("empty selection advertises detail view")
	}
}

func TestQuitAsFailedReadArrivesCanStillRender(t *testing.T) {
	r := sample()
	r.Findings = nil
	r.Coverage = r.Coverage[2:]
	r.Targets[0].Discovery = "complete"
	r.Summary.Gating = 0
	r.Summary.BySeverity = nil
	final := make(chan model.Report, 1)
	final <- r
	m := &screen{final: final, width: 80, height: 24, noColor: true}
	if key(m, 'q') == nil {
		t.Fatal("did not consume final report")
	}
	checkView(t, m, "Read failed · access denied", "Coverage incomplete", "EXIT 4")
}

func TestNarrowListShowsRuleAndSourceOnEveryRow(t *testing.T) {
	for _, width := range []int{80, 100, 120} {
		m := replay(sample())
		m.Update(tea.WindowSizeMsg{Width: width, Height: 24})
		checkView(t, m, "LJ-MOD-001", "LJ-IMG-003", "main.tf:9", "container.yml:8")
		key(m, 'e')
		key(m, tea.KeyEnter)
		checkView(t, m, "Enter a new file path", "review.html", "ctrl+u")
		key(m, tea.KeyEsc)
		checkView(t, m, "LJ-IMG-003")
	}
}
