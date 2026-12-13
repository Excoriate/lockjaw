package tui

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/report"
	"github.com/charmbracelet/x/ansi"
)

func sample() model.Report {
	a := model.Repo{Platform: "gh", Org: "cedar", Name: "network", ID: "1"}
	b := model.Repo{Platform: "gh", Org: "cedar", Name: "docs", ID: "2"}
	c := model.Repo{Platform: "gh", Org: "cedar", Name: "private", ID: "3"}
	return model.Report{
		Schema: model.Schema, RulesVersion: model.RulesVersion,
		Targets: []model.Target{{Target: "gh:cedar", Discovery: "incomplete", InventoryBasis: "credential-visible", Reason: "timeout"}},
		Coverage: []model.Coverage{
			{Repo: a, Read: "partial", Analysis: "incomplete", Missing: []string{"versions.tf"}, Gaps: []model.Gap{{Kind: "unparsed-file", Path: "build.yml", Line: 3, Reason: "ambiguous input"}}},
			{Repo: b, Read: "complete", Analysis: "complete"},
			{Repo: c, Read: "failed", Analysis: "not-applicable", Reason: "access denied"},
		},
		Findings: []model.Finding{
			{Repo: a, Rule: "LJ-MOD-001", Name: "git-module-floating", Severity: "HIGH", Path: "prod/main.tf", Line: 9,
				Exposure: map[string]string{"root": "production", "ref": "main"}, Subject: "vpc", Evidence: "ref=main", Fix: "Pin the module to a reviewed commit.", Disposition: "expired", Partial: true, Fingerprint: "A",
				Suppression: &model.Suppression{Rule: "LJ-MOD-001", Owner: "platform", Source: "config", Reason: "pending migration", Expires: "2025-01-01"}},
			{Repo: b, Rule: "LJ-IMG-003", Name: "app-image-floating", Severity: "LOW", Path: "container.yml", Line: 8,
				Subject: "deployer", Exposure: map[string]string{"image": "runner:beta"}, Evidence: "mutable tag", Fix: "Replace the tag with a digest.", Disposition: "reported", Fingerprint: "B"},
		},
		Summary: model.Summary{BySeverity: map[string]int{"HIGH": 1, "LOW": 1}, Gate: "high", Gating: 1, ExitCode: 4},
	}
}

func replay(r model.Report) *screen {
	final := make(chan model.Report, 1)
	final <- r
	m := &screen{final: final, noColor: true}
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m.Update(m.Init()())
	return m
}

func key(m *screen, r rune) tea.Cmd {
	event := tea.KeyPressMsg{Code: r}
	if r >= ' ' && r <= '~' {
		event.Text = string(r)
	}
	_, cmd := m.Update(event)
	return cmd
}

func checkView(t *testing.T, m *screen, want ...string) {
	t.Helper()
	v := m.View()
	if !v.AltScreen {
		t.Fatal("not using alternate screen")
	}
	lines := strings.Split(v.Content, "\n")
	if len(lines) != m.height {
		t.Fatalf("expected %d rows, got %d", m.height, len(lines))
	}
	for i, line := range lines {
		if width := ansi.StringWidth(line); width != m.width {
			t.Fatalf("row %d is %d cells at width %d: %q", i, width, m.width, ansi.Strip(line))
		}
	}
	if m.noColor == strings.Contains(v.Content, "\x1b") {
		t.Fatalf("wrong color state (noColor=%v)", m.noColor)
	}
	plain := ansi.Strip(v.Content)
	for _, text := range want {
		if !strings.Contains(plain, text) {
			t.Fatalf("missing %q\n%s", text, plain)
		}
	}
}

func TestOfflineInspector(t *testing.T) {
	r := sample()
	m := replay(r)
	checkView(t, m, "LJ-MOD-001", "1 HIGH", "1 LOW", "Coverage incomplete", "EXIT 4", "production")
	key(m, 'j')
	checkView(t, m, "LJ-IMG-003", "mutable tag")
	key(m, tea.KeyUp)
	key(m, tea.KeyEnter)
	checkView(t, m, "EVIDENCE", "POLICY", "gh:cedar/network")
	key(m, tea.KeyEnd)
	checkView(t, m, "WHY", "pending migration", "Fingerprint")
	key(m, tea.KeyHome)
	key(m, tea.KeyEsc)
	key(m, 'c')
	checkView(t, m, "Discovery", "timeout", "FAILED", "access denied")
	key(m, tea.KeyDown)
	checkView(t, m, "Read", "failed")
	key(m, 'j')
	checkView(t, m, "versions.tf", "build.yml:3", "ambiguous input")
	key(m, '?')
	checkView(t, m, "Keyboard shortcuts", "pgup/down")
	key(m, '?')
	key(m, 'c')
	key(m, 's')
	checkView(t, m, "1/1", "HIGH", "EXIT 4")
	key(m, 's')
	checkView(t, m, "No matches", "1 HIGH", "EXIT 4")
	key(m, tea.KeyEsc)
	key(m, 'r')
	if m.rows[0].Repo.Name != "docs" {
		t.Fatal("repository grouping")
	}
	key(m, 'r')
	if m.rows[0].Repo.Name != "network" {
		t.Fatal("restore severity order")
	}
	key(m, 'g')
	if m.rows[0].Rule != "LJ-IMG-003" {
		t.Fatal("rule grouping")
	}
	if !reflect.DeepEqual(m.result, sample()) {
		t.Fatal("navigation changed the recorded decision")
	}
	if key(m, 'q') == nil {
		t.Fatal("q failed to quit")
	}
}

func TestExportMatchesCLIAndRecoversFromErrors(t *testing.T) {
	m := replay(sample())
	var paths []string
	m.export = func(r model.Report, path string) error {
		paths = append(paths, path)
		if path == "blocked.md" {
			return errors.New("already exists")
		}
		format := strings.Split(path, ".")[1]
		got, err := report.Render(r, format, "all")
		if err != nil {
			t.Fatal(err)
		}
		want, err := report.Render(report.Filter(sample(), "", "container", ""), format, "all")
		if err != nil || !bytes.Equal(got, want) || r.Summary.ExitCode != 4 || len(r.Coverage) != 3 {
			t.Fatal("export and CLI differ")
		}
		return nil
	}
	key(m, 'g')
	key(m, '/')
	for _, r := range "containerx" {
		key(m, r)
	}
	checkView(t, m, "No matches")
	key(m, tea.KeyBackspace)
	key(m, tea.KeyEnter)
	key(m, '/')
	key(m, 'x')
	key(m, tea.KeyEsc)
	checkView(t, m, "LJ-IMG-003", "Filter  container")
	key(m, 'e')
	m.Update(tea.PasteMsg{Content: "bad\npath.md"})
	key(m, tea.KeyEnter)
	if len(paths) != 0 {
		t.Fatal("invalid paste reached writer")
	}
	m.Update(tea.PasteMsg{Content: "blocked.md"})
	key(m, tea.KeyEnter)
	checkView(t, m, "Export failed", "already exists")
	m.Update(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	for _, r := range "a q.md" {
		key(m, r)
	}
	key(m, tea.KeyEnter)
	checkView(t, m, "Saved a q.md")
	key(m, 'e')
	m.Update(tea.PasteMsg{Content: "report.json"})
	key(m, tea.KeyEnter)
	if !reflect.DeepEqual(paths, []string{"blocked.md", "a q.md", "report.json"}) {
		t.Fatal(paths)
	}
}

func TestLayoutAndTerminalControls(t *testing.T) {
	r := sample()
	r.Findings[0].Path = "\x1b]8;;link\a" + strings.Repeat("网络/", 40) + "main.tf"
	r.Findings[0].Evidence = "\x1b[2J\u009b\u202e\n"
	r.Findings[0].Fix = strings.Repeat("a", 320)
	r.Coverage[0].Reason = "\x1b[30m\r"
	for _, size := range [][2]int{{80, 24}, {81, 25}, {114, 32}, {162, 48}} {
		m := replay(r)
		m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		for _, plain := range []bool{true, false} {
			m.noColor = plain
			for _, k := range []rune{tea.KeyHome, tea.KeyEnter, tea.KeyPgDown, tea.KeyEsc, 'c', '?', '?', 'c'} {
				key(m, k)
				checkView(t, m, "EXIT 4", "1 HIGH")
				if strings.ContainsAny(m.View().Content, "\a\u009b\u202e\r") {
					t.Fatal("leaked control character")
				}
			}
		}
		_, cmd := m.Update(tea.WindowSizeMsg{Width: 79, Height: 24})
		if cmd == nil || !m.fallback || m.View().Content != "" || !m.ready {
			t.Fatal("resize lost the final report")
		}
	}
}

func TestLiveEventsAndCancellation(t *testing.T) {
	events := make(chan model.Progress, 8)
	final := make(chan model.Report, 1)
	calls := 0
	m := &screen{events: events, final: final, cancel: func() { calls++ }, noColor: true, width: 86, height: 24}
	r := sample()
	events <- model.Progress{Stage: "Reading", Platform: "gh", Done: 1, Total: 3, Coverage: &r.Coverage[2]}
	m.Update(refresh{})
	checkView(t, m, "Reading", "1 failed", "1 / 3")
	key(m, 'e')
	checkView(t, m, "Export will be available")
	events <- model.Progress{Stage: "Evaluating", Platform: "gh", Done: 2, Total: 3, Coverage: &r.Coverage[2], Findings: r.Findings[:1]}
	close(events)
	m.Update(refresh{})
	checkView(t, m, "Evaluating", "LJ-MOD-001", "1 failed")
	ctrlC := tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	if _, cmd := m.Update(ctrlC); cmd != nil || calls != 1 {
		t.Fatal("first interrupt must keep view open")
	}
	checkView(t, m, "Cancelling")
	r.Summary.ExitCode = 130
	final <- r
	_, cmd := m.Update(refresh{})
	if cmd != nil || !m.ready || len(m.rows) != 2 {
		t.Fatal("published partial result not available for inspection")
	}
	checkView(t, m, "EXIT 130")
	if _, cmd := m.Update(ctrlC); cmd == nil || calls != 1 {
		t.Fatal("post-cutoff interrupt changed scan")
	}

	m = &screen{cancel: func() { calls++ }}
	m.Update(ctrlC)
	if _, cmd := m.Update(ctrlC); cmd == nil || !m.interrupted || calls != 2 {
		t.Fatal("second interrupt must return without re-entering cancellation")
	}
}

func TestFallbackLeavesUnconsumedFinalToCLI(t *testing.T) {
	final := make(chan model.Report, 1)
	m := &screen{final: final}
	final <- sample()
	_, cmd := m.Update(tea.WindowSizeMsg{Width: 120, Height: 23})
	if cmd == nil || !m.fallback || len(final) != 1 {
		t.Fatal("fallback consumed final")
	}
}

func TestArrivalKeepsOpenRepositoryAndHonorsCutoff(t *testing.T) {
	events := make(chan model.Progress, 4)
	final := make(chan model.Report, 1)
	m := &screen{events: events, final: final, width: 110, height: 36, noColor: true}
	r := sample()
	events <- model.Progress{Coverage: &r.Coverage[0]}
	m.Update(refresh{})
	key(m, 'c')
	key(m, tea.KeyEnter)
	checkView(t, m, "gh:cedar/network", "ambiguous input")
	events <- model.Progress{Coverage: &r.Coverage[2]}
	m.Update(refresh{})
	checkView(t, m, "gh:cedar/network", "ambiguous input")
	final <- r
	m.Update(refresh{})
	checkView(t, m, "gh:cedar/network", "ambiguous input")
	// The scan can publish an outcome between two keyboard interrupts.
	m = &screen{stopping: true, final: final}
	final <- r
	_, cmd := m.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	if cmd == nil || m.interrupted || m.result.Summary.ExitCode != 4 {
		t.Fatal("late interrupt discarded the recorded decision")
	}
}

func TestWorkingTreeAndVersionedExplanation(t *testing.T) {
	r := sample()
	r.RulesVersion = "older"
	r.Targets = []model.Target{{Target: "/work/harbor", InventoryBasis: "working-tree", Discovery: "complete"}}
	r.Coverage = []model.Coverage{{Repo: model.Repo{ID: "/work/harbor", Platform: "local"}, Read: "complete", Analysis: "incomplete"}}
	r.Findings = r.Findings[:1]
	f := &r.Findings[0]
	f.Repo = r.Coverage[0].Repo
	f.Preview = true
	f.Exposure["very long fact key from an earlier release"] = "known"
	m := replay(r)
	checkView(t, m, "local · harbor", "Preview rule", "known")
	key(m, tea.KeyEnter)
	key(m, tea.KeyEnd)
	if strings.Contains(m.View().Content, "WHY") {
		t.Fatal("applied current explanation to an older report")
	}
	key(m, 'c')
	checkView(t, m, "INCOMPLETE")
	key(m, tea.KeyEsc)
	key(m, 'e')
	m.Update(tea.PasteMsg{Content: strings.Repeat("directory/", 15) + "report.json"})
	checkView(t, m, "report.json")
	key(m, tea.KeyEsc)
	key(m, tea.KeyPgUp)
	r.Findings = nil
	r.Summary.BySeverity = nil
	m = replay(r)
	checkView(t, m, "Coverage incomplete", "Press c", "0 HIGH")
}

func TestInspectionFollowsTheFindingAsHigherSeveritiesArrive(t *testing.T) {
	events := make(chan model.Progress, 2)
	final := make(chan model.Report, 1)
	m := &screen{events: events, final: final, width: 112, height: 32, noColor: true}
	r := sample()
	events <- model.Progress{Coverage: &r.Coverage[1], Findings: r.Findings[1:]}
	m.Update(refresh{})
	key(m, tea.KeyEnter)
	events <- model.Progress{Coverage: &r.Coverage[0], Findings: r.Findings[:1]}
	m.Update(refresh{})
	checkView(t, m, "LJ-IMG-003", "mutable tag", "1 HIGH")
	final <- r
	m.Update(refresh{})
	checkView(t, m, "LJ-IMG-003", "EXIT 4")
}

func TestQuitDuringScanWaitsForPublication(t *testing.T) {
	final := make(chan model.Report, 1)
	cancelled := false
	m := &screen{final: final, cancel: func() { cancelled = true }}
	if key(m, 'q') != nil || !cancelled {
		t.Fatal("quit did not request cancellation and wait")
	}
	r := sample()
	r.Summary.ExitCode = 130
	final <- r
	_, cmd := m.Update(refresh{})
	if cmd == nil || !reflect.DeepEqual(r, m.result) {
		t.Fatal("quit discarded the cancelled scan")
	}
}
