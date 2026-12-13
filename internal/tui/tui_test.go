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

func TestShortSearchDoesNotMatchFingerprintFragments(t *testing.T) {
	r := sample()
	r.Findings[0].Path = "a3/main.tf"
	r.Findings[1].Fingerprint = "a3b4c5d6" + strings.Repeat("f", 56)
	for query, want := range map[string]int{"a3": 0, "A3B4C5D6": 1, r.Findings[1].Fingerprint: 1} {
		m := replay(r)
		key(m, '/')
		for _, c := range query {
			key(m, c)
		}
		if len(m.rows) != 1 || m.rows[0].Rule != r.Findings[want].Rule {
			t.Errorf("wrong match for %q: %v", query, m.rows)
		}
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
		want, err := report.Render(report.Filter(sample(), model.Filter{Text: "container"}), format, "all")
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
		key(m, 'f')
		key(m, ']')
		selected, offset := m.selected, m.splitOffset
		_, cmd := m.Update(tea.WindowSizeMsg{Width: 79, Height: 24})
		if cmd != nil || m.fallback || !strings.Contains(m.View().Content, "80×24") || !m.ready {
			t.Fatal("resize lost the final report")
		}
		key(m, 'f')
		m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		if !m.gating || m.selected != selected || offset != m.splitOffset {
			t.Fatal("resize changed the selection, filter or split")
		}
		checkView(t, m, "EXIT 4", "Gating")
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

func TestOpenSelectedSource(t *testing.T) {
	r := sample()
	sha := strings.Repeat("a", 40)
	r.Coverage[0].Commit = sha
	m := replay(r)
	var opened []string
	m.open = func(url string) error {
		opened = append(opened, url)
		return nil
	}
	checkView(t, m, "o open file", "O open repo")
	cmd := key(m, 'o')
	if cmd == nil || len(opened) != 0 || key(m, 'O') != nil {
		t.Fatal("expected one pending browser request")
	}
	key(m, 'j')
	m.Update(cmd())
	checkView(t, m, "Sent link to browser", "LJ-IMG-003")
	if key(m, 'o') != nil {
		t.Fatal("opened a file without a scanned revision")
	}
	checkView(t, m, "No link to the scanned revision")
	m.Update(key(m, 'O')())
	key(m, 'c')
	if key(m, 'O') != nil {
		t.Fatal("opened a discovery row")
	}
	key(m, 'j')
	key(m, tea.KeyEnter)
	m.Update(key(m, 'O')())
	if key(m, 'o') != nil {
		t.Fatal("opened a finding from coverage")
	}
	file := "https://github.com/cedar/network/blob/" + sha + "/prod/main.tf#L9"
	if !reflect.DeepEqual(opened, []string{file, "https://github.com/cedar/docs", "https://github.com/cedar/private"}) {
		t.Fatal(opened)
	}
	key(m, 'c')
	key(m, tea.KeyHome)
	key(m, tea.KeyEnter)
	key(m, tea.KeyEnd)
	checkView(t, m, "WEB", "https://github.com/cedar/network", "#L9")
	if !strings.Contains(strings.Join(strings.Fields(m.View().Content), ""), file) {
		t.Fatal("source URL was truncated")
	}
	m.open = func(string) error { return errors.New("private error\x1b[2J") }
	m.Update(key(m, 'o')())
	checkView(t, m, "Browser failed", "EXIT 4")
	if strings.Contains(m.View().Content, "private error") {
		t.Fatal("echoed opener error")
	}
}

func TestBrowserRequiresIntentAndSafeSelection(t *testing.T) {
	m := replay(sample())
	for _, mode := range []rune{'?', '/', 'e'} {
		key(m, mode)
		for _, k := range "oOf[]" {
			if key(m, k) != nil {
				t.Fatalf("shortcut %c active in %c", k, mode)
			}
		}
		key(m, tea.KeyEsc)
	}
	if _, cmd := m.Update(tea.KeyPressMsg{Code: 'O', Text: "O", IsRepeat: true}); cmd != nil {
		t.Fatal("repeat launched browser")
	}
	for _, repo := range []model.Repo{
		{Platform: "local", Name: "offline", ID: "/tmp/offline"},
		{Platform: "gh", Org: "cedar", Name: "network", URL: "https://example.org"},
		{Platform: "gh", Org: "cedar", Name: "a\u200b\ufeff\u2060b"},
	} {
		r := sample()
		r.Coverage[0].Repo, r.Findings[0].Repo = repo, repo
		r.Coverage[0].Commit = strings.Repeat("a", 40)
		m = replay(r)
		if key(m, 'O') != nil || key(m, 'o') != nil {
			t.Fatal("unsafe or local destination")
		}
		checkView(t, m, "No web link")
	}
	m = &screen{width: 80, height: 24, noColor: true}
	if key(m, 'o') != nil || key(m, 'O') != nil {
		t.Fatal("opened an unsettled row")
	}
	key(m, 'f')
	checkView(t, m, "after the scan")
}

func TestGatingFilterAndExport(t *testing.T) {
	r := sample()
	for _, disposition := range []string{"accepted", "suppressed", "suppressed-untrusted", "gating"} {
		f := r.Findings[0]
		f.Disposition, f.Fingerprint = disposition, disposition
		r.Findings = append(r.Findings, f)
	}
	r.Summary.Gating, r.Summary.BySeverity["HIGH"] = 3, 5
	m := replay(r)
	key(m, 'f')
	checkView(t, m, "Gating", "1/3", "EXIT 4", "Coverage incomplete")
	var exported model.Report
	m.export = func(r model.Report, _ string) error { exported = r; return nil }
	key(m, 'e')
	checkView(t, m, ".tsv", ".txt")
	m.Update(tea.PasteMsg{Content: "selected.tsv"})
	key(m, tea.KeyEnter)
	want := r
	want.Findings = []model.Finding{r.Findings[0], r.Findings[4], r.Findings[5]}
	want.Selection = &model.Selection{Original: 6, Selected: 3, Gating: 3, BySeverity: map[string]int{"HIGH": 3, "MEDIUM": 0, "LOW": 0, "INFO": 0}, Filters: []model.Filter{{GatingOnly: true}}}
	if !reflect.DeepEqual(exported, want) || !reflect.DeepEqual(m.result, r) || len(r.Findings) != 6 {
		t.Fatal("filter changed coverage, disposition, export order or decision")
	}
	key(m, '/')
	m.Update(tea.PasteMsg{Content: "deployer"})
	key(m, tea.KeyEnter)
	checkView(t, m, "No matches", "3 gating")
	key(m, 'f')
	checkView(t, m, "LJ-IMG-003", "1/1", "EXIT 4")
	key(m, tea.KeyEsc)
	checkView(t, m, "2/6", "LJ-IMG-003")
}

func TestResizeListAndDetails(t *testing.T) {
	r := sample()
	r.Findings[1].Repo = model.Repo{Platform: "ado", Org: strings.Repeat("umbrella", 8), Project: "Applications", Name: "service-web"}
	r.Coverage[1].Repo = r.Findings[1].Repo
	r.Coverage[1].Commit = strings.Repeat("b", 40)
	m := replay(r)
	key(m, 'j')
	divider := func() int {
		for line := range strings.SplitSeq(ansi.Strip(m.View().Content), "\n") {
			if prefix, _, ok := strings.Cut(line, "│"); ok {
				return ansi.StringWidth(prefix)
			}
		}
		return 0
	}
	for _, width := range []int{200, 80, 115} {
		m.Update(tea.WindowSizeMsg{Width: width, Height: 24})
		checkView(t, m, "service-web", "2/2", "tab list", "[ ] resize", "o open file", "? help", "q quit")
		defaultWidth := divider()
		if defaultWidth < width*4/10 {
			t.Fatal("list capped", defaultWidth)
		}
		key(m, ']')
		wider := divider()
		if wider <= defaultWidth {
			t.Fatal("list did not widen")
		}
		key(m, tea.KeyTab)
		checkView(t, m, "tab split", "service-web", "2/2")
		if divider() != 0 {
			t.Fatal("full list still split")
		}
		key(m, tea.KeyEnter)
		checkView(t, m, "Repository", "service-web", "LJ-IMG-003")
		key(m, tea.KeyEsc)
		key(m, tea.KeyTab)
		if divider() != wider {
			t.Fatal("split width lost")
		}
		key(m, '[')
		key(m, '[')
		if divider() >= defaultWidth {
			t.Fatal("list did not narrow")
		}
		key(m, ']')
		key(m, '?')
		checkView(t, m, "Narrow or widen", "full list", "Shift + o", "Export filtered", "ctrl+c")
		key(m, '?')
	}
}

func TestCancelFilterRestoresSelection(t *testing.T) {
	m := replay(sample())
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	key(m, tea.KeyEnd)
	checkView(t, m, "2/2", "LJ-IMG-003")
	key(m, '/')
	for _, k := range "qf[]?rgc" {
		key(m, k)
	}
	checkView(t, m, "No matches")
	key(m, tea.KeyEsc)
	checkView(t, m, "2/2", "LJ-IMG-003")
}

func TestFixedSubsetAndLongNames(t *testing.T) {
	r := sample()
	r.Findings = r.Findings[:1]
	m := replay(r)
	if !strings.Contains(m.View().Content, "Subset 1 of 2") {
		t.Fatal("fixed subset looks like a full report")
	}
	a := shortName("infrastructure-team-service-development", 19)
	b := shortName("infrastructure-team-service-production", 19)
	if a == b || !strings.HasPrefix(b, "infra") || !strings.HasSuffix(a, "ment") || ansi.StringWidth(b) != 19 {
		t.Fatal(a, b)
	}
}
