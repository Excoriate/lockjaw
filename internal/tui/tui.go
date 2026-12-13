// Package tui presents scan events and the final immutable report on stderr.
package tui

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"

	"github.com/Excoriate/lockjaw/internal/browser"
	"github.com/Excoriate/lockjaw/internal/links"
	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/report"
)

const (
	minWidth  = 80
	minHeight = 24
)

// ErrInterrupted reports a second interrupt while the scan is still active.
var ErrInterrupted = errors.New("scan interrupted twice")

var severities = []string{"", "HIGH", "MEDIUM", "LOW", "INFO"}

type screen struct {
	events  <-chan model.Progress
	final   <-chan model.Report
	cancel  func()
	export  func(model.Report, string) error
	open    func(string) error
	links   links.Index
	opening bool

	result                                           model.Report
	latest                                           model.Progress
	liveRows                                         map[string]int
	ready, stopping, quitting, fallback, interrupted bool

	width, height             int
	noColor                   bool
	rows                      []model.Finding
	coverage                  []model.Coverage
	selected, covered, scroll int
	hiddenGates               int
	exportRoot                string
	ledger, detail, help      bool
	listOnly, gating          bool
	splitOffset               int
	severity                  int
	group, query              string
	filterFocus               string
	prompt, input, notice     string
}

// Run leaves stdout and publication to the caller. A small terminal can hand
// control back before or after consuming the final result.
func Run(events <-chan model.Progress, final <-chan model.Report, cancel func(), export func(model.Report, string) error, noColor bool) (model.Report, bool, error) {
	m := &screen{events: events, final: final, cancel: cancel, export: export, open: browser.Open, noColor: noColor}
	p := tea.NewProgram(m, tea.WithOutput(os.Stderr), tea.WithoutSignalHandler())
	_, err := p.Run()
	if m.interrupted {
		return model.Report{}, false, ErrInterrupted
	}
	if !m.ready {
		return model.Report{}, m.fallback, err
	}
	return m.result, m.fallback, err
}

type refresh struct{}

func (m *screen) Init() tea.Cmd { return func() tea.Msg { return refresh{} } }

// The UI thread is the sole channel reader. A timeout, resize or render error
// cannot strand a goroutine that races the CLI for the one final report.
func (m *screen) takeFinal() bool {
	if !m.ready {
		select {
		case r := <-m.final:
			m.result, m.ready = r, true
			m.links = links.New(r)
			// Quit can win the race with a refresh. Its last frame must
			// use rows from this report, never the unfinished scan.
			m.rebuild()
		default:
		}
	}
	return m.ready
}

func (m *screen) poll() tea.Cmd {
	// Live coverage does not yet include target rows. Preserve an open
	// repository when rows move under it or discovery rows arrive.
	var repo string
	if m.ledger && m.detail && m.covered < len(m.coverage) {
		repo = m.coverage[m.covered].Repo.Key()
	}
	if m.takeFinal() {
		m.focusRepo(repo)
		if m.quitting {
			return tea.Quit
		}
		return nil
	}
	changed := false
drain:
	for range 256 {
		select {
		case e, ok := <-m.events:
			if !ok {
				m.events = nil
				break drain
			}
			m.latest = e
			if e.Coverage != nil {
				if m.liveRows == nil {
					m.liveRows = map[string]int{}
				}
				key := e.Coverage.Repo.Key()
				if i, found := m.liveRows[key]; found {
					m.result.Coverage[i] = *e.Coverage
				} else {
					m.liveRows[key] = len(m.result.Coverage)
					m.result.Coverage = append(m.result.Coverage, *e.Coverage)
				}
				changed = true
			}
			if len(e.Findings) > 0 {
				changed = true
				m.result.Findings = append(m.result.Findings, e.Findings...)
				if m.result.Summary.BySeverity == nil {
					m.result.Summary.BySeverity = map[string]int{}
				}
				for _, f := range e.Findings {
					m.result.Summary.BySeverity[f.Severity]++
				}
			}
		default:
			break drain
		}
	}
	if changed {
		m.rebuild()
		m.focusRepo(repo)
	}
	return tea.Tick(45*time.Millisecond, func(time.Time) tea.Msg { return refresh{} })
}

func (m *screen) focusRepo(repo string) {
	if repo == "" {
		return
	}
	for i, c := range m.coverage {
		if c.Repo.Key() == repo {
			m.covered = i + len(m.result.Targets)
			return
		}
	}
	m.detail = false
	m.scroll = 0
}

func (m *screen) filtered() model.Report {
	text := m.query
	if m.prompt == "Filter" {
		text = m.input
	}
	return report.Filter(m.result, model.Filter{Text: text, Severity: severities[m.severity], GatingOnly: m.gating})
}

// Display grouping never changes export order or the recorded decision.
func (m *screen) rebuild() {
	var focus string
	if m.prompt == "Filter" {
		focus = m.filterFocus
	} else if m.selected < len(m.rows) && (m.ready || m.detail && !m.ledger) {
		focus = m.rows[m.selected].Fingerprint
	}
	m.rows = m.filtered().Findings
	// A report may itself be a projection, including reports saved before
	// selection metadata existed. Count the rows that are actually visible.
	m.hiddenGates = m.result.Summary.Gating
	for _, f := range m.rows {
		if f.Gating() {
			m.hiddenGates--
		}
	}
	if m.group != "" || !m.ready {
		slices.SortStableFunc(m.rows, func(a, b model.Finding) int {
			switch m.group {
			case "rule":
				return cmp.Or(cmp.Compare(a.Rule, b.Rule), model.Compare(a, b))
			case "repo":
				return cmp.Or(cmp.Compare(a.Repo.Label(), b.Repo.Label()), model.Compare(a, b))
			}
			return model.Compare(a, b)
		})
	}
	if focus != "" {
		m.selected = 0
		if i := slices.IndexFunc(m.rows, func(f model.Finding) bool { return f.Fingerprint == focus }); i >= 0 {
			m.selected = i
		}
	}
	m.selected = min(m.selected, max(0, len(m.rows)-1))
	m.coverage = slices.Clone(m.result.Coverage)
	slices.SortStableFunc(m.coverage, func(a, b model.Coverage) int { return cmp.Compare(priority(a), priority(b)) })
	m.covered = min(m.covered, max(0, len(m.result.Targets)+len(m.coverage)-1))
}

func priority(c model.Coverage) int {
	switch {
	case c.Read == "failed":
		return 0
	case c.Read == "partial" || c.Analysis == "incomplete":
		return 1
	case c.Read == "skipped":
		return 2
	default:
		return 3
	}
}

func (m *screen) position() (int, int) {
	if m.ledger {
		return m.covered, len(m.result.Targets) + len(m.coverage)
	}
	return m.selected, len(m.rows)
}

// Only a settled selection has a stable repository and revision.
func (m *screen) destinations() (file, repo, unavailable string) {
	i, n := m.position()
	var selectedRepo model.Repo
	switch {
	case !m.ready:
		return "", "", "Web links are available after the scan."
	case n == 0:
		return "", "", "No web link. No finding selected."
	case !m.ledger:
		selectedRepo = m.rows[i].Repo
	case i < len(m.result.Targets):
		return "", "", "Select a repository below the discovery rows."
	default:
		selectedRepo = m.coverage[i-len(m.result.Targets)].Repo
	}
	if selectedRepo.Platform == "local" {
		return "", "", "No web link for a local working tree."
	}
	repo = m.links.Repository(selectedRepo)
	if repo == "" {
		return "", "", "No web link for this repository or host."
	}
	if !m.ledger {
		file = m.links.File(m.rows[i])
	}
	return file, repo, ""
}

type browserResult struct{ failed bool }

func (m *screen) openWeb(file bool) tea.Cmd {
	source, address, unavailable := m.destinations()
	switch {
	case unavailable != "":
		m.notice = unavailable
	case m.opening:
		m.notice = "Waiting for the browser…"
	case file && m.ledger:
		m.notice = "Press c to choose a finding, then o to open its file."
	case file && source == "":
		m.notice = "No link to the scanned revision. Press O to open the repository."
	default:
		if file {
			address = source
		}
		// Capture the destination now. Navigation can continue during launch.
		open := m.open
		m.opening = true
		m.notice = "Opening browser…"
		return func() tea.Msg { return browserResult{failed: open(address) != nil} }
	}
	return nil
}

func (m *screen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		if m.width < minWidth || m.height < minHeight {
			m.fallback = true
			return m, tea.Quit
		}
		m.scroll = 0
	case refresh:
		if !m.ready {
			return m, m.poll()
		}
	case browserResult:
		m.opening = false
		if m.prompt == "" && !m.help {
			m.notice = "Sent link to browser."
			if msg.failed {
				m.notice = "Browser failed. Find the web link at the end of details."
			}
		}
	case tea.KeyPressMsg:
		if msg.IsRepeat && m.prompt == "" && (msg.String() == "o" || msg.String() == "O") {
			return m, nil
		}
		return m, m.key(msg.String(), msg.Text)
	case tea.PasteMsg:
		if m.prompt != "" {
			m.edit("", msg.Content)
		}
	}
	return m, nil
}

func (m *screen) key(k, text string) tea.Cmd {
	m.notice = ""
	if k == "ctrl+c" || k == "q" && m.prompt == "" {
		if m.takeFinal() {
			return tea.Quit
		}
		if m.stopping && k == "ctrl+c" {
			m.interrupted = true
			return tea.Quit
		}
		if m.cancel != nil && !m.stopping {
			m.cancel()
		}
		m.stopping = true
		m.quitting = k == "q"
		return nil
	}
	if m.prompt != "" {
		m.edit(k, text)
		return nil
	}
	if m.help {
		if k == "?" || k == "esc" || k == "enter" {
			m.help = false
		}
		return nil
	}
	_, n := m.position()
	switch k {
	case "?":
		m.help = true
	case "o", "O":
		return m.openWeb(k == "o")
	case "tab":
		m.listOnly = !m.detail && !m.listOnly
		m.detail, m.scroll = false, 0
	case "[", "]":
		m.listOnly, m.detail, m.scroll = false, false, 0
		if k == "[" {
			m.splitOffset = max(-20, m.splitOffset-10)
		} else {
			m.splitOffset = min(30, m.splitOffset+10)
		}
	case "c":
		m.ledger = !m.ledger
		m.detail, m.scroll = false, 0
	case "enter":
		if n > 0 {
			m.detail = !m.detail
			m.scroll = 0
		}
	case "esc":
		switch {
		case m.detail:
			m.detail = false
			m.scroll = 0
		case m.ledger:
			m.ledger = false
		default:
			m.query, m.severity, m.group, m.gating = "", 0, "", false
			m.rebuild()
		}
	case "/":
		m.prompt, m.input = "Filter", m.query
		m.filterFocus = ""
		if m.selected < len(m.rows) {
			m.filterFocus = m.rows[m.selected].Fingerprint
		}
		m.detail, m.ledger, m.scroll = false, false, 0
	case "e":
		if !m.ready {
			m.notice = "Export will be available when the scan finishes."
		} else {
			m.prompt, m.input = "Export", ""
			m.exportRoot, _ = os.Getwd()
		}
	case "s", "g", "r", "f":
		if k == "f" && !m.ready {
			m.notice = "Gating findings are available after the scan."
			return nil
		}
		m.detail, m.ledger, m.scroll = false, false, 0
		switch k {
		case "s":
			m.severity = (m.severity + 1) % len(severities)
		case "f":
			m.gating = !m.gating
		default:
			group := "repo"
			if k == "g" {
				group = "rule"
			}
			if m.group == group {
				group = ""
			}
			m.group = group
		}
		m.rebuild()
	case "down", "j", "up", "k", "pgup", "pgdown", "home", "end":
		m.move(k)
	}
	return nil
}

func (m *screen) move(key string) {
	index, n := m.position()
	step := max(1, m.bodyHeight()/2)
	if m.detail {
		step = max(1, m.bodyHeight())
		index = m.scroll
		n = max(1, len(m.details(m.width-4))-m.bodyHeight()+1)
	}
	switch key {
	case "up", "k":
		index--
	case "down", "j":
		index++
	case "pgup":
		index -= step
	case "pgdown":
		index += step
	case "home":
		index = 0
	case "end":
		index = n - 1
	}
	index = max(0, min(index, n-1))
	switch {
	case m.detail:
		m.scroll = index
	case m.ledger:
		m.covered = index
	default:
		m.selected = index
	}
}

// The CLI resolves a relative output path in the launch directory. An
// export from a saved scan does not inherit the report's directory.
func (m *screen) exportFolder() string {
	dir := filepath.Dir(m.input)
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(cmp.Or(m.exportRoot, "current directory"), dir)
	}
	return report.Text(dir)
}

func (m *screen) edit(key, text string) {
	switch key {
	case "esc":
		if m.prompt == "Filter" {
			m.input = m.query
			m.rebuild()
		}
		m.prompt, m.input = "", ""
		return
	case "enter":
		if m.prompt == "Export" {
			if m.input == "" {
				m.notice = "Enter a new file path."
				return
			}
			if err := m.export(m.filtered(), m.input); err != nil {
				m.notice = fmt.Sprintf("Export failed · %s", report.Text(err.Error()))
				return
			}
			m.notice = "Saved " + filepath.Base(m.input) + "  ·  " + m.exportFolder()
		} else {
			m.query = m.input
		}
		m.prompt, m.input = "", ""
		return
	case "backspace", "ctrl+h":
		_, size := utf8.DecodeLastRuneInString(m.input)
		m.input = m.input[:len(m.input)-size]
	case "ctrl+u":
		m.input = ""
	default:
		if report.Text(text) != text || len(m.input)+len(text) > 4096 {
			m.notice = "Use a single line of printable text, up to 4096 bytes."
			return
		}
		m.input += text
	}
	if m.prompt == "Filter" {
		m.rebuild()
	}
}
