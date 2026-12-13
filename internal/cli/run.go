package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Excoriate/lockjaw/internal/cache"
	"github.com/Excoriate/lockjaw/internal/identity"
	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/policy"
	"github.com/Excoriate/lockjaw/internal/registry"
	"github.com/Excoriate/lockjaw/internal/report"
	"github.com/Excoriate/lockjaw/internal/scan"
	"github.com/Excoriate/lockjaw/internal/source"
	"github.com/Excoriate/lockjaw/internal/target"
	"github.com/Excoriate/lockjaw/internal/tui"
	"golang.org/x/term"
)

func terminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }
func (o options) interactive() bool {
	_, ci := os.LookupEnv("CI")
	return !o.noTUI && !o.quiet && !ci && o.output == "" && o.format == "table" && os.Getenv("TERM") != "dumb" && terminal(os.Stdin) && terminal(os.Stdout) && terminal(os.Stderr)
}

func (o options) prepare(ctx context.Context, auth bool) (scan.Run, string) {
	now := time.Now().UTC()
	o.policy.Today = now.Format(time.DateOnly)
	p := scan.Plan{Targets: o.targets, Inventory: o.expected, Filters: o.filters, Ref: o.ref, Concurrency: o.workers, Remotes: map[scan.Scope]scan.Remote{}}
	budgets := map[string]*source.Budget{}
	var dir string
	var public func(context.Context, *http.Request) error
	for _, t := range o.targets {
		if t.Platform == "local" {
			continue
		}
		key := scan.Account(t.Platform, t.Org)
		if _, ok := p.Remotes[key]; ok {
			continue
		}
		if !o.noCache && !auth {
			dir, _ = cacheDir()
		}
		base := o.adoURL
		if t.Platform == "gh" {
			base = o.ghHost
		}
		cred, err := identity.Resolve(ctx, t.Platform, t.Org, base)
		if err != nil {
			p.Remotes[key] = scan.Remote{Err: fmt.Errorf("%w: %w", source.ErrAuth, err)}
			fmt.Fprintf(os.Stderr, "lockjaw: %s authentication: %s\n", t.Platform, report.Text(err.Error()))
			continue
		}
		if auth {
			fmt.Fprintf(os.Stderr, "%s:%s  %s  ·  %s\n", t.Platform, t.Org, cred.Label, identity.Check(ctx, cred, t.Platform, t.Org, base))
		} else if !o.quiet && (terminal(os.Stderr) || o.verbose) {
			fmt.Fprintf(os.Stderr, "%s:%s  ·  %s\n", t.Platform, t.Org, cred.Label)
		}
		if t.Platform == "gh" && base == "" {
			public = cred.Authorize
		}
		budgetKey := t.Platform + ":" + cred.Label
		if budgets[budgetKey] == nil {
			budgets[budgetKey] = new(source.Budget)
		}
		opts := source.Options{Budget: budgets[budgetKey], Platform: t.Platform, BaseURL: base, CacheDir: dir, Batch: o.batch, MaxArchiveMB: o.maxArchive, Select: scan.Selected, Authorize: cred.Authorize}
		p.Remotes[key] = scan.Remote{Reader: source.New(opts), Credential: cred.Label}
		if t.Platform == "gh" && base == "" {
			p.Remotes[scan.Scope{Platform: "gh"}] = scan.Remote{Reader: source.New(opts)}
		}
	}
	run := scan.Run{Plan: p, Policy: o.policy, Version: version()["version"], Now: now}
	if o.policy.Options.CompromiseWindow != "" {
		run.Registry = registry.New(o.window, public)
	}
	return run, dir
}

func check(ctx context.Context, p scan.Plan) int {
	inv := p.Discover(ctx, func(model.Progress) {})
	var b strings.Builder
	ok := true
	for _, t := range inv.Targets {
		fmt.Fprintf(&b, "%s  ·  %d visible  ·  %s  %s\n", report.Text(t.Target), t.Repos.Discovered, t.Discovery, report.Text(t.Reason))
		if t.Discovery != "complete" {
			ok = false
		}
	}
	for _, c := range inv.Rows {
		if c.Read == "failed" {
			ok = false
			fmt.Fprintln(&b, report.Text(c.Repo.Label()), report.Text(c.Reason))
		}
	}
	b.WriteString("Listing only. A scan checks access to file contents.\n")
	return policy.Exit(false, inv.AuthFailed, ctx.Err() == context.Canceled, text(b.String()) != 0, ok, false, false)
}

func reopen(name string) (model.Report, error) {
	var r model.Report
	data, err := os.ReadFile(name)
	if err != nil {
		return r, err
	}
	if json.Unmarshal(data, &r) != nil || r.Schema != model.Schema || r.Targets == nil || r.Coverage == nil || r.Findings == nil || r.Summary.BySeverity == nil || !slices.Contains([]int{0, 1, 3, 4, 130}, r.Summary.ExitCode) {
		return r, errors.New("expected a lockjaw/report/v1 JSON report")
	}
	if !consistent(r) || r.Summary.CoverageComplete != policy.Complete(r.Targets, r.Coverage) || r.Summary.ExitCode != policy.Exit(false, r.Summary.ExitCode == 3, r.Summary.ExitCode == 130, false, r.Summary.CoverageComplete, r.Options.AllowPartial, r.Summary.Gating > 0) {
		return r, errors.New("saved report has inconsistent coverage or exit status")
	}
	return r, nil
}

// A saved projection can omit findings. It cannot contain more failures than
// the unfiltered decision or invent a repository outside the coverage ledger.
func consistent(r model.Report) bool {
	if len(r.Targets) == 0 || r.Options.FailOn != r.Summary.Gate || !slices.Contains([]string{"none", "high", "medium", "low"}, r.Summary.Gate) {
		return false
	}
	total := 0
	for _, severity := range []string{"HIGH", "MEDIUM", "LOW", "INFO"} {
		count, ok := r.Summary.BySeverity[severity]
		if !ok || count < 0 {
			return false
		}
		total += count
	}
	observed := map[string]bool{}
	for _, row := range r.Coverage {
		if row.Read == "complete" || row.Read == "partial" {
			observed[row.Repo.Key()] = true
		}
	}
	counts := map[string]int{}
	gating := 0
	for _, f := range r.Findings {
		if !observed[f.Repo.Key()] || model.Rank(f.Severity) == 0 || f.Line < 1 || len(f.Fingerprint) != 64 {
			return false
		}
		counts[f.Severity]++
		if counts[f.Severity] > r.Summary.BySeverity[f.Severity] {
			return false
		}
		switch f.Disposition {
		case "gating", "expired", "suppressed-untrusted":
			gating++
		case "reported", "accepted", "suppressed":
		default:
			return false
		}
	}
	return gating <= r.Summary.Gating && r.Summary.Gating-gating <= total-len(r.Findings)
}

// Interrupts and the publication cutoff share one owner. A second interrupt
// during the scan stops waiting for partial output. Publication is indivisible.
type interrupts struct {
	mu                   sync.Mutex
	stop                 context.CancelFunc
	cancelled, rendering bool
}

func (s *interrupts) interrupt() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rendering {
		return
	}
	if s.cancelled {
		os.Exit(130)
	}
	s.cancelled = true
	s.stop()
}
func (s *interrupts) cutoff(r *model.Report) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rendering = true
	if s.cancelled && r.Summary.ExitCode != 3 {
		r.Summary.ExitCode = 130
	}
}

// A previously generated report can be replaced. A selected source or
// explicit input file must survive even a misspelled output path.
func (o options) replacesInput() bool {
	if o.output == "" || o.output == "-" {
		return false
	}
	dst, err := os.Stat(o.output)
	if err != nil || !dst.Mode().IsRegular() {
		return false
	}
	for _, name := range append([]string{o.baseline, o.config, o.inventory}, o.files...) {
		if src, err := os.Stat(name); err == nil && os.SameFile(src, dst) {
			return true
		}
	}
	out, err := filepath.Abs(o.output)
	if err != nil {
		return true
	}
	out, err = filepath.EvalSymlinks(out)
	if err != nil {
		return true
	}
	for _, t := range o.targets {
		if t.Platform != "local" {
			continue
		}
		root, err := filepath.EvalSymlinks(t.Directory)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(root, out)
		if err == nil && filepath.IsLocal(rel) && scan.Selected(filepath.ToSlash(rel)) {
			return true
		}
	}
	return false
}

func execute(cmd string, o options) int {
	if o.replacesInput() {
		return bad(errors.New("choose a different output file to preserve the input"))
	}
	ctx, stop := context.WithTimeout(context.Background(), o.timeout)
	defer stop()
	controls := &interrupts{stop: stop}
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt)
	defer signal.Stop(signals)
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		for {
			select {
			case <-finished:
				return
			case <-signals:
				controls.interrupt()
			}
		}
	}()
	interactive := o.interactive() && cmd != "baseline" && cmd != "auth"
	events := make(chan model.Progress, 512)
	final := make(chan model.Report, 1)
	if cmd == "view" {
		r, err := reopen(o.files[0])
		if err != nil {
			return bad(err)
		}
		controls.cutoff(&r)
		final <- report.Filter(r, o.rule, o.filter, o.severity)
	} else {
		run, dir := o.prepare(ctx, cmd == "auth")
		if cmd == "auth" {
			return check(ctx, run.Plan)
		}
		if !slices.ContainsFunc(o.targets, func(t target.Target) bool {
			return t.Platform == "local" || run.Plan.Remotes[scan.Account(t.Platform, t.Org)].Err == nil
		}) {
			return 3
		}
		useEvents := interactive
		var last time.Time
		run.Notify = func(e model.Progress) {
			if useEvents {
				if len(e.Findings) > 0 && (o.rule != "" || o.filter != "" || o.severity != "") {
					e.Findings = report.Filter(model.Report{Findings: e.Findings}, o.rule, o.filter, o.severity).Findings
				}
				select {
				case events <- e:
				default:
				}
				return
			}
			if !o.quiet && (o.verbose || terminal(os.Stderr)) && (time.Since(last) > time.Second || e.Done == e.Total) {
				count := fmt.Sprint(e.Done)
				if e.Total > 0 {
					count += fmt.Sprintf("/%d", e.Total)
				}
				fmt.Fprintf(os.Stderr, "%s  %s  ·  %d calls  %s\n", e.Stage, count, e.Calls, report.Text(e.Name))
				last = time.Now()
			}
		}
		go func() {
			r := run.Execute(ctx)
			if dir != "" {
				if err := cache.Prune(dir, int64(o.cacheMB)<<20); err != nil {
					fmt.Fprintln(os.Stderr, "lockjaw: cache pruning failed:", report.Text(err.Error()))
				}
			}
			controls.cutoff(&r)
			final <- report.Filter(r, o.rule, o.filter, o.severity)
		}()
	}
	var r model.Report
	if interactive {
		_, noColor := os.LookupEnv("NO_COLOR")
		result, fallback, err := tui.Run(events, final, controls.interrupt, export, noColor || o.color == "never")
		r = result
		if errors.Is(err, tui.ErrInterrupted) {
			return 130
		}
		if err != nil || fallback {
			interactive = false
			fmt.Fprintln(os.Stderr, "lockjaw: interactive view unavailable. Using plain output (minimum 80×24).")
		}
	}
	if r.Schema == "" {
		r = <-final
	}
	if r.Summary.ExitCode == 3 {
		fmt.Fprintln(os.Stderr, "lockjaw: authentication failed. Run 'lockjaw auth check' with the same targets and check read access.")
		return 3
	}
	if cmd == "baseline" {
		if !r.Summary.CoverageComplete || r.Summary.ExitCode == 130 {
			fmt.Fprintln(os.Stderr, "lockjaw: baseline unchanged because the scan did not finish with complete coverage")
			if r.Summary.ExitCode == 130 {
				return 130
			}
			return 4
		}
		return jsonOutput(o.output, policy.Record(r))
	}
	if interactive {
		if text(report.Summary(r)) != 0 {
			return policy.Exit(false, false, r.Summary.ExitCode == 130, true, false, false, false)
		}
	} else {
		b, err := report.Render(r, o.format, o.show)
		if deliver(o.output, b, err) != 0 {
			return policy.Exit(false, false, r.Summary.ExitCode == 130, true, false, false, false)
		}
		if o.output != "" && o.output != "-" && !o.quiet && terminal(os.Stderr) {
			fmt.Fprint(os.Stderr, report.Summary(r))
		}
	}
	return r.Summary.ExitCode
}
