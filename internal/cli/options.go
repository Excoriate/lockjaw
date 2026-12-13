package cli

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/policy"
	"github.com/Excoriate/lockjaw/internal/registry"
	"github.com/Excoriate/lockjaw/internal/rules"
	"github.com/Excoriate/lockjaw/internal/scan"
	"github.com/Excoriate/lockjaw/internal/target"
	"github.com/spf13/pflag"
)

type options struct {
	format, output, show, rule, filter, severity, color string
	config, baseline, inventory, ref, ghHost, adoURL    string
	htmlFile, group, scope, consumerOf                  string
	brief                                               bool
	limit, offset                                       int
	plain, open, gating, rowsOnly, force                bool
	noTUI, noCache, quiet, verbose                      bool
	batch, maxArchive, cacheMB, workers                 int
	timeout                                             time.Duration
	files                                               []string
	filters                                             target.Filters
	policy                                              policy.Policy
	targets, expected                                   []target.Target
	window                                              registry.Window
}

func flags(o *options, cmd string) *pflag.FlagSet {
	f := pflag.NewFlagSet(cmd, pflag.ContinueOnError)
	f.SetOutput(io.Discard)
	if cmd != "view" {
		f.StringVar(&o.ghHost, "gh-host", "", "GitHub Enterprise hostname")
		f.StringVar(&o.adoURL, "ado-url", "", "Azure DevOps HTTPS origin")
		f.DurationVar(&o.timeout, "timeout", 30*time.Minute, "total time budget")
	}
	if cmd == "auth" {
		o.format, o.show, o.color = "table", "medium", "auto"
		return f
	}
	f.StringVarP(&o.format, "format", "f", "table", "table, compact, brief, html, json, yaml, sarif, md, csv or tsv")
	f.StringVarP(&o.output, "output", "o", "", "write a new file, inferring the format from its extension")
	if cmd != "baseline" {
		f.BoolVar(&o.force, "force", false, "replace an existing report at --output or --html")
	}
	f.StringVar(&o.show, "show", "medium", "table detail: high, medium or all")
	f.StringVar(&o.rule, "rule", "", "show only this rule ID")
	f.StringVar(&o.filter, "filter", "", "search repo, subject, path, rule, source or fingerprint prefix (8+ characters)")
	f.StringVar(&o.severity, "severity", "", "show only high, medium, low or info")
	f.StringVar(&o.color, "color", "auto", "terminal only: auto, always or never. NO_COLOR wins")
	f.BoolVar(&o.plain, "plain", false, "one row per finding, ready to copy")
	f.BoolVar(&o.brief, "brief", false, "rank groups with a sample each, add -f json for agents")
	f.StringVar(&o.group, "group-by", "repo", "brief by repo, rule, change or source")
	f.IntVar(&o.limit, "limit", 5, "groups to show (1–100), implies --brief")
	f.IntVar(&o.offset, "offset", 0, "groups to skip, implies --brief")
	f.BoolVar(&o.rowsOnly, "rows-only", false, "only finding rows in --plain, CSV or TSV")
	f.StringVar(&o.scope, "scope", "", "display terraform or hygiene only, preserving the full gate")
	f.StringVar(&o.consumerOf, "consumer-of", "", "find callers by dependency name or source fragment")
	f.BoolVar(&o.gating, "gating", false, "show only findings that failed the gate")
	f.StringVar(&o.htmlFile, "html", "", "save a searchable HTML report to FILE.html")
	f.BoolVar(&o.open, "open", false, "open the HTML report in your browser (temporary file by default)")
	f.BoolVar(&o.noTUI, "no-tui", false, "print detailed text instead of opening the interactive view")
	if cmd == "view" {
		return f
	}
	f.StringArrayVar(&o.files, "repos-file", nil, "read additional targets from FILE")
	f.StringArrayVar(&o.filters.Include, "include", nil, "include matching names in remote listings (glob)")
	f.StringArrayVar(&o.filters.Exclude, "exclude", nil, "skip matching names in remote listings (glob)")
	f.BoolVar(&o.filters.Archived, "include-archived", false, "read archived repositories")
	f.BoolVar(&o.filters.Forks, "include-forks", false, "read forks")
	f.StringVar(&o.filters.Topic, "topic", "", "filter GitHub inventory by topic")
	f.StringVar(&o.inventory, "inventory", "", "require all repositories in FILE")
	f.StringVar(&o.config, "config", "", "trusted YAML policy file")
	f.BoolVarP(&o.quiet, "quiet", "q", false, "hide routine diagnostics")
	f.BoolVarP(&o.verbose, "verbose", "v", false, "print progress and request counts")
	f.StringVar(&o.ref, "ref", "", "branch, tag or commit for one named repository")
	if cmd == "scan" {
		f.StringVar(&o.policy.Options.GateScope, "gate-scope", "all", "gate all, terraform or hygiene findings, always check coverage")
	}
	f.StringVar(&o.policy.Options.FailOn, "fail-on", "high", "gate: high, medium, low or none")
	f.BoolVar(&o.policy.Options.RequireInputs, "require-inputs", false, "report a gap for each repository read with no supported files")
	f.BoolVar(&o.policy.Options.AllowPartial, "allow-partial", false, "gate findings despite incomplete coverage")
	f.BoolVar(&o.policy.Options.Preview, "preview", false, "include preview rules in the gate")
	f.BoolVar(&o.policy.Options.TrustRepoSuppressions, "trust-repo-suppressions", false, "let scanned repositories suppress findings")
	f.StringVar(&o.policy.Options.CompromiseWindow, "compromise-window", "", "publisher:YYYY-MM-DD..YYYY-MM-DD (UTC)")
	f.StringVar(&o.baseline, "baseline", "", "compare with a recorded baseline")
	f.BoolVar(&o.noCache, "no-cache", false, "disable content cache reads and writes")
	f.IntVar(&o.cacheMB, "cache-max-mb", 2048, "target cache size in MiB")
	f.IntVar(&o.workers, "concurrency", 0, "workers per platform (auto: ADO 4, GitHub 8)")
	f.IntVar(&o.batch, "gh-batch", 100, "GitHub blob aliases per request")
	f.IntVar(&o.maxArchive, "max-archive-mb", 200, "archive fallback limit in MiB")
	return f
}

func parse(cmd string, args []string) (options, error) {
	var o options
	f := flags(&o, cmd)
	if err := parseFlags(f, args); err != nil {
		return o, err
	}
	if os.Getenv("LOCKJAW_NO_TUI") == "1" {
		o.noTUI = true
	}
	if f.Changed("format") {
		o.noTUI = true
	}
	if o.plain {
		if f.Changed("format") || o.open || f.Changed("html") {
			return o, errors.New("use --plain on its own or select a format")
		}
		o.format = "compact"
	}
	if f.Changed("html") {
		if f.Changed("output") || f.Changed("format") || !strings.HasSuffix(strings.ToLower(o.htmlFile), ".html") {
			return o, errors.New("use --html FILE.html instead of --format and --output")
		}
		o.format, o.output = "html", o.htmlFile
	}
	if o.open {
		if f.Changed("format") && o.format != "html" || o.output != "" && !strings.HasSuffix(strings.ToLower(o.output), ".html") {
			return o, errors.New("--open requires HTML, try --open or --html report.html --open")
		}
		o.format = "html"
	}
	if o.force && (o.output == "" || o.output == "-") {
		return o, errors.New("--force requires --output FILE or --html FILE.html")
	}
	if !f.Changed("format") && !o.plain && !o.open && !f.Changed("html") {
		if inferred := fileFormat(o.output); inferred != "" {
			o.format = inferred
		}
	}
	if o.format == "brief" {
		o.brief, o.format = true, "table"
	}
	if o.brief || f.Changed("group-by") || f.Changed("offset") || f.Changed("limit") {
		o.brief, o.noTUI = true, true
		switch {
		case o.format != "table" && o.format != "json" || f.Changed("show"):
			return o, errors.New("use --brief on its own or with -f json, without --show")
		case !slices.Contains([]string{"repo", "rule", "source", "change"}, o.group):
			return o, errors.New("--group-by must be repo, rule, change or source")
		case o.limit < 1 || o.limit > 100 || o.offset < 0:
			return o, errors.New("use --limit 1–100 and --offset 0 or greater")
		}
	}
	if o.rowsOnly && !slices.Contains([]string{"compact", "csv", "tsv"}, o.format) {
		return o, errors.New("--rows-only requires --plain, -f csv or -f tsv")
	}
	if o.scope != "" && o.scope != "terraform" && o.scope != "hygiene" {
		return o, errors.New("choose --scope terraform or hygiene")
	}
	if f.Changed("consumer-of") && strings.TrimSpace(o.consumerOf) == "" {
		return o, errors.New("--consumer-of needs a source name")
	}
	if cmd == "baseline" && (o.open || o.plain || o.gating || o.brief || o.scope != "" || o.consumerOf != "") {
		return o, errors.New("presentation flags apply only to scan and view")
	}
	known := map[string]bool{}
	for _, def := range rules.Catalog() {
		known[def.ID] = true
	}
	o.rule = strings.ToUpper(o.rule)
	// An explicit selection should never disappear behind the table default.
	if !f.Changed("show") && (o.rule != "" || o.severity != "" || o.filter != "" || o.gating || o.scope != "" || o.consumerOf != "") {
		o.show = "all"
	}
	switch {
	case !slices.Contains([]string{"table", "compact", "tsv", "json", "yaml", "sarif", "md", "csv", "html"}, o.format):
		return o, errors.New("choose --format table, compact, brief, html, json, yaml, sarif, md, csv or tsv")
	case !slices.Contains([]string{"high", "medium", "all"}, o.show):
		return o, errors.New("--show must be high, medium or all")
	case !slices.Contains([]string{"auto", "never", "always"}, o.color):
		return o, errors.New("--color must be auto, never or always")
	case o.severity != "" && model.Rank(o.severity) == 0:
		return o, errors.New("unknown severity")
	case o.rule != "" && !known[o.rule]:
		return o, errors.New("unknown rule, see 'lockjaw rules'")
	case cmd == "view":
		if f.NArg() != 1 {
			return o, errors.New("expected 'lockjaw view REPORT.json'")
		}
		o.files = f.Args()
		return o, nil
	case o.policy.Options.RequireInputs && o.policy.Options.AllowPartial:
		return o, errors.New("--require-inputs conflicts with --allow-partial. Remove --allow-partial to fail on empty checkouts")
	case o.quiet && o.verbose:
		return o, errors.New("choose either --quiet or --verbose")
	}
	if o.ghHost != "" {
		if strings.ContainsAny(o.ghHost, "/@?#") {
			return o, errors.New("--gh-host needs a hostname without a scheme or path")
		}
		o.ghHost = "https://" + o.ghHost + "/api/v3"
	}
	for _, raw := range []string{o.ghHost, o.adoURL} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || raw == o.adoURL && strings.Trim(u.Path, "/") != "" {
			return o, errors.New("provide a trusted HTTPS platform origin without credentials or path")
		}
	}
	if cmd == "auth" {
		if o.timeout <= 0 {
			return o, errors.New("--timeout must be positive")
		}
		var err error
		o.targets, err = target.Expand(f.Args())
		for _, t := range o.targets {
			if t.Platform == "local" {
				return o, errors.New("auth check needs a gh: or ado: target. Local scans run offline")
			}
		}
		return o, err
	}
	if o.config != "" {
		data, err := os.ReadFile(o.config)
		if err != nil {
			return o, err
		}
		config, err := policy.ParseConfig(data, known)
		if err != nil {
			return o, err
		}
		o.policy.Config = config
		if !f.Changed("fail-on") && config.FailOn != "" {
			o.policy.Options.FailOn = config.FailOn
		}
		if !f.Changed("include") {
			o.filters.Include = config.Include
		}
		if !f.Changed("exclude") {
			o.filters.Exclude = config.Exclude
		}
	}
	for _, flag := range []string{"fail-on", "allow-partial", "no-cache", "timeout", "concurrency", "preview", "cache-max-mb", "gh-batch", "max-archive-mb"} {
		name := "LOCKJAW_" + strings.ToUpper(strings.ReplaceAll(flag, "-", "_"))
		if v, ok := os.LookupEnv(name); ok && !f.Changed(flag) {
			if err := f.Set(flag, v); err != nil {
				return o, fmt.Errorf("invalid %s", name)
			}
		}
	}
	if cmd == "scan" && !slices.Contains([]string{"all", "terraform", "hygiene"}, o.policy.Options.GateScope) {
		return o, errors.New("--gate-scope must be all, terraform or hygiene")
	}
	o.policy.Options.FailOn = strings.ToLower(o.policy.Options.FailOn)
	if !slices.Contains([]string{"high", "medium", "low", "none"}, o.policy.Options.FailOn) {
		return o, errors.New("--fail-on must be high, medium, low or none")
	}
	if o.timeout <= 0 || o.batch < 1 || o.batch > 1000 || o.maxArchive < 1 || o.maxArchive > 2048 || o.cacheMB < 1 || o.cacheMB > 1048576 || o.workers < 0 || o.workers > 64 || o.workers == 0 && f.Changed("concurrency") {
		return o, errors.New("use a positive timeout, 1–64 workers, 1–1000 aliases, 1–2048 MiB archives and 1–1048576 MiB cache")
	}
	if s := o.policy.Options.CompromiseWindow; s != "" {
		w, err := registry.Parse(s)
		if err != nil {
			return o, err
		}
		o.window = w
	}
	if o.baseline != "" {
		b, err := os.ReadFile(o.baseline)
		if err != nil {
			return o, err
		}
		o.policy.Baseline, err = policy.ParseBaseline(b)
		if err != nil {
			return o, err
		}
	}
	for _, patterns := range [][]string{o.filters.Include, o.filters.Exclude} {
		for _, g := range patterns {
			if _, err := path.Match(g, ""); err != nil || g == "" {
				return o, errors.New("invalid repository glob")
			}
		}
	}
	raw := f.Args()
	for _, file := range o.files {
		raw = append(raw, "@"+file)
	}
	if len(raw) == 0 {
		raw = o.policy.Config.Targets
	}
	var err error
	o.files = nil
	for _, item := range raw {
		if strings.HasPrefix(item, "@") {
			o.files = append(o.files, strings.TrimPrefix(item, "@"))
		}
	}
	o.targets, err = target.Expand(raw)
	if err != nil {
		return o, err
	}
	if (f.Changed("include") || f.Changed("exclude")) && !slices.ContainsFunc(o.targets, func(t target.Target) bool {
		return t.Platform != "local" && !t.Exact()
	}) {
		return o, errors.New("--include and --exclude filter remote listings only. Use --filter to select findings in a local or named repository")
	}
	if o.ref != "" && (len(o.targets) != 1 || !o.targets[0].Exact()) {
		return o, errors.New("--ref needs one explicitly named remote repository")
	}
	if o.inventory != "" {
		o.expected, err = target.Expand([]string{"@" + o.inventory})
		if err != nil {
			return o, err
		}
		for _, e := range o.expected {
			if !slices.ContainsFunc(o.targets, func(t target.Target) bool { return scan.Belongs(e, t) }) {
				return o, errors.New("inventory entries must be explicit repositories within the selected targets")
			}
		}
	}
	if cmd == "baseline" && (o.output != "" || o.baseline != "" || o.rule != "" || o.filter != "" || o.severity != "" || o.gating || o.scope != "" || o.consumerOf != "" || o.brief || o.plain || o.open || f.Changed("format")) {
		return o, errors.New("baseline create takes a destination and unfiltered targets")
	}
	return o, nil
}
