package cli

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/report"
	"github.com/Excoriate/lockjaw/internal/rules"
	"github.com/spf13/pflag"
)

var glossary = map[string]string{
	"assumed":            "Assumed risk    Staging obscures the lock file a job receives. Inspect the copy or artifact step. Partial describes a repository read and can still be false.",
	"contingent":         "Contingent risk    A template input is missing. The invocation must be fixed before this execution path can run.",
	"pin-only":           "Pin-only    The workflow declares an Action by full commit SHA. Lockjaw checked the declaration and supported inputs offline. The code was not fetched. A matching declaration alone cannot verify the implementation.",
	"judged":             "Judged    Repositories with a complete or partial read. Check analysis and gaps separately.",
	"discovery":          "Discovery complete    The requested listing finished. Credentials can hide repositories. Use an expected inventory to detect omissions.",
	"credential-visible": "Credential-visible    Only repositories visible to this token were listed. This is not proof of organization-wide access.",
	"partial":            "Partial    Some selected files could not be read. Analysis may also be incomplete on a fully read repository.",
}

var offlineHelp = map[string]string{
	"consumers": `lockjaw consumers REPORT.json --of SOURCE [options]
  lockjaw consumers review.json --of team/shared
  lockjaw consumers review.json --of team/shared --expect-ref refs/tags/v1 -f json

Show direct callers, including references with no finding.
Repeat --expect-repo with full caller labels to check a roster.
For Azure use org/project/repo, including the organization. In a scan with
Azure callers, spell GitHub callers gh:owner/repo. Remote names ignore case.
Use refs/tags/v1.2.0 to require a tag. A short name also accepts
the corresponding branch or tag. Omitted Azure resource refs default to main.
Without expectations the command keeps the original scan status.
With expectations a mismatch returns 1 even on a partial scan. Otherwise
incomplete evidence returns 4. Authentication failure and cancellation keep
exits 3 and 130. The summary preserves the original scan decision.
All expectations apply to the full inventory, including rows on other pages.
`,
	"diff": `lockjaw diff BEFORE.json AFTER.json [-f json] [-o FILE]
Compare two full scans with matching detectors and gate settings.
Use the same baseline and trusted suppressions. Mismatches return 2.
Incomplete evidence returns 4.
Otherwise the newer scan decides the exit status.
`,
	"tickets": `lockjaw tickets REPORT.json [--gating] [--owner NAME] [-o FILE]
Draft Markdown by change, or use --group-by repo for one ticket per repository.
Use --owner for a default team. Repeat --owner-for REPO=TEAM to override it.
Show 10 tickets by default. Page with --limit 1..100 and --offset N.
Write all selected tickets with -o FILE unless you set --limit.
  lockjaw tickets review.json --owner Platform --owner-for org/apps/web=Web
`,
	"fix": `lockjaw fix REPORT.json --dry-run [options]
Print review steps without changing files or running Terraform.
  lockjaw fix review.json --dry-run --platform linux_amd64
Omit --platform to target the platform where the suggested command runs.
Show 25 findings by default. Page with --limit 1..100 and --offset N.
Write all selected findings with -o FILE unless you set --limit.
`,
}

type offlineOptions struct {
	options
	query               report.ConsumerQuery
	owners              report.Owners
	assigned, platforms []string
	repo                string
	dry                 bool
}

func (o *offlineOptions) flags(cmd string) *pflag.FlagSet {
	fs := pflag.NewFlagSet(cmd, pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVarP(&o.output, "output", "o", "", "write a new file (use .json for JSON where supported)")
	fs.BoolVar(&o.force, "force", false, "replace an existing report at --output")
	fs.StringVar(&o.color, "color", "auto", "auto, never or always. Saved data stays plain")
	if cmd == "consumers" || cmd == "diff" {
		fs.StringVarP(&o.format, "format", "f", "text", "text or json")
	} else {
		fs.BoolVar(&o.gating, "gating", false, "only findings that failed the gate")
		fs.StringVar(&o.scope, "scope", "", "terraform or hygiene")
		fs.StringVar(&o.filter, "filter", "", "search findings by name, location or source")
		fs.StringVar(&o.rule, "rule", "", "only this rule ID")
		fs.StringVar(&o.severity, "severity", "", "high, medium, low or info")
		fs.StringVar(&o.consumerOf, "consumer-of", "", "select callers by source name")
		fs.StringVar(&o.repo, "repo", "", "select a full repository label or local path")
		fs.IntVar(&o.limit, "limit", 0, "page size (1–100)")
		fs.IntVar(&o.offset, "offset", 0, "skip this many entries")
	}
	switch cmd {
	case "consumers":
		fs.StringVar(&o.query.Source, "of", "", "required source name, such as org/team/shared")
		fs.StringVar(&o.query.ExpectRef, "expect-ref", "", "check every ref. Require tags with refs/tags/NAME")
		fs.StringArrayVar(&o.query.ExpectRepos, "expect-repo", nil, "one expected caller per flag")
		fs.IntVar(&o.query.Limit, "limit", 25, "page size (1–100)")
		fs.IntVar(&o.query.Offset, "offset", 0, "number of references to skip")
	case "tickets":
		fs.StringVar(&o.owners.Default, "owner", "", "default team for unassigned tickets")
		fs.StringArrayVar(&o.assigned, "owner-for", nil, "override the team for REPO=TEAM (repeatable)")
		fs.StringVar(&o.group, "group-by", "change", "change or repo")
	case "fix":
		fs.BoolVar(&o.dry, "dry-run", false, "required. Show suggestions without applying them")
		fs.StringArrayVar(&o.platforms, "platform", nil, "target OS_ARCH such as linux_amd64 (repeatable)")
	}
	return fs
}

func offline(cmd string, args []string) int {
	var o offlineOptions
	fs := o.flags(cmd)
	n := 1
	if cmd == "diff" {
		n = 2
	}
	if err := parseFlags(fs, args); err != nil {
		return bad(err)
	}
	if o.force && (o.output == "" || o.output == "-") {
		return bad(errors.New("--force requires --output FILE"))
	}
	if !fs.Changed("format") && o.format == "text" && fileFormat(o.output) == "json" {
		o.format = "json"
	}
	if !slices.Contains([]string{"auto", "never", "always"}, o.color) {
		return bad(errors.New("--color must be auto, never or always"))
	}
	q := o.query
	o.files = fs.Args()
	if cmd == "fix" && !o.dry {
		return bad(errors.New("--dry-run is required. Lockjaw only previews changes"))
	}
	if len(o.files) != n || !slices.Contains([]string{"", "text", "json"}, o.format) {
		return bad(fmt.Errorf("see lockjaw %s --help", cmd))
	}
	if cmd == "consumers" && (!strings.Contains(q.Source, "/") || strings.HasPrefix(q.Source, "/") || strings.HasSuffix(q.Source, "/") || q.Limit < 1 || q.Limit > 100 || q.Offset < 0 || fs.Changed("expect-ref") && strings.TrimSpace(q.ExpectRef) == "" || slices.Contains(q.ExpectRepos, "")) {
		return bad(errors.New("use --of owner/repo or org/project/repo, nonempty expectations, --limit 1..100 and --offset 0 or greater"))
	}
	if o.replacesInput() {
		return bad(errors.New("choose a different output file to preserve the input"))
	}
	r, err := reopen(o.files[0])
	if err != nil {
		return bad(err)
	}
	if cmd == "tickets" || cmd == "fix" {
		if err := o.validateDrafts(fs); err != nil {
			return bad(err)
		}
		if o.limit == 0 && (o.output == "" || o.output == "-") {
			o.limit = 25
			if cmd == "tickets" {
				o.limit = 10
			}
		}
		if fs.Changed("repo") {
			key, e := report.CallerName(o.repo)
			if e != nil {
				return bad(fmt.Errorf("--repo: %w", e))
			}
			r.Findings = slices.DeleteFunc(r.Findings, func(f model.Finding) bool { label, _ := report.CallerName(f.Repo.Label()); return label != key })
		}
		r = o.selectFindings(r)
	}
	status := r.Summary.ExitCode
	var data []byte
	switch cmd {
	case "consumers":
		data, status, err = report.Consumers(r, q, o.format == "json")
	case "diff":
		after, e := reopen(o.files[1])
		if e != nil {
			return bad(e)
		}
		data, status, err = report.Diff(r, after, o.format == "json")
	case "tickets":
		o.owners.ByRepo, err = repositoryOwners(o.assigned, r.Coverage)
		if err != nil {
			return bad(err)
		}
		data, err = report.TicketPage(r, o.owners, o.group, o.offset, o.limit)
	case "fix":
		count := len(r.Findings)
		start := min(o.offset, count)
		stop := count
		if o.limit > 0 {
			stop = start + min(o.limit, count-start)
		}
		r.Findings = r.Findings[start:stop]
		data, err = report.Plan(r, o.platforms)
		if start != 0 || stop < count {
			data = append([]byte(fmt.Sprintf("Showing %d of %d selected findings · offset %d\n", stop-start, count, o.offset)), data...)
			if stop < count {
				data = fmt.Appendf(data, "Next page   --offset %d --limit %d\n", stop, o.limit)
			}
		}
	}
	if err != nil {
		return bad(err)
	}
	if o.format == "text" {
		data = o.emphasizeHeading(data)
	}
	if code := o.save(data, nil); code != 0 {
		return code
	}
	return status
}

func (o offlineOptions) validateDrafts(fs *pflag.FlagSet) error {
	switch {
	case fs.Changed("owner") && (strings.TrimSpace(o.owners.Default) == "" || report.Text(o.owners.Default) != o.owners.Default):
		return errors.New("--owner needs a team name")
	case o.limit < 0 || o.limit > 100 || o.limit == 0 && fs.Changed("limit") || o.offset < 0:
		return errors.New("use --limit 1..100 and --offset 0 or greater")
	case o.group != "" && o.group != "repo" && o.group != "change":
		return errors.New("choose --group-by repo or change")
	case o.scope != "" && o.scope != "terraform" && o.scope != "hygiene":
		return errors.New("choose --scope terraform or hygiene")
	case fs.Changed("consumer-of") && strings.TrimSpace(o.consumerOf) == "":
		return errors.New("--consumer-of needs a source name")
	case o.severity != "" && model.Rank(o.severity) == 0:
		return errors.New("unknown severity")
	case o.rule != "" && !slices.ContainsFunc(rules.Catalog(), func(r model.Rule) bool { return strings.EqualFold(o.rule, r.ID) }):
		return errors.New("unknown rule, see 'lockjaw rules'")
	}
	return nil
}

func repositoryOwners(entries []string, coverage []model.Coverage) (map[string]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	known := make(map[string]bool)
	for _, c := range coverage {
		if key, err := report.CallerName(c.Repo.Label()); err == nil {
			known[key] = true
		}
	}
	owners := make(map[string]string)
	for _, entry := range entries {
		label, name, _ := strings.Cut(entry, "=")
		name = strings.TrimSpace(name)
		key, err := report.CallerName(label)
		switch {
		case err != nil || name == "" || report.Text(name) != name:
			return nil, errors.New("use --owner-for REPO=TEAM with a repository label and team name")
		case !known[key]:
			return nil, fmt.Errorf("--owner-for: repository %q is absent from the coverage ledger", label)
		case owners[key] != "":
			return nil, fmt.Errorf("--owner-for: duplicate owner for %q", label)
		}
		owners[key] = name
	}
	return owners, nil
}
