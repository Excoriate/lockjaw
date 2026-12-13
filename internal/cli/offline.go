package cli

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Excoriate/lockjaw/internal/report"
	"github.com/spf13/pflag"
)

var glossary = map[string]string{
	"assumed":            "Assumed risk    Staging obscures the lock file a job receives. Inspect the copy or artifact step. Partial describes a repository read and can still be false.",
	"contingent":         "Contingent risk    A template input is missing. The invocation must be fixed before this execution path can run.",
	"judged":             "Judged    Repositories with a complete or partial read. Check analysis and gaps separately.",
	"discovery":          "Discovery complete    The requested listing finished. Credentials can hide repositories. Use an expected inventory to detect omissions.",
	"credential-visible": "Credential-visible    Only repositories visible to this token were listed. This is not proof of organization-wide access.",
	"partial":            "Partial    Some selected files could not be read. Analysis may also be incomplete on a fully read repository.",
}

var offlineHelp = map[string]string{
	"consumers": `lockjaw consumers REPORT.json --of SOURCE [--expect-ref REF] [--expect-repo NAME]...
  lockjaw consumers review.json --of team/shared
  lockjaw consumers review.json --of org/team/shared --expect-ref refs/tags/v1.2.0 -f json

Show direct callers, including references with no finding. Use owner/repo or
org/project/repo. Repeat --expect-repo with full caller labels to check a roster.
An expectation checks exact refs before paging. Missing evidence returns 4,
mismatches return 1. A match preserves the scan exit status.
Use -f json, -o FILE, --limit 1..100 (default 25) and --offset N.
`,
	"diff": `lockjaw diff BEFORE.json AFTER.json [-f json] [-o FILE]
Compare two full scans with the same detectors. Incomplete evidence returns 4.
Otherwise the newer scan decides the exit status.
`,
	"tickets": `lockjaw tickets REPORT.json [--gating] [--owner NAME] [-o FILE]
Draft Markdown by repository and rule. No tickets are filed.
  lockjaw tickets review.json --gating --owner Platform -o changes.md
`,
	"fix": `lockjaw fix REPORT.json --dry-run [--platform OS_ARCH]... [--gating] [-o FILE]
Print review steps without changing files or running Terraform.
  lockjaw fix review.json --dry-run --platform linux_amd64 --platform darwin_arm64
Omit --platform to target the platform where the suggested command runs.
`,
}

func offline(cmd string, args []string) int {
	var q report.ConsumerQuery
	var owner string
	var dry bool
	var platforms []string
	var o options
	n := 1
	fs := pflag.NewFlagSet(cmd, pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVarP(&o.output, "output", "o", "", "")
	switch cmd {
	case "diff":
		n = 2
	case "consumers":
		fs.StringVar(&q.Source, "of", "", "")
		fs.StringVar(&q.ExpectRef, "expect-ref", "", "")
		fs.StringArrayVar(&q.ExpectRepos, "expect-repo", nil, "")
		fs.IntVar(&q.Limit, "limit", 25, "")
		fs.IntVar(&q.Offset, "offset", 0, "")
	case "tickets":
		fs.StringVar(&owner, "owner", "", "")
	case "fix":
		fs.BoolVar(&dry, "dry-run", false, "")
		fs.StringArrayVar(&platforms, "platform", nil, "")
	}
	if cmd == "consumers" || cmd == "diff" {
		fs.StringVarP(&o.format, "format", "f", "text", "")
	} else {
		fs.BoolVar(&o.gating, "gating", false, "")
	}
	if err := fs.Parse(args); err != nil {
		return bad(err)
	}
	o.files = fs.Args()
	if len(o.files) != n || cmd == "fix" && !dry || !slices.Contains([]string{"", "text", "json"}, o.format) {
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
		data, err = report.Tickets(o.selectFindings(r), owner)
	case "fix":
		data, err = report.Plan(o.selectFindings(r), platforms)
	}
	if err != nil {
		return bad(err)
	}
	if code := deliver(o.output, data, nil); code != 0 {
		return code
	}
	return status
}
