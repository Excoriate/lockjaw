package report

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
	"github.com/Excoriate/lockjaw/internal/rules"
)

var platform = regexp.MustCompile(`^[a-z][a-z0-9]*_[a-z0-9]+$`)

// Plan only suggests commands for literal Terraform roots. An artifact path,
// template call or Terragrunt source need not identify the provider root.
func Plan(r model.Report, platforms []string) ([]byte, error) {
	var args strings.Builder
	for _, p := range platforms {
		if !platform.MatchString(p) {
			return nil, errors.New("use --platform OS_ARCH such as linux_amd64")
		}
		args.WriteString(" -platform=" + p)
	}
	// Saved fixes are untrusted prose and can prescribe obsolete platforms.
	advice := map[string]string{}
	for _, rule := range rules.Catalog() {
		advice[rule.ID] = rule.Fix
	}
	var out strings.Builder
	out.WriteString("Dry run  ·  no files changed\nReview each root and provider source in a trusted checkout. Inspect signatures and checksum changes before committing.\n\n")
	shown := make(map[string]bool)
	for _, f := range r.Findings {
		fmt.Fprintf(&out, "%s  %s  %s\n", Text(f.Repo.Label()), location(f.Path, f.Line), Text(f.Rule))
		if f.Rule == "LJ-PROV-002" && (!literalRoot(f.Subject) || f.Exposure["directory"] != "" && f.Exposure["directory"] != f.Subject) {
			out.WriteString("    Confirm the provider root in the checkout before generating its lock file.\n")
			continue
		}
		if !shown[f.Rule] {
			shown[f.Rule] = true
			fix := advice[f.Rule]
			if fix == "" {
				fix = "Check this rule with the Lockjaw version that generated the report."
			}
			fmt.Fprintf(&out, "    %s\n", fix)
		}
		switch f.Rule {
		case "LJ-PROV-002":
			dir := f.Subject
			fmt.Fprintf(&out, "    terraform -chdir='%s' providers lock%s\n", strings.ReplaceAll(dir, "'", "'\\''"), args.String())
		case "LJ-PROV-003":
			out.WriteString("    Add after the matching .gitignore exclusion\n    !.terraform.lock.hcl\n")
		}
	}
	out.WriteString("\n" + Summary(r))
	return []byte(out.String()), nil
}
