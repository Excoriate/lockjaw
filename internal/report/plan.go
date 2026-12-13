package report

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"

	"github.com/Excoriate/lockjaw/internal/model"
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
	var out strings.Builder
	out.WriteString("Dry run  ·  no files changed\nReview each root and provider source in a trusted checkout. Inspect signatures and checksum changes before committing.\n\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&out, "%s  %s  %s\n    %s\n", Text(f.Repo.Label()), location(f.Path, f.Line), Text(f.Rule), Text(f.Fix))
		switch f.Rule {
		case "LJ-PROV-002":
			dir := f.Subject
			if fs.ValidPath(dir) && dir == Text(dir) && !strings.Contains(dir, "\\") {
				fmt.Fprintf(&out, "    terraform -chdir='%s' providers lock%s\n", strings.ReplaceAll(dir, "'", "'\\''"), args.String())
			}
		case "LJ-PROV-003":
			out.WriteString("    Add after the matching .gitignore exclusion\n    !.terraform.lock.hcl\n")
		}
	}
	out.WriteString("\n" + Summary(r))
	return []byte(out.String()), nil
}
