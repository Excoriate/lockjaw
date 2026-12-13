package cli

import (
	"errors"
	"strings"

	"github.com/Excoriate/lockjaw/internal/report"
	"github.com/Excoriate/lockjaw/skills"
)

const skillUsage = "usage: lockjaw skills list [--format json] | show NAME | install DIRECTORY\n"

func skillCommand(args []string) int {
	switch {
	case len(args) == 1 && args[0] == "list":
		return text(strings.Join(skills.Names(), "\n") + "\n")
	case len(args) == 3 && args[0] == "list" && args[1] == "--format" && args[2] == "json":
		return jsonOutput("", skills.Names())
	case len(args) == 2 && args[0] == "show":
		b, err := skills.Read(args[1])
		if err != nil {
			return bad(err)
		}
		return deliver("", b, nil)
	case len(args) == 2 && args[0] == "install" && args[1] != "" && !strings.HasPrefix(args[1], "-"):
		if err := skills.Install(args[1]); err != nil {
			return deliver("", nil, err)
		}
		return text("Skills ready in " + report.Text(args[1]) + "\n")
	default:
		return bad(errors.New(strings.TrimSpace(skillUsage)))
	}
}
